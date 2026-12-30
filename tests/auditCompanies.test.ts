import { expect, test } from 'bun:test';
import { createInMemoryAuditSink } from '../src/audit/inMemoryAuditStore';
import {
	createTamperEvidentSink,
	verifyAuditChain
} from '../src/audit/integrity';
import { sendSiemBatch, type SiemFormat } from '../src/audit/siem';
import type { AuditEvent } from '../src/audit/types';
import { auth } from '../src/index';
import { createScimToken } from '../src/scim/config';
import { createInMemoryScimTokenStore } from '../src/scim/inMemoryScimTokenStore';
import type { SamlAdapter } from '../src/sso/config';
import { createInMemorySsoConnectionStore } from '../src/sso/inMemorySsoConnectionStore';

type TestUser = { sub: string };

const LIFETIME_MS = 300_000;
const HTTP_FORBIDDEN = 403;
const VISITORS = 6;
const NO_CONTENT = 204;

const samlAdapter: SamlAdapter = {
	createAuthorizationUrl: ({ requestId }) =>
		`https://idp.test/sso?SAMLRequest=${requestId}`,
	createLogoutRequestUrl: () => 'https://idp.test/slo',
	getServiceProviderMetadata: () => '',
	// The answer is `<assertion>:<request>:<who>`.
	validateAssertion: ({ samlResponse }) => {
		const [assertionId = '', inResponseTo, who = ''] =
			samlResponse.split(':');

		return Promise.resolve({
			assertionExpiresAt: Date.now() + LIFETIME_MS,
			assertionId,
			attributes: {},
			email: `${who}@acme.test`,
			inResponseTo,
			nameId: who
		});
	}
};

const build = async () => {
	const sink = createInMemoryAuditSink();
	const ssoConnectionStore = createInMemorySsoConnectionStore();
	await ssoConnectionStore.saveConnection({
		config: {
			idpEntityId: 'urn:idp',
			idpSsoUrl: 'https://idp.test/sso',
			idpX509Cert: 'CERT'
		},
		connectionId: 'one',
		createdAt: 1,
		enabled: true,
		organizationId: 'acme',
		type: 'saml',
		updatedAt: 1
	});
	const scimTokenStore = createInMemoryScimTokenStore();
	const { token } = await createScimToken(scimTokenStore, 'acme');
	const app = await auth<TestUser>({
		audit: {
			auditStore: sink,
			clientIpHeader: 'x-visitor',
			getUserId: ({ sub }) => sub
		},
		providersConfiguration: {},
		scim: {
			scimTokenStore,
			getScimUser: ({ id }) => ({
				active: true,
				id,
				userName: 'ann@acme.test'
			}),
			listScimUsers: () => [],
			onScimUserCreate: ({ input }) => ({ ...input, id: 'ann' }),
			onScimUserDeactivate: () => undefined,
			onScimUserReplace: ({ id, input }) =>
				id === 'nobody' ? undefined : { ...input, id }
		},
		sso: {
			samlAdapter,
			ssoConnectionStore,
			getSsoUser: ({ sub }) => {
				if (sub === 'stranger') throw new Error('Not one of ours');

				return { sub };
			}
		}
	});
	const signIn = async (who: string, visitor: string) => {
		const started = await app.handle(
			new Request('https://id.test/sso/saml/acme/authorize', {
				redirect: 'manual'
			})
		);
		const asked = new URL(started.headers.get('location') ?? '');

		return app.handle(
			new Request('https://id.test/sso/saml/acme/acs', {
				body: new URLSearchParams({
					SAMLResponse: `${crypto.randomUUID()}:${asked.searchParams.get('SAMLRequest')}:${who}`
				}),
				headers: {
					cookie: started.headers
						.getSetCookie()
						.map((cookie) => cookie.split(';')[0])
						.join('; '),
					'x-visitor': visitor
				},
				method: 'POST',
				redirect: 'manual'
			})
		);
	};
	const directory = (method: string, path: string, body?: unknown) =>
		app.handle(
			new Request(`https://id.test/scim/v2/Users${path}`, {
				body: body === undefined ? undefined : JSON.stringify(body),
				headers: {
					authorization: `Bearer ${token}`,
					'content-type': 'application/scim+json',
					'x-visitor': '203.0.113.9'
				},
				method
			})
		);
	const events = async () => (await sink.list?.()) ?? [];

	return { app, directory, events, signIn };
};

test('a company sign-in says who, which company and from where', async () => {
	const { events, signIn } = await build();
	await signIn('ann', '203.0.113.1');
	expect(await events()).toMatchObject([
		{
			id: expect.any(String),
			ip: '203.0.113.1',
			metadata: { email: 'ann@acme.test', protocol: 'saml' },
			organizationId: 'acme',
			type: 'sso_login',
			userId: 'ann'
		}
	]);
});

test('a refused company sign-in is recorded with its reason', async () => {
	const { events, signIn } = await build();
	await signIn('stranger', '203.0.113.2');
	expect(await events()).toMatchObject([
		{
			ip: '203.0.113.2',
			metadata: { error: 'Not one of ours' },
			organizationId: 'acme',
			type: 'sso_login_failed'
		}
	]);
});

test('visitors at the same moment keep their own addresses', async () => {
	const { events, signIn } = await build();
	const visitors = Array.from(
		{ length: VISITORS },
		(_none, index) => `203.0.113.${index}`
	);
	await Promise.all(
		visitors.map((visitor) => signIn(`user-${visitor}`, visitor))
	);
	const seen = await events();
	expect(seen).toHaveLength(VISITORS);
	seen.forEach((event) => expect(event.userId).toBe(`user-${event.ip}`));
});

test('a directory adding, changing and removing someone is recorded', async () => {
	const { directory, events } = await build();
	const ann = { active: true, userName: 'ann@acme.test' };
	await directory('POST', '', ann);
	await directory('PUT', '/ann', { ...ann, active: false });
	await directory('PUT', '/nobody', ann);
	expect((await directory('DELETE', '/ann')).status).toBe(NO_CONTENT);
	const seen = await events();
	expect(
		seen.map(({ metadata }) => [metadata?.action, metadata?.active]).sort()
	).toEqual([
		['created', true],
		['removed', false],
		['updated', false]
	]);
	seen.forEach((event) =>
		expect(event).toMatchObject({
			ip: '203.0.113.9',
			organizationId: 'acme',
			type: 'scim_provision',
			userId: 'ann'
		})
	);
});

const EVENTS: AuditEvent[] = [
	{ at: 1_500, id: 'one', type: 'sso_login' },
	{ at: 2_500, id: 'two', type: 'logout' }
];
const deliver = async (format: SiemFormat, status = 200) => {
	const seen: { body: string; headers: Headers }[] = [];
	const answer = await sendSiemBatch(
		{ format, token: 'secret', url: 'https://logs.test/in' },
		EVENTS,
		{
			fetch: async (_url, { body, headers }) => {
				seen.push({ body, headers: new Headers(headers) });

				return new Response('noted', { status });
			}
		}
	);
	const [request] = seen;
	if (request === undefined) throw new Error('Nothing was sent');

	return { answer, ...request };
};

test('several events go in one request, as each receiver wants them', async () => {
	const datadog = await deliver('datadog');
	expect(datadog.answer).toEqual({ ok: true, status: 200 });
	expect(datadog.headers.get('dd-api-key')).toBe('secret');
	expect(JSON.parse(datadog.body)).toMatchObject([
		{ id: 'one', message: 'sso_login', timestamp: 1_500 },
		{ id: 'two', message: 'logout', timestamp: 2_500 }
	]);
	const splunk = await deliver('splunk');
	expect(splunk.headers.get('authorization')).toBe('Splunk secret');
	expect(
		splunk.body.split('\n').map((line) => JSON.parse(line))
	).toMatchObject([
		{ event: { id: 'one' }, time: 1.5 },
		{ event: { id: 'two' }, time: 2.5 }
	]);
	const generic = await deliver('generic');
	expect(generic.headers.get('authorization')).toBe('Bearer secret');
	expect(JSON.parse(generic.body)).toEqual(EVENTS);
});

test('a refusal and an unreachable receiver are both reported', async () => {
	expect((await deliver('splunk', HTTP_FORBIDDEN)).answer).toEqual({
		error: 'Answered 403',
		ok: false,
		status: HTTP_FORBIDDEN
	});
	expect(
		await sendSiemBatch({ url: 'https://logs.test/in' }, EVENTS, {
			fetch: () => Promise.reject(new Error('no route'))
		})
	).toEqual({ error: 'no route', ok: false });
});

test('a chain written before events had ids still verifies', async () => {
	const kept = createInMemoryAuditSink();
	const sink = createTamperEvidentSink({ secret: 'key', sink: kept });
	await sink.append({ at: 1, type: 'register' });
	await sink.append({ at: 2, type: 'logout' });
	const [second, first] = (await kept.list?.()) ?? [];
	if (first === undefined || second === undefined)
		throw new Error('Nothing was kept');
	// As the Postgres store hands them back.
	const stored = [
		{ ...first, id: 'one' },
		{ ...second, id: 'two' }
	];
	expect(await verifyAuditChain(stored, 'key')).toEqual({ ok: true });
	expect(
		await verifyAuditChain([{ ...first, type: 'logout' }], 'key')
	).toEqual({ brokenAt: 0, ok: false });
});
