import { afterEach, beforeEach, expect, test } from 'bun:test';
import { SQL } from 'bun';
import { drizzle } from 'drizzle-orm/bun-sql';
import { auth } from '../src/index';
import { mintLogoutToken } from '../src/oidc/logout';
import { generateSigningKey, signJwt, toPublicJwk } from '../src/oidc/keys';
import { runMigrations } from '../src/migrations';
import { createInMemoryAuthSessionStore } from '../src/session/inMemoryStore';
import { createPostgresAuthSessionStore } from '../src/session/neonStore';
import type { AuthSessionStore } from '../src/session/types';
import type { AuditEvent } from '../src/audit/types';

type User = { id: string };

const ISSUER = 'https://acme.signin.example';
const CLIENT = 'app_1';
const MINUTE_MS = 60_000;
const url = process.env['AUTH_POSTGRES_TEST_URL'];
const realFetch = globalThis.fetch;
const decodeUser = (value: unknown): User => {
	const id: unknown =
		typeof value === 'object' && value !== null
			? Reflect.get(value, 'id')
			: undefined;
	if (typeof id !== 'string') throw new Error('Invalid session user');

	return { id };
};

let key: Awaited<ReturnType<typeof generateSigningKey>>;
let asked: string[];
let events: AuditEvent[];
let isDown: boolean;
let jwksUri: string;

beforeEach(async () => {
	key = await generateSigningKey();
	asked = [];
	events = [];
	isDown = false;
	jwksUri = `${ISSUER}/oauth2/jwks`;
	const provider = async (input: string | URL | Request) => {
		const address = input instanceof Request ? input.url : String(input);
		asked.push(address);
		if (isDown) throw new Error('Nobody answers');

		return Response.json(
			address.endsWith('openid-configuration')
				? { issuer: ISSUER, jwks_uri: jwksUri }
				: { keys: [toPublicJwk(key)] }
		);
	};
	globalThis.fetch = Object.assign(provider, {
		preconnect: realFetch.preconnect
	});
});
afterEach(() => {
	globalThis.fetch = realFetch;
});

const start = (authSessionStore?: AuthSessionStore<User>) =>
	auth<User>({
		audit: {
			getUserId: ({ id }) => id,
			onAuditEvent: (event) => {
				events.push(event);
			}
		},
		authSessionStore,
		cleanupIntervalMs: false,
		providersConfiguration: {
			absolutejs: {
				credentials: {
					baseURL: 'acme.signin.example',
					clientId: CLIENT,
					clientSecret: 'secret',
					redirectUri: 'https://app.example/oauth2/callback'
				},
				scope: ['openid']
			}
		}
	});
const tell = async (app: Awaited<ReturnType<typeof start>>, token: string) =>
	(
		await app.handle(
			new Request('https://app.example/oauth2/backchannel-logout', {
				body: new URLSearchParams({ logout_token: token }),
				method: 'POST'
			})
		)
	).status;
const notice = (sub: string, now = Date.now()) =>
	mintLogoutToken({
		clientId: CLIENT,
		config: { issuer: ISSUER, signingKey: key },
		now,
		sub
	});
const claims = (change: Record<string, unknown> = {}) => ({
	aud: CLIENT,
	events: { 'http://schemas.openid.net/event/backchannel-logout': {} },
	iat: Math.floor(Date.now() / 1000),
	iss: ISSUER,
	sub: 'ann',
	...change
});
const save = async (
	store: AuthSessionStore<User>,
	oauthSubject: string,
	signInMethod?: string
) => {
	const id = crypto.randomUUID();
	await store.setSession(id, {
		expiresAt: Date.now() + MINUTE_MS,
		oauthSubject,
		signInMethod,
		user: { id: `local-${oauthSubject}` }
	});

	return id;
};
const saveUnfinished = async (
	store: AuthSessionStore<User>,
	oauthSubject: string
) => {
	const id = crypto.randomUUID();
	await store.setUnregisteredSession(id, {
		expiresAt: Date.now() + MINUTE_MS,
		oauthSubject
	});

	return id;
};

const signsOutOnlyThem = async (store: AuthSessionStore<User>) => {
	const [ann, bob, elsewhere] = [
		`ann-${crypto.randomUUID()}`,
		`bob-${crypto.randomUUID()}`,
		'google'
	];
	const app = await start(store);
	const ended = [
		await save(store, ann, 'absolutejs'),
		await save(store, ann)
	];
	const kept = [
		await save(store, bob, 'absolutejs'),
		await save(store, ann, elsewhere)
	];
	const unfinished = await saveUnfinished(store, ann);
	const otherUnfinished = await saveUnfinished(store, bob);

	expect(await tell(app, await notice(ann))).toBe(200);

	expect(await Promise.all(ended.map(store.getSession))).toEqual([
		undefined,
		undefined
	]);
	expect(
		(await Promise.all(kept.map(store.getSession))).map(
			(session) => session?.user.id
		)
	).toEqual([`local-${bob}`, `local-${ann}`]);
	expect(await store.getUnregisteredSession(unfinished)).toBeUndefined();
	expect(await store.getUnregisteredSession(otherUnfinished)).toBeDefined();
	expect(events.map(({ type, userId }) => [type, userId])).toEqual([
		['logout', `local-${ann}`],
		['logout', `local-${ann}`]
	]);
	// Nobody left to sign out is fine too.
	expect(await tell(app, await notice(ann))).toBe(200);
};

test('someone signed out at the provider is signed out here, and nobody else', () =>
	signsOutOnlyThem(createInMemoryAuthSessionStore<User>()));

test.skipIf(!url)('the same in Postgres', async () => {
	const setup = new SQL({ max: 1, prepare: false, url });
	const client = new SQL({ max: 2, url });
	try {
		await runMigrations({
			blocks: ['sessions'],
			client: {
				query: async (text, values) => ({
					rows: await setup.unsafe(text, values ? [...values] : [])
				})
			},
			log: () => undefined
		});
		await signsOutOnlyThem(
			createPostgresAuthSessionStore(drizzle({ client }), decodeUser)
		);
	} finally {
		await Promise.all([setup.close(), client.close()]);
	}
});

test('sessions kept in the process end as well', async () => {
	expect(await tell(await start(), await notice('ann'))).toBe(200);
});

test('only a fresh notice for this app, signed by its sign-in, is acted on', async () => {
	const store = createInMemoryAuthSessionStore<User>();
	const app = await start(store);
	const session = await save(store, 'ann', 'absolutejs');
	const stranger = await generateSigningKey();
	const now = Math.floor(Date.now() / 1000);
	const refused = await Promise.all([
		'not a token',
		await signJwt(claims(), { ...stranger, kid: key.kid }),
		await signJwt(claims(), stranger),
		await signJwt(claims({ aud: 'app_2' }), key),
		await signJwt(claims({ iss: 'https://evil.example' }), key),
		// An ID token, which any browser of theirs has seen.
		await signJwt(claims({ events: undefined, exp: now + 600 }), key),
		await signJwt(claims({ events: {} }), key),
		await signJwt(claims({ nonce: 'n' }), key),
		await signJwt(claims({ sub: undefined }), key),
		await signJwt(claims({ iat: undefined }), key),
		await signJwt(claims({ iat: now + 600 }), key),
		await signJwt(claims({ iat: now - 3_600 }), key),
		await notice('ann', Date.now() - 10 * MINUTE_MS)
	]);
	const statuses = await Promise.all(
		refused.map((token) => tell(app, token))
	);
	expect(statuses).toEqual(refused.map(() => 400));
	expect(await store.getSession(session)).toBeDefined();
	expect(asked.some((address) => !address.startsWith(ISSUER))).toBe(false);

	expect(await tell(app, await signJwt(claims({ aud: [CLIENT] }), key))).toBe(
		200
	);
	expect(await store.getSession(session)).toBeUndefined();
});

test('made-up keys do not make it ask the provider again and again', async () => {
	const app = await start();
	const stranger = await generateSigningKey();
	const token = await signJwt(claims(), stranger);
	await Array.from({ length: 5 }).reduce<Promise<unknown>>(
		(previous) => previous.then(() => tell(app, token)),
		Promise.resolve()
	);
	expect(asked).toHaveLength(2);
});

test('a provider that is down is asked again next time', async () => {
	const store = createInMemoryAuthSessionStore<User>();
	const app = await start(store);
	const session = await save(store, 'ann', 'absolutejs');
	isDown = true;
	expect(await tell(app, await notice('ann'))).toBe(400);
	expect(await store.getSession(session)).toBeDefined();
	isDown = false;
	expect(await tell(app, await notice('ann'))).toBe(200);
	expect(await store.getSession(session)).toBeUndefined();
});

test('keys somewhere else are not trusted', async () => {
	jwksUri = 'https://evil.example/jwks';
	expect(await tell(await start(), await notice('ann'))).toBe(400);
	expect(asked).toEqual([`${ISSUER}/.well-known/openid-configuration`]);
});

test('an app without an AbsoluteJS sign-in has no such address', async () => {
	const app = await auth<User>({
		cleanupIntervalMs: false,
		providersConfiguration: {}
	});
	expect(await tell(app, await notice('ann'))).toBe(404);
});
