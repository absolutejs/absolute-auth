import { afterEach, describe, expect, test } from 'bun:test';
import { Elysia } from 'elysia';
import { createInMemoryCredentialStore } from '../src/credentials/inMemoryCredentialStore';
import { auth } from '../src/index';
import { createInMemoryAuthSessionStore } from '../src/session/inMemoryStore';
import { studioTestEmail } from '../src/studioTestSession/routes';
import {
	STUDIO_TEST_SESSION_KEY_ENV,
	STUDIO_TEST_SIGNATURE_HEADER,
	createStudioTestRequest,
	signStudioTestRequest,
	type StudioTestAction
} from '../src/studioTestSession/signature';

/* An app like ~/intent: coaches, athletes and admins, each seeing a
 * different dashboard. */
type TestUser = { email: string; role: string; sub: string };

const KEY = 'k'.repeat(48);
const ROUTE = '/auth/__studio/test-session';
const ROLES = [
	{ description: 'Runs a team and sees its athletes', name: 'coach' },
	{ description: 'Sees their own plan', name: 'athlete' },
	{ description: 'Manages the whole app', name: 'admin' }
];
const savedKey = process.env[STUDIO_TEST_SESSION_KEY_ENV];
const savedNodeEnv = process.env.NODE_ENV;

afterEach(() => {
	if (savedKey === undefined) delete process.env[STUDIO_TEST_SESSION_KEY_ENV];
	else process.env[STUDIO_TEST_SESSION_KEY_ENV] = savedKey;
	process.env.NODE_ENV = savedNodeEnv;
});

const buildApp = async (
	options: { key?: string | null; nodeEnv?: string; sessionDurationMs?: number } = {}
) => {
	if (options.key === null) delete process.env[STUDIO_TEST_SESSION_KEY_ENV];
	else process.env[STUDIO_TEST_SESSION_KEY_ENV] = options.key ?? KEY;
	process.env.NODE_ENV = options.nodeEnv ?? 'development';
	const users = new Map<string, TestUser>();
	const removed: string[][] = [];
	const credentialStore = createInMemoryCredentialStore();
	const authInstance = await auth<TestUser>({
		authSessionStore: createInMemoryAuthSessionStore(),
		credentials: {
			credentialStore,
			passwordPolicy: { minLength: 8 },
			getUserByEmail: (email) => users.get(email) ?? null,
			onCreateCredentialUser: ({ email }) => {
				const user = { email, role: 'athlete', sub: `user:${email}` };
				users.set(email, user);

				return user;
			},
			onSendEmail: () => undefined
		},
		providersConfiguration: {},
		studioTestSession: {
			roles: ROLES,
			provisionTestUser: ({ email, role }) => {
				const user = users.get(email) ?? { email, role, sub: `user:${email}` };
				users.set(email, user);

				return user;
			},
			removeTestUsers: ({ emails }) => {
				removed.push(emails);
				for (const email of emails) users.delete(email);
			},
			...(options.sessionDurationMs === undefined
				? {}
				: { sessionDurationMs: options.sessionDurationMs })
		},
		getUser: (sub) => [...users.values()].find((user) => user.sub === sub) ?? null
	});
	// A page each role sees differently, as the AI would check it.
	const app = new Elysia()
		.use(authInstance)
		.get('/dashboard', ({ protectRoute }) =>
			protectRoute((user) => ({ role: user.role, sees: `${user.role} dashboard` }))
		);

	return { app, removed, users };
};

type Handler = { handle: (request: Request) => Promise<Response> };

const send = (
	app: Handler,
	body: Record<string, unknown>,
	signature: string | null
) =>
	app.handle(
		new Request(`http://localhost${ROUTE}`, {
			body: JSON.stringify(body),
			headers: {
				'content-type': 'application/json',
				...(signature === null ? {} : { [STUDIO_TEST_SIGNATURE_HEADER]: signature })
			},
			method: 'POST'
		})
	);

const signed = (action: StudioTestAction, role?: string, key = KEY) =>
	createStudioTestRequest(key, { action, ...(role === undefined ? {} : { role }) });

const cookieFrom = (response: Response) =>
	(response.headers.get('set-cookie') ?? '').split(';')[0] ?? '';

const dashboard = (app: Handler, cookie: string) =>
	app.handle(new Request('http://localhost/dashboard', { headers: { cookie } }));

describe('Studio test sessions: each of the app\'s roles', () => {
	test('lists the app\'s own roles to Studio', async () => {
		const { app } = await buildApp();
		const { body, signature } = signed('roles');
		const response = await send(app, body, signature);
		expect(response.status).toBe(200);
		expect(await response.json()).toEqual({ roles: ROLES });
	});

	test('signs in as a coach, an athlete and an admin, each seeing their own page', async () => {
		const { app, users } = await buildApp();
		const signIn = async (role: string) => {
			const { body, signature } = signed('session', role);
			const response = await send(app, body, signature);
			const { email } = await response.json();
			const page = await dashboard(app, cookieFrom(response));

			return { email, page: await page.json(), pageStatus: page.status, status: response.status };
		};
		const results = await Promise.all(['coach', 'athlete', 'admin'].map(signIn));
		expect(results).toEqual(
			['coach', 'athlete', 'admin'].map((role) => ({
				email: studioTestEmail(role),
				page: { role, sees: `${role} dashboard` },
				pageStatus: 200,
				status: 200
			}))
		);
		// One test identity per role, never anyone else.
		expect([...users.keys()].sort()).toEqual(
			['admin', 'athlete', 'coach'].map(studioTestEmail).sort()
		);
	});

	test('the test identities are never real addresses', () => {
		for (const role of ['coach', 'Team Admin', '../x'])
			expect(studioTestEmail(role)).toMatch(/^studio-ai\+[a-z0-9-]+@studio-test\.invalid$/);
	});
});

describe('Studio test sessions: attacks (docs/plans/STUDIO_AI_TEST_ACCOUNT_PLAN.md in PAAS)', () => {
	test('A3: not mounted in production, even with a key', async () => {
		const { app } = await buildApp({ nodeEnv: 'production' });
		const { body, signature } = signed('session', 'admin');
		expect((await send(app, body, signature)).status).toBe(404);
	});

	test('A3: not mounted without a key, or with a short one', async () => {
		const statuses = await Promise.all(
			[null, 'short'].map(async (key) => {
				const { app } = await buildApp({ key });
				const { body, signature } = signed('session', 'admin');

				return (await send(app, body, signature)).status;
			})
		);
		expect(statuses).toEqual([404, 404]);
	});

	test('A5: a signed request works once', async () => {
		const { app } = await buildApp();
		const { body, signature } = signed('session', 'coach');
		expect((await send(app, body, signature)).status).toBe(200);
		expect((await send(app, body, signature)).status).toBe(401);
	});

	test('A6: an expired request, or one dated too far ahead, is refused', async () => {
		const { app } = await buildApp();
		const old = createStudioTestRequest(KEY, { action: 'session', role: 'coach' }, Date.now() - 120_000);
		expect((await send(app, old.body, old.signature)).status).toBe(401);
		const ahead = createStudioTestRequest(KEY, { action: 'session', role: 'coach' }, Date.now() + 600_000);
		expect((await send(app, ahead.body, ahead.signature)).status).toBe(401);
	});

	test('A7: a missing, malformed or wrong-key signature is refused', async () => {
		const { app } = await buildApp();
		const { body } = signed('session', 'admin');
		expect((await send(app, body, null)).status).toBe(401);
		expect((await send(app, body, 'nothex')).status).toBe(401);
		const forged = signStudioTestRequest('x'.repeat(48), body);
		expect((await send(app, body, forged)).status).toBe(401);
	});

	test('A7: a signature for one role does not open another', async () => {
		const { app } = await buildApp();
		const { body, signature } = signed('session', 'athlete');
		expect(
			(await send(app, { ...body, role: 'admin' }, signature)).status
		).toBe(401);
	});

	test('A8: no way to name a person: extra fields are refused', async () => {
		const { app } = await buildApp();
		const { body } = signed('session', 'admin');
		const withEmail = { ...body, email: 'owner@example.com' };
		const signature = signStudioTestRequest(KEY, body);
		const response = await send(app, withEmail, signature);
		expect(response.status).toBe(422);
	});

	test('A9: a role the app does not list is refused', async () => {
		const { app } = await buildApp();
		const { body, signature } = signed('session', 'superuser');
		expect((await send(app, body, signature)).status).toBe(400);
	});

	test('A14: the session ends at its duration', async () => {
		const { app } = await buildApp({ sessionDurationMs: 50 });
		const { body, signature } = signed('session', 'coach');
		const cookie = cookieFrom(await send(app, body, signature));
		expect((await dashboard(app, cookie)).status).toBe(200);
		await Bun.sleep(80);
		expect((await dashboard(app, cookie)).status).not.toBe(200);
	});

	test('A14: Remove deletes every test user', async () => {
		const { app, removed, users } = await buildApp();
		const session = signed('session', 'admin');
		await send(app, session.body, session.signature);
		const removal = signed('remove');
		expect((await send(app, removal.body, removal.signature)).status).toBe(200);
		expect(removed).toEqual([ROLES.map(({ name }) => studioTestEmail(name))]);
		expect(users.size).toBe(0);
	});

	test('A15: the test account cannot sign in through the app\'s own form', async () => {
		const { app } = await buildApp();
		const { body, signature } = signed('session', 'admin');
		await send(app, body, signature);
		const login = await app.handle(
			new Request('http://localhost/auth/credentials/login', {
				body: JSON.stringify({ email: studioTestEmail('admin'), password: 'anything-at-all' }),
				headers: { 'content-type': 'application/json' },
				method: 'POST'
			})
		);
		expect(login.status).not.toBe(200);
	});
});
