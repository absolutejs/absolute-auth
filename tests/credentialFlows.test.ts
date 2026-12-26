import { recoveryWork } from './recoveryWork';
import { describe, expect, spyOn, test } from 'bun:test';
import type {
	CredentialEmailMessage,
	CredentialsConfig
} from '../src/credentials/config';
import { verifyPassword } from '../src/crypto';
import { createCredentialsApi } from '../src/credentials/api';
import { createInMemoryCredentialStore } from '../src/credentials/inMemoryCredentialStore';

type TestUser = {
	email: string;
	sub: string;
};

const buildHarness = (overrides: Partial<CredentialsConfig<TestUser>> = {}) => {
	const credentialStore = createInMemoryCredentialStore();
	const sent: CredentialEmailMessage[] = [];
	const users = new Map<string, TestUser>();
	const work = recoveryWork();
	const config: CredentialsConfig<TestUser> = {
		credentialStore,
		passwordPolicy: { minLength: 8 },
		recoveryDelivery: work.delivery,
		getUserByEmail: (email) => users.get(email) ?? null,
		onCreateCredentialUser: ({ email }) => {
			const user: TestUser = { email, sub: `user:${email}` };
			users.set(email, user);

			return user;
		},
		onSendEmail: (message) => {
			sent.push(message);
		},
		...overrides
	};
	const app = createCredentialsApi(config);

	return { app, credentialStore, sent, users, work };
};

const postJson = (
	app: { handle: (request: Request) => Promise<Response> },
	path: string,
	body: unknown
) =>
	app.handle(
		new Request(`http://localhost${path}`, {
			body: JSON.stringify(body),
			headers: { 'content-type': 'application/json' },
			method: 'POST'
		})
	);

const registerUser = (
	app: { handle: (request: Request) => Promise<Response> },
	email: string,
	password: string
) => postJson(app, '/auth/register', { email, password });

describe('credential registration + verification flow', () => {
	test('registers, emails a token, and verifies the email', async () => {
		const { app, credentialStore, sent } = buildHarness();

		const registered = await registerUser(
			app,
			'New@Example.com',
			'supersecret'
		);

		expect(registered.status).toBe(201);
		expect(sent).toHaveLength(1);
		expect(sent[0]?.type).toBe('verify_email');

		const before =
			await credentialStore.getCredentialByEmail('new@example.com');
		expect(before?.emailVerified).toBe(false);

		const verified = await postJson(app, '/auth/verify-email', {
			token: sent[0]?.token ?? ''
		});

		expect(verified.status).toBe(200);
		const after =
			await credentialStore.getCredentialByEmail('new@example.com');
		expect(after?.emailVerified).toBe(true);
	});

	test('rejects weak passwords, and reveals duplicates when opted in', async () => {
		// revealRegistrationConflicts:true opts into the explicit 409. The
		// enumeration-safe default (a duplicate returns the same generic
		// response as a new signup) is covered in credentialHardening.test.ts.
		const { app } = buildHarness({ revealRegistrationConflicts: true });

		const weak = await registerUser(app, 'a@b.com', 'short');
		expect(weak.status).toBe(400);

		const first = await registerUser(app, 'dup@b.com', 'supersecret');
		expect(first.status).toBe(201);

		const second = await registerUser(app, 'dup@b.com', 'supersecret');
		expect(second.status).toBe(409);
	});

	test('rejects an invalid verification token', async () => {
		const { app } = buildHarness();

		const response = await postJson(app, '/auth/verify-email', {
			token: 'not-a-real-token'
		});

		expect(response.status).toBe(400);
	});
});

describe('credential login', () => {
	test('authenticates valid credentials and sets a session cookie', async () => {
		const { app } = buildHarness();
		await registerUser(app, 'login@example.com', 'supersecret');

		const response = await postJson(app, '/auth/login', {
			email: 'login@example.com',
			password: 'supersecret'
		});

		expect(response.status).toBe(200);
		expect(response.headers.get('set-cookie') ?? '').toContain(
			'user_session_id'
		);
	});

	test('rejects an incorrect password', async () => {
		const { app } = buildHarness();
		await registerUser(app, 'login@example.com', 'supersecret');

		const response = await postJson(app, '/auth/login', {
			email: 'login@example.com',
			password: 'wrongpassword'
		});

		expect(response.status).toBe(401);
	});

	test('flags a compromised password at login when enabled', async () => {
		const { app } = buildHarness({ checkBreachesOnLogin: true });
		await registerUser(app, 'breached@example.com', 'password');

		// SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
		const spy = spyOn(globalThis, 'fetch').mockResolvedValue(
			new Response('1E4C9B93F3F0682250B6CF8331B7EE68FD8:42')
		);
		const response = await postJson(app, '/auth/login', {
			email: 'breached@example.com',
			password: 'password'
		});
		spy.mockRestore();

		expect(response.status).toBe(200);
		expect(await response.json()).toMatchObject({
			passwordCompromised: true,
			status: 'authenticated'
		});
	});

	test('returns mfa_required when a factor is enrolled', async () => {
		const { app } = buildHarness({ isMfaRequired: () => true });
		await registerUser(app, 'mfa@example.com', 'supersecret');

		const response = await postJson(app, '/auth/login', {
			email: 'mfa@example.com',
			password: 'supersecret'
		});

		expect(response.status).toBe(200);
		expect(await response.json()).toMatchObject({ status: 'mfa_required' });
	});

	/* Any client can send a CDN's address header to an app with no CDN in
	 * front of it. The address feeds MFA and risk decisions, so it is read
	 * only from the header the consumer names. */
	test('trusts a CDN client-address header only when the consumer names it', async () => {
		const seen: (string | undefined)[] = [];
		const login = async (clientIpHeader?: string) => {
			const { app } = buildHarness({
				...(clientIpHeader ? { clientIpHeader } : {}),
				isMfaRequired: (_user, context) => {
					seen.push(context?.ip);

					return false;
				}
			});
			await registerUser(app, 'ip@example.com', 'supersecret');
			await app.handle(
				new Request('http://localhost/auth/login', {
					body: JSON.stringify({
						email: 'ip@example.com',
						password: 'supersecret'
					}),
					headers: {
						'cf-connecting-ip': '6.6.6.6',
						'content-type': 'application/json',
						'do-connecting-ip': '7.7.7.7',
						'x-forwarded-for': '203.0.113.9, 10.0.0.1'
					},
					method: 'POST'
				})
			);
		};
		await login();
		await login('cf-connecting-ip');
		expect(seen).toEqual(['203.0.113.9', '6.6.6.6']);
	});
});

describe('password reset flow', () => {
	test('does not treat a pending registration as a recoverable account', async () => {
		const { app, sent, work } = buildHarness({
			requireEmailVerification: true
		});
		await registerUser(app, 'pending-reset@example.com', 'originalpass');

		const requested = await postJson(app, '/auth/reset-password/request', {
			email: 'pending-reset@example.com'
		});
		await work.drain();
		expect(requested.status).toBe(200);
		expect(sent.some((message) => message.type === 'reset_password')).toBe(
			false
		);
	});

	test('rotates the password and invalidates the old one', async () => {
		const { app, sent, work } = buildHarness();
		await registerUser(app, 'reset@example.com', 'originalpass');

		const requested = await postJson(app, '/auth/reset-password/request', {
			email: 'reset@example.com'
		});
		await work.drain();
		expect(requested.status).toBe(200);

		const resetMessage = sent.find(
			(message) => message.type === 'reset_password'
		);
		expect(resetMessage).toBeDefined();

		// A password that is refused leaves the link working.
		const refused = await postJson(app, '/auth/reset-password', {
			password: 'x',
			token: resetMessage?.token ?? ''
		});
		expect(refused.status).toBe(400);

		const confirmed = await postJson(app, '/auth/reset-password', {
			password: 'brandnewpass',
			token: resetMessage?.token ?? ''
		});
		expect(confirmed.status).toBe(200);

		const oldLogin = await postJson(app, '/auth/login', {
			email: 'reset@example.com',
			password: 'originalpass'
		});
		expect(oldLogin.status).toBe(401);

		const newLogin = await postJson(app, '/auth/login', {
			email: 'reset@example.com',
			password: 'brandnewpass'
		});
		expect(newLogin.status).toBe(200);
	});
});

describe('an account with no password yet', () => {
	test('sets its first password through a reset link', async () => {
		const { app, sent, users, work } = buildHarness();
		// Imported from another platform, or signed up with Google: a user,
		// no credential.
		users.set('imported@example.com', {
			email: 'imported@example.com',
			sub: 'user:imported'
		});

		const requested = await postJson(app, '/auth/reset-password/request', {
			email: 'Imported@Example.com'
		});
		await work.drain();
		expect(requested.status).toBe(200);
		const link = sent.find((message) => message.type === 'reset_password');
		expect(link?.email).toBe('imported@example.com');

		const confirmed = await postJson(app, '/auth/reset-password', {
			password: 'firstpassword',
			token: link?.token ?? ''
		});
		expect(confirmed.status).toBe(200);
		const login = await postJson(app, '/auth/login', {
			email: 'imported@example.com',
			password: 'firstpassword'
		});
		expect(login.status).toBe(200);
	});

	test('cannot be claimed by registering its email', async () => {
		const { app, credentialStore, users } = buildHarness();
		users.set('imported@example.com', {
			email: 'imported@example.com',
			sub: 'user:imported'
		});

		const registered = await registerUser(
			app,
			'imported@example.com',
			'attackerpass'
		);
		expect(registered.status).toBe(201);
		expect(
			await credentialStore.getCredentialByEmail('imported@example.com')
		).toBeUndefined();
		const login = await postJson(app, '/auth/login', {
			email: 'imported@example.com',
			password: 'attackerpass'
		});
		expect(login.status).toBe(401);
	});

	test('an unknown email still gets no link and the same answer', async () => {
		const { app, sent, work } = buildHarness();
		const requested = await postJson(app, '/auth/reset-password/request', {
			email: 'nobody@example.com'
		});
		await work.drain();
		expect(requested.status).toBe(200);
		expect(sent).toHaveLength(0);
	});
});

describe('registration session behavior', () => {
	test('auto-logs in on registration by default', async () => {
		const { app } = buildHarness();

		const response = await registerUser(
			app,
			'auto@example.com',
			'supersecret'
		);

		expect(response.status).toBe(201);
		expect(response.headers.get('set-cookie') ?? '').toContain(
			'user_session_id'
		);
	});

	test('requireEmailVerification defers account creation until verified', async () => {
		const { app, sent, users } = buildHarness({
			requireEmailVerification: true
		});

		const registered = await registerUser(
			app,
			'verify-first@example.com',
			'supersecret'
		);
		expect(registered.status).toBe(201);
		expect(registered.headers.get('set-cookie') ?? '').not.toContain(
			'user_session_id'
		);
		expect(await registered.json()).toMatchObject({
			status: 'verification_required'
		});
		expect(users.has('verify-first@example.com')).toBe(false);

		const blocked = await postJson(app, '/auth/login', {
			email: 'verify-first@example.com',
			password: 'supersecret'
		});
		// There is no account to distinguish from an unknown email yet.
		expect(blocked.status).toBe(401);

		const token =
			sent.find((message) => message.type === 'verify_email')?.token ??
			'';
		const verified = await postJson(app, '/auth/verify-email', { token });
		expect(verified.status).toBe(200);
		expect(users.has('verify-first@example.com')).toBe(true);

		const allowed = await postJson(app, '/auth/login', {
			email: 'verify-first@example.com',
			password: 'supersecret'
		});
		expect(allowed.status).toBe(200);
	});

	test('prompts only with a correct pending password after a single check', async () => {
		let checks = 0;
		const { app, users } = buildHarness({
			promptPendingVerification: true,
			requireEmailVerification: true,
			passwordVerifier: async (plain, stored) => {
				checks += 1;

				return verifyPassword(plain, stored);
			}
		});
		const email = 'pending@example.com';
		const password = 'supersecret';
		await registerUser(app, email, password);
		const wrong = await postJson(app, '/auth/login', {
			email,
			password: 'wrong'
		});
		expect(checks).toBe(1);
		const missing = await postJson(app, '/auth/login', {
			email: 'unknown@example.com',
			password: 'wrong'
		});
		expect(wrong.status).toBe(401);
		expect(missing.status).toBe(wrong.status);
		expect(await missing.text()).toBe(await wrong.text());

		const pending = await postJson(app, '/auth/login', { email, password });
		expect(checks).toBe(2);
		expect(pending.status).toBe(403);
		expect(await pending.json()).toEqual({ status: 'email_not_verified' });
		expect(pending.headers.get('set-cookie') ?? '').not.toContain(
			'user_session_id'
		);
		expect(users.size).toBe(0);
	});

	test('preserves signup fields until verification-time account creation', async () => {
		let captured: Record<string, unknown> | undefined;
		const { app, sent } = buildHarness({
			requireEmailVerification: true,
			onCreateCredentialUser: (identity) => {
				captured = identity;

				return { email: identity.email, sub: 'user:deferred-extra' };
			}
		});

		await postJson(app, '/auth/register', {
			email: 'deferred-extra@example.com',
			family_name: 'Lovelace',
			given_name: 'Ada',
			password: 'supersecret'
		});
		expect(captured).toBeUndefined();

		await postJson(app, '/auth/verify-email', {
			token: sent[0]?.token ?? ''
		});
		expect(captured?.given_name).toBe('Ada');
		expect(captured?.family_name).toBe('Lovelace');
	});

	test('keeps a failed verification-time account creation retryable', async () => {
		let attempts = 0;
		const { app, sent, users } = buildHarness({
			requireEmailVerification: true,
			onCreateCredentialUser: ({ email }) => {
				attempts += 1;
				if (attempts === 1)
					throw new Error('temporary user-store failure');
				const user = { email, sub: `user:${email}` };
				users.set(email, user);

				return user;
			}
		});
		await registerUser(app, 'retry@example.com', 'supersecret');

		const failed = await postJson(app, '/auth/verify-email', {
			token: sent[0]?.token ?? ''
		});
		expect(failed.status).toBe(500);
		expect(users.has('retry@example.com')).toBe(false);

		await postJson(app, '/auth/verify-email/request', {
			email: 'retry@example.com'
		});
		const retried = await postJson(app, '/auth/verify-email', {
			token: sent.at(-1)?.token ?? ''
		});
		expect(retried.status).toBe(200);
		expect(users.has('retry@example.com')).toBe(true);
	});

	test('never lets the password of an unfinished sign-up into an account made another way', async () => {
		const { app, sent, users, work } = buildHarness({
			requireEmailVerification: true
		});
		const email = 'jude@example.com';
		const logIn = (password: string) =>
			postJson(app, '/auth/login', { email, password });
		await registerUser(app, email, 'chosen by a stranger');
		// Then the real person arrives through Google, their company or a directory.
		users.set(email, { email, sub: 'user:jude' });

		const confirmed = await postJson(app, '/auth/verify-email', {
			token: sent[0]?.token ?? ''
		});
		expect(confirmed.status).toBe(409);
		expect((await logIn('chosen by a stranger')).ok).toBe(false);

		// The owner of the inbox can still choose a password of their own.
		await postJson(app, '/auth/reset-password/request', { email });
		await work.drain();
		expect(sent.at(-1)?.type).toBe('reset_password');
		await postJson(app, '/auth/reset-password', {
			password: 'chosen by jude',
			token: sent.at(-1)?.token ?? ''
		});
		expect((await logIn('chosen by a stranger')).ok).toBe(false);
		expect((await logIn('chosen by jude')).ok).toBe(true);
	});

	test('passes extra signup fields through to onCreateCredentialUser', async () => {
		let captured: Record<string, unknown> | undefined;
		const config: CredentialsConfig<TestUser> = {
			credentialStore: createInMemoryCredentialStore(),
			passwordPolicy: { minLength: 8 },
			getUserByEmail: async () => null,
			onCreateCredentialUser: (identity) => {
				captured = identity;

				return { email: identity.email, sub: 'user:extra' };
			},
			onSendEmail: () => undefined
		};
		const app = createCredentialsApi(config);

		await postJson(app, '/auth/register', {
			email: 'extra@example.com',
			family_name: 'Lovelace',
			given_name: 'Ada',
			password: 'supersecret'
		});

		expect(captured?.given_name).toBe('Ada');
		expect(captured?.family_name).toBe('Lovelace');
	});
});
