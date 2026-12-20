import { recoveryWork } from './recoveryWork';
import { afterEach, expect, spyOn, test } from 'bun:test';
import { Elysia } from 'elysia';
import {
	auth,
	instantiateUserSession,
	generateTotp,
	hashToken,
	createInMemoryMfaStore,
	createInMemoryAuthSessionStore,
	createInMemoryPasswordlessTokenStore
} from '../src/index';
import { createInMemoryAuditSink } from '../src/audit/inMemoryAuditStore';
import { isUserSessionId } from '../src/typeGuards';

const user = { email: 'member@example.test', sub: 'member-1' };
const secret = 'JBSWY3DPEHPK3PXP';
const cookies =
	'state=oauth-state; code_verifier=oauth-verifier; auth_provider=google; auth_client=; auth_intent=login; origin_url=/admin';
let fetchMock: ReturnType<typeof spyOn> | undefined;
afterEach(() => {
	fetchMock?.mockRestore();
});
const cookieFrom = (response: Response) => {
	const cookie = response.headers
		.getSetCookie()
		.find((value) => value.startsWith('user_session_id='))
		?.split(';')[0];
	if (!cookie) throw Error('Missing session cookie');

	return cookie;
};
const sessionId = (cookie: string) => {
	const [, id] = cookie.split('=');
	if (!isUserSessionId(id)) throw Error('Invalid session ID');

	return id;
};
const build = async ({
	enrolled = true,
	gateThrows = false,
	callbackFails = false,
	getUserFails = false,
	persistent = true
} = {}) => {
	const sessions = createInMemoryAuthSessionStore<typeof user>();
	const mfaStore = createInMemoryMfaStore();
	const auditStore = createInMemoryAuditSink();
	const work = recoveryWork();
	const tokens: string[] = [];
	const codes: string[] = [];
	if (enrolled)
		await mfaStore.saveEnrollment({
			backupCodeHashes: [await hashToken('recovery-code')],
			createdAt: Date.now(),
			totpSecretCiphertext: secret,
			totpVerified: true,
			updatedAt: Date.now(),
			userId: user.sub
		});
	if (gateThrows)
		mfaStore.getEnrollment = async () => {
			throw Error('store unavailable');
		};
	fetchMock = spyOn(globalThis, 'fetch').mockImplementation(
		async () =>
			new Response(
				JSON.stringify({
					access_token: 'access',
					expires_in: 3600,
					id_token: `e30.${Buffer.from(JSON.stringify({ email: user.email, email_verified: true, sub: 'google-member' })).toString('base64url')}.sig`,
					refresh_token: 'refresh',
					token_type: 'Bearer'
				}),
				{ headers: { 'content-type': 'application/json' } }
			)
	);
	const app = new Elysia()
		.use(
			await auth({
				providersConfiguration: {
					google: {
						credentials: {
							clientId: 'test',
							clientSecret: 'test',
							redirectUri: 'http://localhost/oauth2/callback'
						},
						scope: ['openid', 'email']
					}
				},
				getUser: (id: string) =>
					!getUserFails && id === user.sub ? user : null,
				...(persistent ? { authSessionStore: sessions } : {}),
				audit: { auditStore },
				mfa: {
					challengePage: '/signin',
					mfaStore,
					getChallengeUser: () => {
						throw Error(
							'OAuth must resolve by stable ID, not email'
						);
					},
					getUserId: (member: typeof user) => member.sub
				},
				passwordless: {
					passwordlessTokenStore:
						createInMemoryPasswordlessTokenStore(),
					recoveryDelivery: work.delivery,
					getUserByEmail: () => user,
					onSendMagicLink: ({ token }) => {
						tokens.push(token);
					},
					onSendOtp: ({ code }) => {
						codes.push(code);
					}
				},
				onCallbackSuccess: async (context) => {
					await instantiateUserSession({
						...context,
						user_session_id: context.cookie.user_session_id,
						getUser: () => user,
						onNewUser: () => user
					});
					if (callbackFails)
						return new Response('failed', { status: 500 });

					return context.redirect('/admin');
				}
			})
		)
		.get('/private', ({ protectRoute }) =>
			protectRoute((member) => ({ sub: member.sub }))
		);
	const callback = () =>
		app.handle(
			new Request(
				'http://localhost/oauth2/callback?code=code&state=oauth-state',
				{ headers: { cookie: cookies } }
			)
		);
	const request = (path: string, cookie: string, body?: unknown) =>
		app.handle(
			new Request(`http://localhost${path}`, {
				headers: {
					cookie,
					...(body ? { 'content-type': 'application/json' } : {})
				},
				...(body ? { body: JSON.stringify(body), method: 'POST' } : {})
			})
		);

	return {
		app,
		auditStore,
		callback,
		codes,
		mfaStore,
		request,
		sessions,
		tokens,
		work
	};
};

for (const persistent of [true, false])
	test(`OAuth enrollment gates protected access (${persistent ? 'persistent' : 'in-memory'})`, async () => {
		const fixture = await build({ persistent });
		const response = await fixture.callback();
		const cookie = cookieFrom(response);
		expect(response.headers.get('location')).toBe(
			'/signin?mfa=required&returnUrl=%2Fadmin'
		);
		expect((await fixture.request('/private', cookie)).status).not.toBe(
			200
		);
		expect(
			await (await fixture.request('/oauth2/status', cookie)).json()
		).toMatchObject({ user: null });
		const options = await fixture.request('/auth/mfa/challenge', cookie);
		expect(options.status).toBe(200);
		expect(options.headers.get('cache-control')).toBe('no-store');
		expect(await options.json()).toMatchObject({ signInMethod: 'google' });
		expect(
			(await fixture.auditStore.list()).map((event) => event.type)
		).toEqual(['oauth_mfa_required']);
		expect(
			(
				await fixture.request('/auth/mfa/challenge', cookie, {
					code: '000000',
					factor: 'totp'
				})
			).status
		).not.toBe(200);
		expect((await fixture.request('/private', cookie)).status).not.toBe(
			200
		);
		const verified = await fixture.request('/auth/mfa/challenge', cookie, {
			code: await generateTotp({ secret }),
			factor: 'totp'
		});
		expect(verified.status).toBe(200);
		const authenticated = cookieFrom(verified);
		expect(authenticated).not.toBe(cookie);
		expect((await fixture.request('/private', authenticated)).status).toBe(
			200
		);
		expect((await fixture.request('/private', cookie)).status).not.toBe(
			200
		);
		expect(
			(
				await fixture.request('/auth/mfa/challenge', cookie, {
					code: await generateTotp({ secret }),
					factor: 'totp'
				})
			).status
		).toBe(401);
		if (persistent) {
			const saved = await fixture.sessions.getSession(
				sessionId(authenticated)
			);
			expect(saved?.accessToken).toBe('access');
			expect(saved?.refreshToken).toBe('refresh');
			expect(saved?.signInMethod).toBe('google');
		}
	});

test('unenrolled users retain ordinary Google login', async () => {
	const fixture = await build({ enrolled: false });
	const response = await fixture.callback();
	expect(response.headers.get('location')).toBe('/admin');
	expect(
		(await fixture.request('/private', cookieFrom(response))).status
	).toBe(200);
});
test('failed enrollment lookup fails closed without saving an authenticated session', async () => {
	const fixture = await build({ gateThrows: true });
	expect((await fixture.callback()).status).toBe(500);
	expect(await fixture.sessions.listSessionIds?.()).toEqual([]);
});
test('callback failure after constructing a candidate does not authenticate', async () => {
	const fixture = await build({ callbackFails: true });
	expect((await fixture.callback()).status).toBe(500);
	expect(await fixture.sessions.listSessionIds?.()).toEqual([]);
});
test('a removed user cannot complete a pending OAuth challenge', async () => {
	const fixture = await build({ getUserFails: true });
	const cookie = cookieFrom(await fixture.callback());
	expect(
		(
			await fixture.request('/auth/mfa/challenge', cookie, {
				code: await generateTotp({ secret }),
				factor: 'totp'
			})
		).status
	).toBe(401);
	expect(await fixture.sessions.listSessionIds?.()).toEqual([]);
});
test('recovery codes complete an OAuth challenge exactly once', async () => {
	const fixture = await build();
	const cookie = cookieFrom(await fixture.callback());
	const verified = await fixture.request('/auth/mfa/challenge', cookie, {
		code: 'recovery-code',
		factor: 'backup_codes'
	});
	expect(verified.status).toBe(200);
	const second = cookieFrom(await fixture.callback());
	expect(
		(
			await fixture.request('/auth/mfa/challenge', second, {
				code: 'recovery-code',
				factor: 'backup_codes'
			})
		).status
	).toBe(401);
});
test('expired OAuth challenge cannot authenticate', async () => {
	const fixture = await build();
	const cookie = cookieFrom(await fixture.callback());
	const id = sessionId(cookie);
	const pending = await fixture.sessions.getUnregisteredSession(id);
	if (!pending) throw Error('missing pending session');
	await fixture.sessions.setUnregisteredSession(id, {
		...pending,
		expiresAt: Date.now() - 1
	});
	await Promise.all(
		[
			undefined,
			{ action: 'send', factor: 'sms' },
			{ code: await generateTotp({ secret }), factor: 'totp' }
		].map(async (body) => {
			const response = await fixture.request(
				'/auth/mfa/challenge',
				cookie,
				body
			);
			expect(response.status).toBe(401);
			expect(await response.json()).toEqual({
				code: 'mfa_sign_in_required',
				message: 'No MFA challenge in progress'
			});
		})
	);
	expect(await fixture.sessions.listSessionIds?.()).toEqual([]);
});

for (const method of ['magic-link', 'otp'] as const)
	for (const persistent of [true, false])
		test(`${method} requires the enrolled factor (${persistent})`, async () => {
			const fixture = await build({ persistent });
			await fixture.request(`/auth/passwordless/${method}`, '', {
				email: user.email
			});
			await fixture.work.drain();
			const body =
				method === 'magic-link'
					? { token: fixture.tokens[0] }
					: { code: fixture.codes[0], email: user.email };
			const response = await fixture.request(
				`/auth/passwordless/${method}/verify`,
				'',
				body
			);
			expect(await response.json()).toEqual({ status: 'mfa_required' });
			const cookie = cookieFrom(response);
			const options = await fixture.request(
				'/auth/mfa/challenge',
				cookie
			);
			const challenge = await options.json();
			expect(challenge).toMatchObject({
				signInMethod: method === 'magic-link' ? 'magic_link' : 'otp'
			});
			expect(challenge.expiresInMs).toBeGreaterThan(0);
			expect(challenge.expiresAt).toBeGreaterThan(Date.now());
			expect(challenge).not.toHaveProperty('sessionInformation');
			expect(challenge).not.toHaveProperty('userIdentity');
			expect((await fixture.request('/private', cookie)).status).not.toBe(
				200
			);
			expect(
				(await fixture.auditStore.list()).map((event) => event.type)
			).toEqual(['passwordless_mfa_required']);
			const verified = await fixture.request(
				'/auth/mfa/challenge',
				cookie,
				{ code: await generateTotp({ secret }), factor: 'totp' }
			);
			expect(verified.status).toBe(200);
			expect(
				(await fixture.request('/private', cookieFrom(verified))).status
			).toBe(200);
		});
