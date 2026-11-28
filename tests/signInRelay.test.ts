import { describe, expect, test } from 'bun:test';
import { authorize } from '../src/routes/authorize';
import { callback } from '../src/routes/callback';
import {
	assertSignInRelay,
	relayDestination,
	relayState,
	type SignInRelay
} from '../src/signInRelay';
import type { ClientProviders } from '../src/types';

const PUBLIC = 'https://app.example.com';
const PREVIEW = 'https://4f6c2e1a-0000-4000-8000-000000000001.example.app';
const OTHER_TENANT = 'https://9a9a9a9a-0000-4000-8000-000000000009.example.app';
const SECRET = 'a-secret-every-copy-of-the-app-shares!!';
const allowOrigin = (origin: string) =>
	/^https:\/\/[0-9a-f-]{36}\.example\.app$/.test(origin);
/* The same app, deployed twice: the live copy and a preview. */
const publicCopy: SignInRelay = {
	allowOrigin,
	publicOrigin: PUBLIC,
	secret: SECRET,
	selfOrigin: PUBLIC
};
const previewCopy: SignInRelay = { ...publicCopy, selfOrigin: PREVIEW };

describe('the signed state', () => {
	test('a copy signs only its own address, and only for a sign-in that started there', () => {
		expect(relayState(previewCopy, 'random', PREVIEW)).not.toBe('random');
		expect(
			relayDestination(
				publicCopy,
				relayState(previewCopy, 'random', PREVIEW),
				PUBLIC
			)
		).toBe(PREVIEW);
		// A request claiming another address (a spoofed Host) gets a plain state.
		expect(relayState(previewCopy, 'random', OTHER_TENANT)).toBe('random');
		// The public copy never signs, whatever a request claims.
		expect(relayState(publicCopy, 'random', PREVIEW)).toBe('random');
		expect(relayState(publicCopy, 'random', PUBLIC)).toBe('random');
		expect(relayState(undefined, 'random', PREVIEW)).toBe('random');
	});

	test('forwards nothing unsigned, expired, changed, refused, or to itself', () => {
		const state = relayState(previewCopy, 'random', PREVIEW, 1_000);
		const [random, origin, expires, signature] = state.split('.');
		const forged = [
			random,
			Buffer.from(OTHER_TENANT).toString('base64url'),
			expires,
			signature
		].join('.');
		expect(relayDestination(publicCopy, forged, PUBLIC, 2_000)).toBeNull();
		expect(
			relayDestination(
				{
					...publicCopy,
					secret: 'another-apps-secret-of-enough-length!!'
				},
				state,
				PUBLIC,
				2_000
			)
		).toBeNull();
		expect(
			relayDestination(publicCopy, state, PUBLIC, 1_000 + 10 * 60_000 + 1)
		).toBeNull();
		expect(
			relayDestination(
				{ ...publicCopy, allowOrigin: () => false },
				state,
				PUBLIC,
				2_000
			)
		).toBeNull();
		expect(
			relayDestination(
				publicCopy,
				[random, origin, '99999999999999', signature].join('.'),
				PUBLIC,
				2_000
			)
		).toBeNull();
		expect(
			relayDestination(publicCopy, 'plain-state', PUBLIC, 2_000)
		).toBeNull();
		// The copy a state names finishes it itself (no redirect to itself).
		expect(relayDestination(previewCopy, state, PREVIEW, 2_000)).toBeNull();
	});

	test('one copy answering at two addresses (public domain and alias) forwards between them', () => {
		// The live site serves both app.example.com and its platform alias.
		const ALIAS = 'https://app-12345678.example.app';
		const live: SignInRelay = {
			...publicCopy,
			selfOrigin: ALIAS,
			allowOrigin: (origin) => origin === ALIAS
		};
		const state = relayState(live, 'random', ALIAS);
		expect(state).not.toBe('random');
		// Back at the public domain: on to the alias, the same copy.
		expect(relayDestination(live, state, PUBLIC)).toBe(ALIAS);
		// At the alias: finished there.
		expect(relayDestination(live, state, ALIAS)).toBeNull();
		// A sign-in started at the public domain is never relayed.
		expect(relayState(live, 'random', PUBLIC)).toBe('random');
	});

	test('a state signed for another app never verifies here, even with the same secret', () => {
		const otherApp: SignInRelay = {
			...previewCopy,
			publicOrigin: 'https://other-app.example.com'
		};
		const state = relayState(otherApp, 'random', PREVIEW);
		expect(
			relayDestination(
				{ ...otherApp, selfOrigin: otherApp.publicOrigin },
				state,
				otherApp.publicOrigin
			)
		).toBe(PREVIEW);
		expect(relayDestination(publicCopy, state, PUBLIC)).toBeNull();
	});

	test('whoever holds the secret still cannot send a code where allowOrigin refuses', () => {
		// A preview's code holds the secret and signs an address of its choosing.
		const rogue: SignInRelay = {
			...previewCopy,
			selfOrigin: 'https://evil.test',
			allowOrigin: () => true
		};
		const state = relayState(rogue, 'random', 'https://evil.test');
		expect(state).not.toBe('random');
		// The public copy's own allowOrigin refuses it.
		expect(relayDestination(publicCopy, state, PUBLIC)).toBeNull();
	});

	test('a relay that could not be safe is refused at setup', () => {
		expect(() =>
			assertSignInRelay({ ...publicCopy, secret: 'short' })
		).toThrow('at least 32');
		expect(() =>
			assertSignInRelay({
				...publicCopy,
				publicOrigin: 'app.example.com'
			})
		).toThrow('origin');
		expect(() =>
			assertSignInRelay({
				...publicCopy,
				selfOrigin: 'https://x.example.app/path'
			})
		).toThrow('origin');
	});
});

const signedIn: string[] = [];
const provider: ClientProviders = {
	google: {
		entries: {
			'': {
				clientName: undefined,
				providerInstance: {
					createAuthorizationUrl: async ({
						state
					}: {
						state: string;
					}) =>
						new URL(
							`https://accounts.example/auth?redirect_uri=${encodeURIComponent(`${PUBLIC}/oauth2/callback`)}&state=${encodeURIComponent(state)}`
						),
					validateAuthorizationCode: async () => ({
						accessToken: 'access-token',
						expiresAt: Date.now() + 60_000,
						userIdentity: { email: 'person@example.com' }
					})
				},
				scope: ['openid', 'email']
			}
		},
		isSingleClient: true
	}
};
const authorizeOn = (relay: SignInRelay) =>
	authorize({
		clientProviders: provider,
		signInRelay: relay,
		onAuthorizeError: () => undefined,
		onAuthorizeSuccess: () => undefined
	});
const callbackOn = (relay: SignInRelay, name: string) =>
	callback<{ sub: string }>({
		clientProviders: provider,
		signInRelay: relay,
		onCallbackError: () => undefined,
		onCallbackSuccess: ({ redirect }) => {
			signedIn.push(name);

			return redirect('/');
		}
	});
const startAt = async (relay: SignInRelay, headers: Record<string, string>) => {
	const response = await authorizeOn(relay).handle(
		new Request('http://10.0.0.5:46048/oauth2/google/authorization', {
			headers
		})
	);
	const location = new URL(response.headers.get('location') ?? 'http://none');
	const cookies = response.headers
		.getSetCookie()
		.map((cookie) => cookie.split(';')[0])
		.join('; ');

	return { cookies, state: location.searchParams.get('state') ?? '' };
};

describe('a sign-in started on a preview', () => {
	test('comes back to the public address and is sent on to the preview, which finishes it', async () => {
		const started = await startAt(previewCopy, {
			host: new URL(PREVIEW).host,
			'x-forwarded-proto': 'https'
		});
		expect(relayDestination(publicCopy, started.state, PUBLIC)).toBe(
			PREVIEW
		);
		const query = `?code=provider-code&state=${encodeURIComponent(started.state)}&scope=email`;

		// A stale cookie from an abandoned sign-in on the public address doesn't hold it up.
		const returned = await callbackOn(publicCopy, 'public').handle(
			new Request(`${PUBLIC}/oauth2/callback${query}`, {
				headers: { cookie: 'state=stale-from-earlier' }
			})
		);
		expect(returned.status).toBe(302);
		expect(returned.headers.get('location')).toBe(
			`${PREVIEW}/oauth2/callback${query}`
		);

		// The preview, with its own cookies, finishes it (no redirect to itself).
		const finished = await callbackOn(previewCopy, 'preview').handle(
			new Request(`${PREVIEW}/oauth2/callback${query}`, {
				headers: { cookie: started.cookies }
			})
		);
		expect(finished.status).toBe(302);
		expect(finished.headers.get('location')).toBe('/');
		expect(signedIn).toContain('preview');
		expect(signedIn).not.toContain('public');
	});
});

describe('the attack the relay must not open', () => {
	test("a spoofed address at the public sign-in gets a plain state, so the victim's code is never forwarded", async () => {
		// The attacker starts a sign-in on the public copy, claiming a preview
		// address they can read, and keeps the cookies it sets.
		const claims = [
			{
				host: new URL(PUBLIC).host,
				'x-forwarded-host': new URL(OTHER_TENANT).host,
				'x-forwarded-proto': 'https'
			},
			{ host: new URL(OTHER_TENANT).host, 'x-forwarded-proto': 'https' }
		];
		const outcomes = await Promise.all(
			claims.map(async (headers) => {
				const attacker = await startAt(publicCopy, headers);
				// The victim follows the attacker's provider link; the provider
				// returns to the public address, where the victim has no cookies.
				const victimReturn = await callbackOn(
					publicCopy,
					'public'
				).handle(
					new Request(
						`${PUBLIC}/oauth2/callback?code=victim-code&state=${encodeURIComponent(attacker.state)}`
					)
				);

				return {
					destination: relayDestination(
						publicCopy,
						attacker.state,
						PUBLIC
					),
					location: victimReturn.headers.get('location'),
					status: victimReturn.status
				};
			})
		);
		expect(outcomes).toEqual(
			claims.map(() => ({
				destination: null,
				location: null,
				status: 400
			}))
		);
	});

	test('a preview copy signs only its own address, whatever a request claims', async () => {
		const spoofed = await startAt(previewCopy, {
			host: new URL(OTHER_TENANT).host,
			'x-forwarded-proto': 'https'
		});
		expect(relayDestination(publicCopy, spoofed.state, PUBLIC)).toBeNull();
	});
});
