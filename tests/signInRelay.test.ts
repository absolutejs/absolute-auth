import { describe, expect, test } from 'bun:test';
import { authorize } from '../src/routes/authorize';
import { callback } from '../src/routes/callback';
import type { ClientProviders } from '../src/types';
import {
	assertSignInRelay,
	relayDestination,
	relayState,
	type SignInRelay
} from '../src/signInRelay';

const PREVIEW = 'https://4f6c2e1a-0000-4000-8000-000000000001.example.app';
const relay: SignInRelay = {
	publicOrigin: 'https://app.example.com',
	secret: 'a-secret-every-copy-of-the-app-shares!!',
	allowOrigin: (origin) =>
		/^https:\/\/[0-9a-f-]{36}\.example\.app$/.test(origin)
};

describe('the signed state', () => {
	test('names an allowed address; the public one gets a plain state', () => {
		expect(relayState(relay, 'random', 'https://app.example.com')).toBe(
			'random'
		);
		expect(relayState(relay, 'random', 'https://elsewhere.test')).toBe(
			'random'
		);
		expect(relayState(undefined, 'random', PREVIEW)).toBe('random');
		const state = relayState(relay, 'random', PREVIEW, 1_000);
		expect(state.startsWith('random.')).toBe(true);
		expect(relayDestination(relay, state, 2_000)).toBe(PREVIEW);
	});

	test('forwards nothing it did not sign, nothing expired, nowhere not allowed', () => {
		const state = relayState(relay, 'random', PREVIEW, 1_000);
		const [random, origin, expires] = state.split('.');
		// Another address, re-signed with a guess.
		const forged = [
			random,
			Buffer.from('https://evil.test').toString('base64url'),
			expires,
			'x'
		].join('.');
		expect(relayDestination(relay, forged, 2_000)).toBeNull();
		// Signed by another app.
		expect(
			relayDestination(
				{ ...relay, secret: 'another-apps-secret-of-enough-length!!' },
				state,
				2_000
			)
		).toBeNull();
		// Too late.
		expect(
			relayDestination(relay, state, 1_000 + 10 * 60_000 + 1)
		).toBeNull();
		// No longer allowed.
		expect(
			relayDestination(
				{ ...relay, allowOrigin: () => false },
				state,
				2_000
			)
		).toBeNull();
		// Changed after signing.
		expect(
			relayDestination(
				relay,
				[random, origin, '99999999999999', state.split('.')[3]].join(
					'.'
				),
				2_000
			)
		).toBeNull();
		expect(relayDestination(relay, 'plain-state', 2_000)).toBeNull();
	});

	test('a relay that could not be safe is refused at setup', () => {
		expect(() => assertSignInRelay({ ...relay, secret: 'short' })).toThrow(
			'at least 32'
		);
		expect(() =>
			assertSignInRelay({ ...relay, publicOrigin: 'app.example.com' })
		).toThrow('origin');
	});
});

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
							`https://accounts.example/auth?redirect_uri=${encodeURIComponent('https://app.example.com/oauth2/callback')}&state=${encodeURIComponent(state)}`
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

describe('a sign-in started on a preview', () => {
	test('leaves with a signed state, comes back to the public address, and is sent on to the preview', async () => {
		const start = authorize({
			clientProviders: provider,
			signInRelay: relay,
			onAuthorizeError: () => undefined,
			onAuthorizeSuccess: () => undefined
		});
		const leaving = await start.handle(
			new Request('http://10.0.0.5:46048/oauth2/google/authorization', {
				headers: {
					host: new URL(PREVIEW).host,
					'x-forwarded-proto': 'https'
				}
			})
		);
		expect(leaving.status).toBe(302);
		const state =
			new URL(leaving.headers.get('location') ?? '').searchParams.get(
				'state'
			) ?? '';
		expect(relayDestination(relay, state)).toBe(PREVIEW);
		// The preview kept the state in its own cookie, as any sign-in does.
		expect(
			leaving.headers
				.getSetCookie()
				.some(
					(cookie) =>
						cookie.startsWith(
							`state=${encodeURIComponent(state)}`
						) || cookie.startsWith(`state=${state}`)
				)
		).toBe(true);

		let signedIn = false;
		const publicApp = callback<{ sub: string }>({
			clientProviders: provider,
			signInRelay: relay,
			onCallbackError: () => undefined,
			onCallbackSuccess: ({ redirect }) => {
				signedIn = true;

				return redirect('/');
			}
		});
		// The public address has none of the preview's cookies.
		const returned = await publicApp.handle(
			new Request(
				`https://app.example.com/oauth2/callback?code=provider-code&state=${encodeURIComponent(state)}&scope=email`
			)
		);
		expect(returned.status).toBe(302);
		expect(returned.headers.get('location')).toBe(
			`${PREVIEW}/oauth2/callback?code=provider-code&state=${encodeURIComponent(state)}&scope=email`
		);
		expect(signedIn).toBe(false);
	});

	test('a return with no cookies and no signed state is refused as before', async () => {
		const publicApp = callback<{ sub: string }>({
			clientProviders: provider,
			signInRelay: relay,
			onCallbackError: () => undefined,
			onCallbackSuccess: ({ redirect }) => redirect('/')
		});
		const response = await publicApp.handle(
			new Request(
				'https://app.example.com/oauth2/callback?code=c&state=plain'
			)
		);
		expect(response.status).toBe(400);
	});
});
