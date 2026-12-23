import { describe, expect, test } from 'bun:test';
import type { OAuth2Client, OAuth2TokenResponse, ProviderOption } from 'citra';
import { resolveOAuthAuthorization } from '../src/utils';

describe('OAuth authorization resolution', () => {
	test('rejects a missing access token before requesting the provider profile', async () => {
		let profileRequested = false;
		const providerInstance: Pick<
			OAuth2Client<ProviderOption>,
			'fetchUserProfile'
		> = {
			fetchUserProfile: async () => {
				profileRequested = true;

				return { id: 1, login: 'octocat' };
			}
		};
		const tokenResponse: OAuth2TokenResponse = { token_type: 'bearer' };

		await expect(
			resolveOAuthAuthorization({
				authProvider: 'github',
				providerInstance,
				tokenResponse
			})
		).rejects.toThrow(
			'OAuth authorization response contains no access_token'
		);
		expect(profileRequested).toBe(false);
	});
});

test('Google sign-in preserves UTF-8 identity fields', async () => {
	const identity = {
		family_name: '李',
		given_name: 'Sören',
		name: 'Sören 李',
		sub: 'member'
	};
	const payload = btoa(
		Array.from(new TextEncoder().encode(JSON.stringify(identity)), (byte) =>
			String.fromCharCode(byte)
		).join('')
	)
		.replaceAll('+', '-')
		.replaceAll('/', '_')
		.replace(/=+$/, '');
	const result = await resolveOAuthAuthorization({
		authProvider: 'google',
		providerInstance: {
			fetchUserProfile: async () => {
				throw new Error('Unexpected profile request');
			}
		},
		tokenResponse: {
			access_token: 'fixture',
			id_token: `fixture.${payload}.fixture`,
			token_type: 'bearer'
		}
	});
	expect(result.userIdentity).toMatchObject(identity);
	expect(result.oauthSubject).toBe('member');
});
