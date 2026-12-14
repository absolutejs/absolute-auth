import { expect, test } from 'bun:test';
import { providers } from 'citra';
import { resolveGoHighLevelConnectorAuthorization } from '../src/utils';

const unexpectedRequest = () => {
	throw new Error('Unexpected provider request');
};
const provider = {
	createAuthorizationUrl: unexpectedRequest,
	fetchUserProfile: unexpectedRequest,
	validateAuthorizationCode: unexpectedRequest
};
const token = {
	access_token: 'fixture-access',
	refresh_token: 'fixture-refresh',
	token_type: 'Bearer'
};

test('agency install resolves the company without a location or credential metadata', async () => {
	const response = {
		...token,
		companyId: 'agency',
		userId: 'installer',
		userType: 'Company'
	};
	const resolved = await resolveGoHighLevelConnectorAuthorization({
		providerInstance: provider,
		tokenResponse: response
	});
	expect(resolved.oauthSubject).toBe('agency');
	expect(resolved.userIdentity).toEqual({ companyId: 'agency' });
});

test('location install preserves its own subject when the company is also present', async () => {
	const response = {
		...token,
		companyId: 'agency',
		locationId: 'location',
		userType: 'Location'
	};
	const resolved = await resolveGoHighLevelConnectorAuthorization({
		providerInstance: provider,
		tokenResponse: response
	});
	expect(resolved.oauthSubject).toBe('location');
	expect(resolved.userIdentity).toEqual({ locationId: 'location' });
});

test('incomplete location grants cannot become agency grants', async () => {
	const response = { ...token, companyId: 'agency', userType: 'Location' };
	await expect(
		resolveGoHighLevelConnectorAuthorization({
			providerInstance: provider,
			tokenResponse: response
		})
	).rejects.toThrow('missing locationId');
});

test('HighLevel connector opens the account chooser for installed agencies', () => {
	expect(providers.gohighlevel.authorizationUrl).toBe(
		'https://marketplace.gohighlevel.com/oauth/chooselocation'
	);
});
