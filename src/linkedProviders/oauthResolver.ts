import { LinkedProviderCredentialError } from './credentialError';
import type {
	LinkedProviderBindingStore,
	LinkedProviderGrant,
	LinkedProviderGrantStore
} from '@absolutejs/linked-providers';
import {
	createOAuth2Client,
	isRefreshableOAuth2Client,
	isValidProviderOption
} from 'citra';
import { resolveProviderClientConfiguration } from '../providers/clients';
import type { OAuth2ConfigurationOptions } from '../types';
import { createLinkedProviderCredentialResolver } from './resolver';

export type CreateOAuthLinkedProviderCredentialResolverOptions = {
	synthetic: true;
	grantStore: LinkedProviderGrantStore;
	bindingStore: LinkedProviderBindingStore;
	providersConfiguration: OAuth2ConfigurationOptions;
	now?: () => number;
};

const getGrantedScopes = (scopeValue: unknown, fallbackScopes: string[]) => {
	if (typeof scopeValue === 'string' && scopeValue.trim().length > 0) {
		return [...new Set(scopeValue.split(/\s+/).filter(Boolean))];
	}

	return [...new Set(fallbackScopes.filter(Boolean))];
};

const parseExpiresInSeconds = (expiresIn: unknown) => {
	if (typeof expiresIn === 'number') {
		return expiresIn;
	}

	if (typeof expiresIn === 'string' && expiresIn.trim().length > 0) {
		return Number(expiresIn);
	}

	return Number.NaN;
};

const getExpiresAt = (
	tokenResponse: Record<string, unknown>,
	startedAt: number
) => {
	const expiresInSeconds = parseExpiresInSeconds(tokenResponse.expires_in);

	if (tokenResponse.expires_in === undefined) return undefined;
	if (!Number.isFinite(expiresInSeconds) || expiresInSeconds <= 0) {
		throw new Error('Invalid linked provider expiry');
	}

	return startedAt + expiresInSeconds * 1000;
};

const buildClientEntry = (
	providerName: string,
	providersConfiguration: OAuth2ConfigurationOptions
) => {
	if (!isValidProviderOption(providerName)) {
		return null;
	}

	const resolvedProviderClientConfiguration =
		resolveProviderClientConfiguration({
			providerName,
			providersConfiguration
		});
	if (
		'error' in resolvedProviderClientConfiguration ||
		!resolvedProviderClientConfiguration.config
	) {
		return null;
	}

	return createOAuth2Client(
		providerName,
		resolvedProviderClientConfiguration.config.credentials
	).then((providerInstance) => [providerName, providerInstance] as const);
};

export const createOAuthLinkedProviderCredentialResolver = async ({
	synthetic,
	bindingStore,
	grantStore,
	now,
	providersConfiguration
}: CreateOAuthLinkedProviderCredentialResolverOptions) => {
	const clientEntries = Object.keys(providersConfiguration)
		.map((providerName) =>
			buildClientEntry(providerName, providersConfiguration)
		)
		.filter((entry) => entry !== null);

	await Promise.all(clientEntries);

	return createLinkedProviderCredentialResolver({
		bindingStore,
		grantStore,
		now,
		refreshAccessTokenLease: oauthRefresh(providersConfiguration),
		synthetic,
		loadAccessTokenLease: async (grant) =>
			grant.accessTokenCiphertext
				? {
						accessToken: grant.accessTokenCiphertext,
						expiresAt: grant.expiresAt,
						grantedScopes: grant.grantedScopes,
						tokenType: grant.tokenType
					}
				: null
	});
};

export const oauthRefresh =
	(providersConfiguration: OAuth2ConfigurationOptions) =>
	async (grant: LinkedProviderGrant) => {
		if (!grant.refreshTokenCiphertext) {
			throw new LinkedProviderCredentialError(
				'missing_refresh_token',
				'reconnect',
				'Authorization cannot renew automatically. Reconnect your account.'
			);
		}
		if (!isValidProviderOption(grant.authProviderKey)) {
			throw new LinkedProviderCredentialError(
				'unsupported_provider',
				'configuration',
				'This provider cannot renew the connection. Contact support.'
			);
		}

		const providerKey = grant.authProviderKey;
		const providerClientName =
			typeof grant.metadata?.providerClient === 'string' &&
			grant.metadata.providerClient.trim().length > 0
				? grant.metadata.providerClient.trim()
				: undefined;
		const resolvedProviderClientConfiguration =
			resolveProviderClientConfiguration({
				clientName: providerClientName,
				providerName: providerKey,
				providersConfiguration
			});
		if (
			'error' in resolvedProviderClientConfiguration ||
			!resolvedProviderClientConfiguration.config
		) {
			throw new LinkedProviderCredentialError(
				'provider_configuration',
				'configuration',
				'The provider connection is misconfigured. Contact support.'
			);
		}
		const providerClient = await createOAuth2Client(
			providerKey,
			resolvedProviderClientConfiguration.config.credentials
		);
		if (
			!providerClient ||
			!isRefreshableOAuth2Client(providerKey, providerClient)
		) {
			throw new LinkedProviderCredentialError(
				'unsupported_refresh',
				'configuration',
				'This provider cannot renew the connection. Contact support.'
			);
		}

		// A timed-out exchange may have rotated the token at the provider. Fail
		// closed instead of racing another refresh with the old refresh token.
		let timer: ReturnType<typeof setTimeout> | undefined;
		const startedAt = Date.now();
		const tokenResponse = await Promise.race([
			providerClient.refreshAccessToken(grant.refreshTokenCiphertext),
			new Promise<never>((_resolve, reject) => {
				timer = setTimeout(
					() =>
						reject(
							new LinkedProviderCredentialError(
								'refresh_outcome_unknown',
								'reconnect',
								'Authorization renewal timed out. Reconnect your account.'
							)
						),
					20000
				);
			})
		]).finally(() => clearTimeout(timer));
		const refreshedAt = Date.now();
		const grantedScopes = getGrantedScopes(
			Reflect.get(tokenResponse, 'scope'),
			grant.grantedScopes
		);
		const tokenType = Reflect.get(tokenResponse, 'token_type');
		const refreshedGrant: LinkedProviderGrant = {
			...grant,
			accessTokenCiphertext: tokenResponse.access_token,
			expiresAt: getExpiresAt(tokenResponse, startedAt),
			grantedScopes,
			lastRefreshedAt: refreshedAt,
			lastRefreshError: undefined,
			refreshTokenCiphertext:
				tokenResponse.refresh_token ?? grant.refreshTokenCiphertext,
			status: 'active' as const,
			tokenType:
				typeof tokenType === 'string' ? tokenType : grant.tokenType,
			updatedAt: refreshedAt
		};

		return {
			grant: refreshedGrant,
			lease: {
				accessToken: refreshedGrant.accessTokenCiphertext ?? '',
				expiresAt: refreshedGrant.expiresAt,
				grantedScopes: refreshedGrant.grantedScopes,
				tokenType: refreshedGrant.tokenType
			}
		};
	};
