import {
	createEgressGuardedFetch,
	readBoundedBody,
	type EgressFetch
} from './egressGuard';
import type { OAuthClient } from './types';

export type ClientIdMetadataDocument = {
	client_id: string;
	client_name?: string;
	redirect_uris: string[];
	grant_types?: string[];
	response_types?: string[];
	token_endpoint_auth_method?:
		| 'none'
		| 'private_key_jwt'
		| 'self_signed_tls_client_auth';
	application_type?: 'native' | 'web';
	client_uri?: string;
	logo_uri?: string;
	policy_uri?: string;
	tos_uri?: string;
	jwks_uri?: string;
	jwks?: { keys: JsonWebKey[] };
	scope?: string;
};

const secureUrl = (value: string) => {
	try {
		return new URL(value).protocol === 'https:';
	} catch {
		return false;
	}
};

export const clientIdMetadataToOAuthClient = (
	document: ClientIdMetadataDocument
): OAuthClient => ({
	clientId: document.client_id,
	grantTypes: document.grant_types ?? ['authorization_code', 'refresh_token'],
	...(document.jwks === undefined ? {} : { jwks: document.jwks.keys }),
	...(document.jwks_uri === undefined ? {} : { jwksUri: document.jwks_uri }),
	name: document.client_name ?? new URL(document.client_id).hostname,
	redirectUris: [...document.redirect_uris],
	scopes: document.scope?.split(' ').filter(Boolean) ?? []
});
const DEFAULT_CACHE_TTL_MS = 5 * 60 * 1000;
const DEFAULT_MAX_BYTES = 5 * 1024;
const DEFAULT_MAX_CACHE_ENTRIES = 1000;
const DEFAULT_TIMEOUT_MS = 5000;

/** Resolve an HTTPS client_id to its metadata document. Without a `fetch`,
 *  requests go through createEgressGuardedFetch, which refuses non-public
 *  addresses; a supplied `fetch` takes over that responsibility. Any failure
 *  resolves to undefined (unknown client) rather than throwing. */
export const createClientIdMetadataResolver = ({
	fetch: fetcher = createEgressGuardedFetch(),
	allow = async () => true,
	cacheTtlMs = DEFAULT_CACHE_TTL_MS,
	maxBytes = DEFAULT_MAX_BYTES,
	maxCacheEntries = DEFAULT_MAX_CACHE_ENTRIES,
	timeoutMs = DEFAULT_TIMEOUT_MS,
	now = Date.now
}: {
	fetch?: EgressFetch;
	allow?: (clientId: string) => boolean | Promise<boolean>;
	cacheTtlMs?: number;
	maxBytes?: number;
	maxCacheEntries?: number;
	timeoutMs?: number;
	now?: () => number;
} = {}) => {
	const cache = new Map<string, { client: OAuthClient; expiresAt: number }>();
	const remember = (clientId: string, client: OAuthClient) => {
		cache.delete(clientId);
		if (cache.size >= maxCacheEntries) {
			const [oldest] = cache.keys();
			if (oldest !== undefined) cache.delete(oldest);
		}
		cache.set(clientId, { client, expiresAt: now() + cacheTtlMs });
	};
	const load = async (clientId: string) => {
		const response = await fetcher(clientId, {
			headers: { accept: 'application/json' },
			redirect: 'error',
			signal: AbortSignal.timeout(timeoutMs)
		});
		if (!response.ok) {
			await response.body?.cancel();

			return undefined;
		}
		const bytes = await readBoundedBody(response, maxBytes);
		if (bytes === undefined) return undefined;
		const document: ClientIdMetadataDocument = JSON.parse(
			new TextDecoder().decode(bytes)
		);
		if (validateClientIdMetadataDocument(document, clientId).length > 0)
			return undefined;

		return clientIdMetadataToOAuthClient(document);
	};

	return async (clientId: string) => {
		if (!isClientIdMetadataUrl(clientId) || !(await allow(clientId)))
			return undefined;
		const cached = cache.get(clientId);
		if (cached !== undefined && cached.expiresAt > now())
			return cached.client;
		const client = await load(clientId).catch(() => undefined);
		if (client !== undefined) remember(clientId, client);

		return client;
	};
};
/** A client_id URL as the Client ID Metadata Document spec requires: plain
 *  https with a path, no credentials or fragment, already in canonical form so
 *  dot segments and alternate spellings cannot name the same document. */
export const isClientIdMetadataUrl = (clientId: string) => {
	try {
		const url = new URL(clientId);

		return (
			url.protocol === 'https:' &&
			url.href === clientId &&
			url.pathname !== '/' &&
			!url.username &&
			!url.password &&
			!url.hash &&
			!clientId.includes('#')
		);
	} catch {
		return false;
	}
};

const validateRedirectUri = (uri: string) => {
	try {
		const parsed = new URL(uri);
		if (parsed.protocol === 'https:' || parsed.hostname === 'localhost')
			return undefined;

		return 'redirect URIs must use HTTPS or localhost';
	} catch {
		return 'redirect URI is invalid';
	}
};

const validateSecureMetadataUrl = (name: string, value: string | undefined) =>
	value !== undefined && !secureUrl(value)
		? `${name} must use HTTPS`
		: undefined;

export const validateClientIdMetadataDocument = (
	document: ClientIdMetadataDocument,
	expectedClientId: string
) => {
	const errors: string[] = [];
	if (document.client_id !== expectedClientId)
		errors.push('client_id does not match the metadata document URL');
	if (!isClientIdMetadataUrl(document.client_id))
		errors.push(
			'client_id must be a canonical https URL with a path and no fragment'
		);
	if (
		!Array.isArray(document.redirect_uris) ||
		document.redirect_uris.length === 0
	)
		errors.push('redirect_uris is required');
	for (const uri of document.redirect_uris ?? []) {
		const error = validateRedirectUri(uri);
		if (error !== undefined) errors.push(error);
	}
	for (const [name, value] of [
		['client_uri', document.client_uri],
		['logo_uri', document.logo_uri],
		['policy_uri', document.policy_uri],
		['tos_uri', document.tos_uri],
		['jwks_uri', document.jwks_uri]
	] as const) {
		const error = validateSecureMetadataUrl(name, value);
		if (error !== undefined) errors.push(error);
	}

	return errors;
};
