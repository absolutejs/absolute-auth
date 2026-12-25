import {
	MILLISECONDS_IN_A_DAY,
	MILLISECONDS_IN_A_MINUTE,
	MILLISECONDS_IN_AN_HOUR
} from '../constants';
import { generateSecureToken, hashToken } from '../crypto';
import type { RouteString } from '../types';
import {
	signJwt,
	signingVerificationKeys,
	verifyJwtWithKeys,
	type SigningKey,
	type SigningKeyIdentity
} from './keys';
import {
	createRefreshToken,
	readRefreshToken,
	startRefreshFamily,
	type RefreshTokenFamilySource
} from './refreshTokenFormat';
import type { OnClientRegistered, OnClientRegistration } from './registration';
import type { VciConfig } from './vci';
import type {
	AuthorizationCodeStore,
	BackchannelAuthStore,
	ClientAssertionJtiStore,
	ClientRegistrationTokenStore,
	DeviceAuthorizationStore,
	InitialAccessTokenStore,
	LogoutDeliveryStore,
	OAuthClient,
	OAuthClientStore,
	OidcRefreshToken,
	OidcRefreshTokenStore,
	PushedAuthorizationRequestStore,
	SocketTicketStore
} from './types';

export const DEFAULT_OIDC_ROUTE: RouteString = '/oauth2';

export type PublicTokenGrantResult = {
	body: Record<string, unknown>;
	status: number;
};

const MS_PER_SECOND = 1000;
const REFRESH_TTL_DAYS = 30;
const DEFAULT_ACCESS_TOKEN_TTL_MS = MILLISECONDS_IN_AN_HOUR;
const DEFAULT_ID_TOKEN_TTL_MS = MILLISECONDS_IN_AN_HOUR;
const DEFAULT_REFRESH_TOKEN_TTL_MS = MILLISECONDS_IN_A_DAY * REFRESH_TTL_DAYS;

const resolveAccessTtl = (
	ttl: number | ((context: { scopes: string[] }) => number) | undefined,
	scopes: string[]
) => {
	if (typeof ttl === 'function') return ttl({ scopes });

	return ttl ?? DEFAULT_ACCESS_TOKEN_TTL_MS;
};

// The OAuth2/OIDC provider — makes your app an identity provider ("Sign in with <yourapp>").
// authorization_code + mandatory PKCE, ES256 JWTs signed by a key you own (self-hosted JWKS,
// no api.workos.com), refresh-token rotation, and optional DPoP (RFC 9449) sender-constrained
// tokens. The authorize endpoint reuses the package's own session, so the IdP login gets
// passkeys / MFA / SSO for free.
export type OidcProviderConfig<UserType> = {
	/** Additional non-conflicting RFC 8414 metadata. Reserved core OAuth keys
	 * cannot be replaced. Used by profiles such as open agent registration. */
	additionalDiscoveryMetadata?: Record<string, unknown>;
	/** Public extension grants whose bearer material is carried in their body
	 * (for example an agent claim_token). They run before OAuth client auth. */
	publicTokenGrantTypes?: string[];
	handlePublicTokenGrant?: (context: {
		body: Record<string, string | undefined>;
		request: Request;
	}) => Promise<PublicTokenGrantResult | undefined>;
	// Number, or a per-grant function of the granted scopes — lets high-privilege
	// scopes (e.g. an admin scope) get short-lived tokens while normal grants
	// keep the default hour.
	accessTokenTtlMs?: number | ((context: { scopes: string[] }) => number);
	// RFC 9470 — values the IdP can issue + advertise in discovery. Common shapes:
	// `urn:mace:incommon:iap:silver` (single-factor), `urn:mace:incommon:iap:gold`
	// (MFA), or custom strings like `phr` / `phrh`. The consumer maps their session
	// state to one of these via `getAcr`; clients request a specific level via the
	// authorize `acr_values` query param. When the requested ACR isn't satisfiable
	// from the session, /authorize redirects with `error=insufficient_user_authentication`
	// so the RP (or consumer's loginUrl) can drive the user through a step-up.
	acrValuesSupported?: string[];
	authorizationCodeStore: AuthorizationCodeStore;
	// Optional — enables `private_key_jwt` client auth (RFC 7521/7523) with `jti` replay
	// protection. Without it, JWT-bearer client assertions still verify, but a leaked
	// assertion within its `exp` window can replay. Strongly recommended for production.
	clientAssertionJtiStore?: ClientAssertionJtiStore;
	// Optional — enables Dynamic Client Registration (RFC 7591/7592) at /oauth2/register
	// when paired with `clientStore.saveClient`/`updateClient`/`deleteClient`. Each issued
	// management token is persisted here (hashed) and rotates on every PUT.
	clientRegistrationTokenStore?: ClientRegistrationTokenStore;
	clientStore: OAuthClientStore;
	// IETF Client ID Metadata Documents: resolve an HTTPS URL client_id without
	// pre-registration. createClientIdMetadataResolver() refuses non-public
	// addresses by default. Stored clients always win over resolved metadata;
	// use resolveOAuthClient to look a client up the same way the routes do.
	resolveClientIdMetadata?: (
		clientId: string
	) => Promise<OAuthClient | undefined>;
	// Optional — enables the RFC 8628 device-authorization flow. When set, `/device_authorization`
	// + the `urn:ietf:params:oauth:grant-type:device_code` token grant are mounted, and
	// `approveDeviceAuthorization` becomes callable from your verification UI.
	deviceAuthorizationStore?: DeviceAuthorizationStore;
	deviceCodeTtlMs?: number;
	devicePollIntervalSeconds?: number;
	// Optional — enables OIDC Client-Initiated Backchannel Authentication (CIBA Core 1.0).
	// When set, `/oauth2/bc-authorize` + the `urn:openid:params:grant-type:ciba` token grant
	// are mounted, `approveBackchannelAuth` / `denyBackchannelAuth` become callable from
	// your approval UI, and the consumer's `onBackchannelAuthRequest` hook fires so they
	// can push a notification to the user's second device (FCM / APNs / SMS / etc.).
	// Poll-mode only in this release; ping + push follow.
	backchannelAuthStore?: BackchannelAuthStore;
	backchannelAuthTtlMs?: number;
	backchannelPollIntervalSeconds?: number;
	// Resolves the CIBA `login_hint` (RFC's flexible "however you identify the user" param,
	// e.g. an email, phone, or external id) to the user. Required to enable CIBA. When this
	// returns `undefined`, /bc-authorize replies with `unknown_user_id`.
	resolveBackchannelUser?: (hint: {
		client: OAuthClient;
		loginHint: string;
	}) => Promise<{ sub: string } | undefined>;
	// Out-of-band push hook: fires once the auth request is persisted with
	// `status: 'pending'`. The consumer wires this to their notification backend
	// (FCM/APNs/Twilio/email) so the user can approve on their phone. The package never
	// owns this transport — we just hand you the context.
	onBackchannelAuthRequest?: (context: {
		authReqId: string;
		bindingMessage: string | undefined;
		clientId: string;
		scopes: string[];
		userSub: string;
	}) => Promise<void> | void;
	// Extra ACCESS token claims (per-token, after grants/exchange). Reserved keys (iss/sub/
	// aud/exp/iat/jti/client_id/scope/token_use/act/cnf) cannot be overridden.
	getAccessTokenClaims?: (context: {
		audience?: string;
		clientId: string;
		// Refresh-token family the access token is issued with. Absent for grants that
		// issue no refresh token (token exchange). Stamp it into a claim and check
		// `refreshTokenStore.getFamily` to make per-device revocation immediate.
		familyId?: string;
		scopes: string[];
		sub: string;
	}) => Record<string, unknown> | Promise<Record<string, unknown>>;
	// Extra id_token claims for a user (email, name, …).
	getClaims?: (user: UserType) => Record<string, unknown>;
	// Consent screen: when BOTH are set and needsConsent returns true, /authorize
	// redirects to `consentUrl?return_to=<authorize url>&client_id=&client_name=&scope=`
	// instead of issuing a code — your page records the grant (so needsConsent flips
	// false) and sends the browser back to return_to. Without these, an authenticated
	// session silently auto-grants — fine for first-party clients only; ANY dynamically
	// registered third-party client (e.g. an MCP client) should get a consent screen.
	consentUrl?: string;
	needsConsent?: (context: {
		client: { clientId: string; name: string };
		requestedScopes: string[];
		user: UserType;
	}) => boolean | Promise<boolean>;
	// Consent hook: narrow the requested scopes to what the user has granted (you own the
	// consent UI / stored grants). Return undefined to deny. Omitted ⇒ auto-grant the
	// requested ∩ client scopes (fine for first-party clients).
	getGrantedScopes?: (context: {
		client: { clientId: string; name: string };
		requestedScopes: string[];
		user: UserType;
	}) => string[] | undefined | Promise<string[] | undefined>;
	// The stable subject id for a user (goes in `sub`).
	getUserId: (user: UserType) => string;
	// OIDC `/userinfo` claims for an authenticated access token, keyed by `sub`. Without
	// this hook, /userinfo returns just `{sub}` (spec-compliant minimum). Wire it to your
	// user store so RPs can fetch fresh profile data without parsing the id_token.
	getUserInfo?: (sub: string) => Promise<Record<string, unknown> | undefined>;
	idTokenTtlMs?: number;
	// The issuer URL, e.g. https://app.example.com (also the `iss` claim).
	issuer: string;
	// Where to send an unauthenticated authorize request (your login page). The original
	// authorize URL is appended as `?return_to=`.
	// RFC 9449 §8 — DPoP nonce challenges. When set, the token endpoint requires the
	// DPoP proof to carry a server-issued `nonce` claim; the first DPoP request gets
	// a 401 with a `DPoP-Nonce` header it can echo back on the retry. The secret is
	// used to HMAC the current 2-min epoch into a nonce; nonces from the current OR
	// previous epoch are accepted (so a nonce minted right before a rollover stays
	// valid for the full window). Without this, DPoP works without nonces (the
	// default since 0.27 — back-compat).
	dpopNonce?: {
		secret: string;
	};
	// RFC 8705 — pulls the client's TLS cert out of the request. We don't terminate TLS;
	// the consumer's reverse proxy (nginx / Envoy / Caddy / AWS ALB) forwards the cert
	// via header. When omitted, the default reads RFC 9440's `Client-Cert: :<base64>:`
	// sf-binary format. Return the raw DER bytes; the package handles thumbprint hashing.
	// Without this hook + at least one client with `tlsCertificateBoundThumbprints`,
	// `self_signed_tls_client_auth` isn't advertised in discovery.
	extractTlsClientCert?: (
		headers: Headers
	) => Promise<Uint8Array | undefined> | Uint8Array | undefined;
	// RFC 9470 — consumer-supplied mapping from the current session to an ACR value.
	// Returns whatever the consumer believes the user's effective auth level to be
	// right now (e.g. `urn:mfa` after a successful MFA challenge, `urn:pwd` after a
	// password-only login). The authorize flow only emits the `acr` claim when this
	// hook is present.
	getAcr?: (context: {
		scopes: string[];
		user: UserType;
	}) => string | undefined;
	// Optional — when set, the DCR endpoint requires a valid `initial_access_token` in
	// the Authorization header before a new client can register. Lets operators run a
	// closed federation (only pre-issued tokens can register) without disabling DCR.
	initialAccessTokenStore?: InitialAccessTokenStore;
	loginUrl?: string;
	// OIDC RP-initiated + back-channel logout. When set, `/oauth2/end_session` is mounted
	// and clients with `backchannelLogoutUri` receive signed `logout_token` POSTs on
	// session end. Failed pushes are persisted here as a DLQ for inspection/replay.
	logoutDeliveryStore?: LogoutDeliveryStore;
	oidcRoute?: RouteString;
	// Optional policy hook — allow / deny / transform DCR metadata before it lands in
	// the client store. Without it, every well-formed registration is accepted (subject
	// to the `initialAccessTokenStore` gate if configured).
	onClientRegistration?: OnClientRegistration;
	/** Fires after RFC 7591 registration has been persisted and has a generated client id. */
	onClientRegistered?: OnClientRegistered;
	/** Fires after an authenticated user authorizes an OAuth authorization-code
	 * request and the final granted scopes are known, before the code is issued. */
	onAuthorizationCodeApproved?: (context: {
		clientId: string;
		scopes: string[];
		userSub: string;
	}) => void | Promise<void>;
	/** Fires after the authenticated user approves an RFC 8628 device request. */
	onDeviceAuthorizationApproved?: (context: {
		clientId: string;
		scopes: string[];
		userSub: string;
	}) => void | Promise<void>;
	// Optional — when set, the Pushed Authorization Request endpoint (RFC 9126) is mounted
	// at `/oauth2/par` + `/authorize` accepts `request_uri`. Clients that opt into
	// `requirePushedAuthorizationRequests` must use PAR. Without this store, PAR is off.
	pushedAuthorizationRequestStore?: PushedAuthorizationRequestStore;
	pushedAuthorizationRequestTtlMs?: number;
	refreshTokenStore: OidcRefreshTokenStore;
	/** Accept refresh tokens issued before 0.122. Finding a reused one reads every refresh
	 *  token there is, so a service with no such tokens should turn this off. Defaults to
	 *  `true`. */
	acceptLegacyRefreshTokens?: boolean;
	refreshTokenTtlMs?: number;
	/** Enables short-lived, single-use tickets for browser/native WebSocket
	 * authentication at `${oidcRoute}/socket-ticket`. */
	socketTicketStore?: SocketTicketStore;
	/** Ticket lifetime in milliseconds. Defaults to 30 seconds. */
	socketTicketTtlMs?: number;
	/** Restrict which WebSocket resource audiences may receive tickets. The
	 * issuer itself is always the default when the request omits `audience`. */
	allowSocketTicketAudience?: (context: {
		audience: string;
		clientId: string;
		scopes: string[];
		subject: string;
	}) => boolean | Promise<boolean>;
	/** Previous public signing identities retained only for the bounded token
	 * overlap window after rotation. The active `signingKey` always signs new
	 * tokens and is published first. Private material does not belong here. */
	previousSigningKeys?: readonly SigningKeyIdentity[];
	signingKey: SigningKey;
	// FAPI 2.0 baseline switch. When `true`, the OIDC routes (a) reject any
	// `/token` request that authenticates with `client_secret_basic` or
	// `client_secret_post` (only `private_key_jwt` and
	// `self_signed_tls_client_auth` are accepted), (b) reject `/authorize`
	// requests that aren't pushed (PAR-required, even if the individual
	// client hasn't opted in), (c) reject `code_challenge_method` values
	// other than `S256`, and (d) treat absent DPoP / mTLS sender-constrained
	// tokens as a misconfiguration warning at boot. Use this when targeting
	// FAPI 2.0 conformance certification — it's the one-flag-on equivalent
	// of the per-client hardening fields. Defaults to `false` (back-compat).
	strictFapi?: boolean;
	// Optional — enables OpenID4VCI issuer side. When set, the pre-authorized_code grant is
	// honored at /oauth2/token (skips client auth per OID4VCI §3.5; the pre-auth code IS the
	// auth material). The companion `vciRoutes()` plugin mounts the credential + discovery
	// endpoints. See VC-PLAN.md for the broader roadmap.
	vciConfig?: VciConfig;
};

const nowSeconds = (milliseconds: number) =>
	Math.floor(milliseconds / MS_PER_SECOND);

const narrowScopes = (available: string[], requested?: string[]) =>
	requested === undefined || requested.length === 0
		? available
		: requested.filter((scope) => available.includes(scope));

const RESERVED_ACCESS_CLAIMS = new Set([
	'act',
	'aud',
	'client_id',
	'cnf',
	'exp',
	'iat',
	'iss',
	'jti',
	'scope',
	'sub',
	'token_use'
]);

// Access-token claims, shared by the standard grants and token exchange. `audience` (RFC 8707
// resource indicator) overrides the default `aud`; `act` records a delegation chain (RFC
// 8693); `cnf.jkt` binds the token to a DPoP key. `extraClaims` is the consumer-supplied
// addition from `getAccessTokenClaims` — reserved keys are stripped before merging so the
// hook can't accidentally rewrite the token's identity / lifetime / binding.
const buildAccessClaims = ({
	act,
	audience,
	clientCertThumbprint,
	clientId,
	dpopJkt,
	extraClaims,
	issuer,
	now,
	scopes,
	sub,
	ttl
}: {
	act?: { sub: string };
	audience?: string;
	clientCertThumbprint?: string;
	clientId: string;
	dpopJkt?: string;
	extraClaims?: Record<string, unknown>;
	issuer: string;
	now: number;
	scopes: string[];
	sub: string;
	ttl: number;
}) => {
	const safeExtra =
		extraClaims === undefined
			? {}
			: Object.fromEntries(
					Object.entries(extraClaims).filter(
						([key]) => !RESERVED_ACCESS_CLAIMS.has(key)
					)
				);
	const claims: Record<string, unknown> = {
		...safeExtra,
		aud: audience ?? clientId,
		client_id: clientId,
		exp: nowSeconds(now + ttl),
		iat: nowSeconds(now),
		iss: issuer,
		jti: crypto.randomUUID(),
		scope: scopes.join(' '),
		sub,
		token_use: 'access'
	};
	if (act !== undefined) claims.act = act;
	// `cnf` carries both bindings when present: DPoP (jkt) + RFC 8705 mTLS (x5t#S256).
	// In practice consumers use one or the other, but the JWT format supports both.
	const cnf: Record<string, string> = {
		...(dpopJkt === undefined ? {} : { jkt: dpopJkt }),
		...(clientCertThumbprint === undefined
			? {}
			: { 'x5t#S256': clientCertThumbprint })
	};
	if (Object.keys(cnf).length > 0) {
		claims.cnf = cnf;
	}

	return claims;
};

// RFC 8693 token exchange — the AI-agent / MCP "on-behalf-of" grant. An agent (the
// authenticated client) trades a user's access token for a narrower, short-lived,
// audience-bound token whose `act` claim records the delegation, so a stolen agent token is
// scoped to one resource and can't impersonate the user broadly.
export type TokenExchangeResult =
	| { error: 'invalid_grant' | 'invalid_scope'; ok: false }
	| { accessToken: string; expiresIn: number; ok: true; scope: string };

export const exchangeToken = async <UserType>({
	actorClientId,
	audience,
	config,
	dpopJkt,
	now = Date.now(),
	requestedScopes,
	subjectToken
}: {
	actorClientId: string;
	audience?: string;
	config: OidcProviderConfig<UserType>;
	dpopJkt?: string;
	now?: number;
	requestedScopes?: string[];
	subjectToken: string;
}): Promise<TokenExchangeResult> => {
	const verified = await verifyJwtWithKeys(
		subjectToken,
		signingVerificationKeys(config.signingKey, config.previousSigningKeys)
	);
	const payload = verified?.payload;
	if (
		payload === undefined ||
		typeof payload.sub !== 'string' ||
		typeof payload.exp !== 'number' ||
		payload.exp <= nowSeconds(now)
	) {
		return { error: 'invalid_grant', ok: false };
	}

	const available =
		typeof payload.scope === 'string' ? payload.scope.split(' ') : [];
	if (requestedScopes?.some((scope) => !available.includes(scope)) === true) {
		return { error: 'invalid_scope', ok: false };
	}
	const scopes = narrowScopes(available, requestedScopes);
	const ttl = resolveAccessTtl(config.accessTokenTtlMs, scopes);
	const extraClaims = await config.getAccessTokenClaims?.({
		audience,
		clientId: actorClientId,
		scopes,
		sub: payload.sub
	});

	return {
		accessToken: await signJwt(
			buildAccessClaims({
				act: { sub: actorClientId },
				audience,
				clientId: actorClientId,
				dpopJkt,
				extraClaims,
				issuer: config.issuer,
				now,
				scopes,
				sub: payload.sub,
				ttl
			}),
			config.signingKey
		),
		expiresIn: Math.floor(ttl / MS_PER_SECOND),
		ok: true,
		scope: scopes.join(' ')
	};
};

// Mint an access token (JWT), id_token (JWT), and a rotating refresh token for a grant. When
// `dpopJkt` is set, the access token is bound to it via `cnf.jkt` and typed `DPoP`. When
// `clientCertThumbprint` is set (RFC 8705 mTLS client auth), the access token is bound to
// `cnf.x5t#S256` and the resource server must verify the inbound TLS client cert matches.
export const issueTokenSet = async <UserType>({
	acr,
	audience,
	claims,
	clientCertThumbprint,
	clientId,
	config,
	dpopJkt,
	family,
	nonce,
	now = Date.now(),
	persistRefreshToken,
	scopes,
	sub
}: {
	acr?: string;
	audience?: string;
	claims?: Record<string, unknown>;
	clientCertThumbprint?: string;
	clientId: string;
	config: OidcProviderConfig<UserType>;
	dpopJkt?: string;
	/** The sign-in this continues. A new one starts without it. */
	family?: RefreshTokenFamilySource;
	nonce?: string;
	now?: number;
	persistRefreshToken?: (token: OidcRefreshToken) => Promise<void>;
	scopes: string[];
	sub: string;
}) => {
	const accessTtl = resolveAccessTtl(config.accessTokenTtlMs, scopes);
	const idTtl = config.idTokenTtlMs ?? DEFAULT_ID_TOKEN_TTL_MS;
	const refreshTtl = config.refreshTokenTtlMs ?? DEFAULT_REFRESH_TOKEN_TTL_MS;
	const { familyId, lineage } = family ?? (await startRefreshFamily());
	const accessExtra = await config.getAccessTokenClaims?.({
		audience,
		clientId,
		familyId,
		scopes,
		sub
	});

	const accessPayload = buildAccessClaims({
		audience,
		clientCertThumbprint,
		clientId,
		dpopJkt,
		extraClaims: { ...accessExtra, ...(acr === undefined ? {} : { acr }) },
		issuer: config.issuer,
		now,
		scopes,
		sub,
		ttl: accessTtl
	});

	const idPayload: Record<string, unknown> = {
		...claims,
		aud: clientId,
		exp: nowSeconds(now + idTtl),
		iat: nowSeconds(now),
		iss: config.issuer,
		sub
	};
	if (nonce !== undefined) idPayload.nonce = nonce;
	if (acr !== undefined) idPayload.acr = acr;

	const refreshToken = createRefreshToken(lineage);
	const refreshRecord: OidcRefreshToken = {
		acr,
		audience,
		claims,
		clientId,
		createdAt: now,
		dpopJkt,
		expiresAt: now + refreshTtl,
		familyId,
		scopes,
		tokenHash: await hashToken(refreshToken),
		userId: sub
	};
	if (persistRefreshToken) await persistRefreshToken(refreshRecord);
	else await config.refreshTokenStore.saveToken(refreshRecord);

	return {
		access_token: await signJwt(accessPayload, config.signingKey),
		expires_in: Math.floor(accessTtl / MS_PER_SECOND),
		id_token: await signJwt(idPayload, config.signingKey),
		refresh_token: refreshToken,
		scope: scopes.join(' '),
		token_type:
			dpopJkt === undefined ? ('Bearer' as const) : ('DPoP' as const)
	};
};

// MCP / RFC 9728 protected-resource metadata. Serve this from your resource (MCP) server at
// `/.well-known/oauth-protected-resource` so agent clients discover this authorization server.
export const mcpProtectedResourceMetadata = ({
	issuer,
	resource,
	scopes
}: {
	issuer: string;
	resource: string;
	scopes?: string[];
}) => ({
	authorization_servers: [issuer],
	resource,
	scopes_supported: scopes ?? []
});

// PKCE S256: code_challenge = base64url(sha256(code_verifier)) — exactly what hashToken does.
export const verifyPkce = async (codeVerifier: string, codeChallenge: string) =>
	(await hashToken(codeVerifier)) === codeChallenge;

// RFC 7662 token introspection. Returns the active/inactive status + safe-to-share claims.
// Tries the access-token path first (verify JWT signature + exp) unless the hint says refresh;
// then the refresh path (lookup by hash without consuming). `active: false` for any unknown,
// expired, or signature-invalid token — never leaks why.
export type TokenIntrospection =
	| { active: false }
	| {
			active: true;
			client_id: string;
			exp: number;
			iat: number;
			scope: string;
			sub: string;
			token_type: 'access_token' | 'refresh_token';
	  };

export type TokenTypeHint = 'access_token' | 'refresh_token';

const inactive: TokenIntrospection = { active: false };

export const introspectToken = async <UserType>({
	config,
	hint,
	now = Date.now(),
	token
}: {
	config: OidcProviderConfig<UserType>;
	hint?: TokenTypeHint;
	now?: number;
	token: string;
}) => {
	if (hint !== 'refresh_token') {
		const verified = await verifyJwtWithKeys(
			token,
			signingVerificationKeys(
				config.signingKey,
				config.previousSigningKeys
			)
		);
		const payload = verified?.payload;
		if (
			payload !== undefined &&
			typeof payload.sub === 'string' &&
			typeof payload.exp === 'number' &&
			payload.exp > nowSeconds(now)
		) {
			return {
				active: true,
				client_id:
					typeof payload.client_id === 'string'
						? payload.client_id
						: '',
				exp: payload.exp,
				iat: typeof payload.iat === 'number' ? payload.iat : 0,
				scope: typeof payload.scope === 'string' ? payload.scope : '',
				sub: payload.sub,
				token_type: 'access_token'
			} satisfies TokenIntrospection;
		}
	}
	if (hint !== 'access_token') {
		const refresh = await config.refreshTokenStore.getToken(
			await hashToken(token)
		);
		if (refresh && refresh.expiresAt > now) {
			return {
				active: true,
				client_id: refresh.clientId,
				exp: nowSeconds(refresh.expiresAt),
				iat: nowSeconds(refresh.createdAt),
				scope: refresh.scopes.join(' '),
				sub: refresh.userId,
				token_type: 'refresh_token'
			} satisfies TokenIntrospection;
		}
	}

	return inactive;
};

// RFC 7009 token revocation — refresh tokens only. Access tokens are stateless JWTs and the
// spec allows the server to return 200 without actually revoking (the wait-for-expiry model);
// this matches Google's `/revoke` behavior. Returns whether the refresh was found + deleted.
export const revokeRefreshToken = async <UserType>(
	config: OidcProviderConfig<UserType>,
	token: string
) => {
	const { familyId, tokenHash } = await readRefreshToken(token);
	if (familyId === undefined && config.acceptLegacyRefreshTokens === false)
		return false;
	const consumed = await config.refreshTokenStore.consumeToken(
		tokenHash,
		familyId
	);

	return consumed !== undefined;
};

// RFC 8628 device authorization. Devices without a browser (CLI, TVs, IoT) call this to start
// the flow; the response carries the codes + the URL the user enters on a second-device
// browser. The verification UI is consumer-built — it calls `approveDeviceAuthorization` once
// the user has authenticated + confirmed the displayed user_code matches.
const DEVICE_CODE_BYTES = 32;
const USER_CODE_HALF_LENGTH = 4;
const USER_CODE_ALPHABET = 'BCDFGHJKLMNPQRSTVWXZ23456789';
// 15 minutes — long enough that a user can finish typing on a second device,
// short enough that an abandoned device flow doesn't linger as an attack window.
const DEFAULT_DEVICE_CODE_TTL_MINUTES = 15;
const DEFAULT_DEVICE_CODE_TTL_MS =
	MILLISECONDS_IN_A_MINUTE * DEFAULT_DEVICE_CODE_TTL_MINUTES;
const DEFAULT_DEVICE_POLL_INTERVAL_SECONDS = 5;

const generateUserCode = () => {
	const length = USER_CODE_HALF_LENGTH * 2;
	const random = crypto.getRandomValues(new Uint8Array(length));
	let code = '';
	for (const byte of random) {
		code += USER_CODE_ALPHABET[byte % USER_CODE_ALPHABET.length];
	}

	return `${code.slice(0, USER_CODE_HALF_LENGTH)}-${code.slice(USER_CODE_HALF_LENGTH)}`;
};

export type DeviceAuthorizationResponse = {
	device_code: string;
	expires_in: number;
	interval: number;
	user_code: string;
	verification_uri: string;
	verification_uri_complete: string;
};

export const issueDeviceAuthorization = async <UserType>({
	audience,
	clientId,
	config,
	now = Date.now(),
	requestedScopes
}: {
	audience?: string;
	clientId: string;
	config: OidcProviderConfig<UserType>;
	now?: number;
	requestedScopes: string[];
}): Promise<DeviceAuthorizationResponse> => {
	if (!config.deviceAuthorizationStore) {
		throw new Error(
			'oidc.deviceAuthorizationStore is not configured — cannot start a device flow'
		);
	}
	const deviceCode = generateSecureToken(DEVICE_CODE_BYTES);
	const userCode = generateUserCode();
	const ttl = config.deviceCodeTtlMs ?? DEFAULT_DEVICE_CODE_TTL_MS;
	const interval =
		config.devicePollIntervalSeconds ??
		DEFAULT_DEVICE_POLL_INTERVAL_SECONDS;
	await config.deviceAuthorizationStore.saveDeviceAuthorization({
		audience,
		clientId,
		createdAt: now,
		deviceCodeHash: await hashToken(deviceCode),
		expiresAt: now + ttl,
		intervalSeconds: interval,
		scopes: requestedScopes,
		status: 'pending',
		userCode
	});
	const verificationUri = `${config.issuer}${config.oidcRoute ?? DEFAULT_OIDC_ROUTE}/device`;

	return {
		device_code: deviceCode,
		expires_in: Math.floor(ttl / MS_PER_SECOND),
		interval,
		user_code: userCode,
		verification_uri: verificationUri,
		verification_uri_complete: `${verificationUri}?user_code=${encodeURIComponent(userCode)}`
	};
};

export type DeviceDecisionResult =
	| {
			error:
				| 'already_decided'
				| 'expired_token'
				| 'invalid_user_code'
				| 'not_configured';
			ok: false;
	  }
	| { ok: true };

const decideDeviceAuthorization = async <UserType>(
	config: OidcProviderConfig<UserType>,
	userCode: string,
	approval: { status: 'approved' | 'denied'; userSub?: string }
): Promise<DeviceDecisionResult> => {
	if (!config.deviceAuthorizationStore) {
		return { error: 'not_configured', ok: false };
	}
	const record =
		await config.deviceAuthorizationStore.findByUserCode(userCode);
	if (!record) return { error: 'invalid_user_code', ok: false };
	if (record.expiresAt < Date.now()) {
		return { error: 'expired_token', ok: false };
	}
	if (record.status !== 'pending') {
		return { error: 'already_decided', ok: false };
	}
	await config.deviceAuthorizationStore.updateStatus(
		record.deviceCodeHash,
		approval.status,
		approval.userSub
	);
	if (approval.status === 'approved' && approval.userSub !== undefined) {
		await config.onDeviceAuthorizationApproved?.({
			clientId: record.clientId,
			scopes: record.scopes,
			userSub: approval.userSub
		});
	}

	return { ok: true };
};

export const approveDeviceAuthorization = async <UserType>({
	config,
	userCode,
	userSub
}: {
	config: OidcProviderConfig<UserType>;
	userCode: string;
	userSub: string;
}) =>
	decideDeviceAuthorization(config, userCode, {
		status: 'approved',
		userSub
	});

export const denyDeviceAuthorization = async <UserType>({
	config,
	userCode
}: {
	config: OidcProviderConfig<UserType>;
	userCode: string;
}) => decideDeviceAuthorization(config, userCode, { status: 'denied' });

export type DeviceCodeExchangeError =
	| 'access_denied'
	| 'authorization_pending'
	| 'expired_token'
	| 'invalid_grant'
	| 'slow_down';

export type DeviceCodeExchangeResult =
	| {
			access_token: string;
			expires_in: number;
			id_token: string;
			ok: true;
			refresh_token: string;
			scope: string;
			token_type: 'Bearer' | 'DPoP';
	  }
	| { error: DeviceCodeExchangeError; ok: false };

export const exchangeDeviceCode = async <UserType>({
	clientId,
	config,
	deviceCode,
	dpopJkt,
	now = Date.now()
}: {
	clientId: string;
	config: OidcProviderConfig<UserType>;
	deviceCode: string;
	dpopJkt?: string;
	now?: number;
}): Promise<DeviceCodeExchangeResult> => {
	if (!config.deviceAuthorizationStore) {
		return { error: 'invalid_grant', ok: false };
	}
	const deviceCodeHash = await hashToken(deviceCode);
	const record =
		await config.deviceAuthorizationStore.findByDeviceCodeHash(
			deviceCodeHash
		);
	if (!record || record.clientId !== clientId) {
		return { error: 'invalid_grant', ok: false };
	}
	if (record.expiresAt < now) {
		await config.deviceAuthorizationStore.deleteByDeviceCodeHash(
			deviceCodeHash
		);

		return { error: 'expired_token', ok: false };
	}
	if (record.status === 'pending') {
		return { error: 'authorization_pending', ok: false };
	}
	if (record.status === 'denied' || record.userSub === undefined) {
		return { error: 'access_denied', ok: false };
	}

	// Single-use: drop the record before minting so a replay can't double-issue.
	await config.deviceAuthorizationStore.deleteByDeviceCodeHash(
		deviceCodeHash
	);
	const tokenSet = await issueTokenSet({
		audience: record.audience,
		clientId,
		config,
		dpopJkt,
		now,
		scopes: record.scopes,
		sub: record.userSub
	});

	return { ...tokenSet, ok: true };
};

// OIDC Client-Initiated Backchannel Authentication (CIBA Core 1.0). The desktop / web
// client hits /oauth2/bc-authorize with a `login_hint` for the user; the package resolves
// the hint via `resolveBackchannelUser`, persists a pending request, and fires
// `onBackchannelAuthRequest` so the consumer can push a notification to the user's phone.
// The user approves on the phone (consumer calls `approveBackchannelAuth`), and the
// client polls /oauth2/token with `grant_type=urn:openid:params:grant-type:ciba` to
// collect the tokens. Banking + healthcare + B2B-internal workflow.
const AUTH_REQ_ID_BYTES = 32;
const DEFAULT_BACKCHANNEL_TTL_MINUTES = 10;
const DEFAULT_BACKCHANNEL_TTL_MS =
	MILLISECONDS_IN_A_MINUTE * DEFAULT_BACKCHANNEL_TTL_MINUTES;
const DEFAULT_BACKCHANNEL_POLL_INTERVAL_SECONDS = 5;
export const CIBA_GRANT_TYPE = 'urn:openid:params:grant-type:ciba';

export type BackchannelAuthResponse = {
	auth_req_id: string;
	expires_in: number;
	interval: number;
};

export type BackchannelAuthError =
	| 'expired_login_hint_token'
	| 'invalid_client'
	| 'invalid_request'
	| 'unknown_user_id';

export const issueBackchannelAuth = async <UserType>({
	clientId,
	config,
	loginHint,
	bindingMessage,
	now = Date.now(),
	requestedScopes
}: {
	clientId: string;
	config: OidcProviderConfig<UserType>;
	loginHint: string;
	bindingMessage?: string;
	now?: number;
	requestedScopes: string[];
}): Promise<
	| { error: BackchannelAuthError; ok: false }
	| ({ ok: true } & BackchannelAuthResponse)
> => {
	if (!config.backchannelAuthStore || !config.resolveBackchannelUser) {
		return { error: 'invalid_request', ok: false };
	}
	const client =
		(await config.clientStore.findClient(clientId)) ??
		(await config.resolveClientIdMetadata?.(clientId));
	if (!client) return { error: 'invalid_client', ok: false };
	const resolved = await config.resolveBackchannelUser({
		client,
		loginHint
	});
	if (!resolved) return { error: 'unknown_user_id', ok: false };

	const authReqId = generateSecureToken(AUTH_REQ_ID_BYTES);
	const ttl = config.backchannelAuthTtlMs ?? DEFAULT_BACKCHANNEL_TTL_MS;
	const interval =
		config.backchannelPollIntervalSeconds ??
		DEFAULT_BACKCHANNEL_POLL_INTERVAL_SECONDS;

	await config.backchannelAuthStore.saveBackchannelAuth({
		authReqId,
		bindingMessage,
		clientId,
		createdAt: now,
		expiresAt: now + ttl,
		intervalSeconds: interval,
		scopes: requestedScopes,
		status: 'pending',
		userSub: resolved.sub
	});

	await config.onBackchannelAuthRequest?.({
		authReqId,
		bindingMessage,
		clientId,
		scopes: requestedScopes,
		userSub: resolved.sub
	});

	return {
		auth_req_id: authReqId,
		expires_in: Math.floor(ttl / MS_PER_SECOND),
		interval,
		ok: true
	};
};

export type BackchannelDecisionResult =
	| {
			error:
				| 'already_decided'
				| 'expired_token'
				| 'invalid_auth_req_id'
				| 'not_configured';
			ok: false;
	  }
	| { ok: true };

const decideBackchannel = async <UserType>(
	config: OidcProviderConfig<UserType>,
	authReqId: string,
	approval: { status: 'approved' | 'denied'; userSub?: string }
): Promise<BackchannelDecisionResult> => {
	if (!config.backchannelAuthStore) {
		return { error: 'not_configured', ok: false };
	}
	const record = await config.backchannelAuthStore.findByAuthReqId(authReqId);
	if (!record) return { error: 'invalid_auth_req_id', ok: false };
	if (record.expiresAt < Date.now()) {
		return { error: 'expired_token', ok: false };
	}
	if (record.status !== 'pending') {
		return { error: 'already_decided', ok: false };
	}
	await config.backchannelAuthStore.updateStatus(
		authReqId,
		approval.status,
		approval.userSub ?? record.userSub
	);

	return { ok: true };
};

export const approveBackchannelAuth = async <UserType>({
	authReqId,
	config,
	userSub
}: {
	authReqId: string;
	config: OidcProviderConfig<UserType>;
	userSub?: string;
}) =>
	decideBackchannel(config, authReqId, {
		status: 'approved',
		userSub
	});

export const denyBackchannelAuth = async <UserType>({
	authReqId,
	config
}: {
	authReqId: string;
	config: OidcProviderConfig<UserType>;
}) => decideBackchannel(config, authReqId, { status: 'denied' });

export type BackchannelExchangeError =
	| 'access_denied'
	| 'authorization_pending'
	| 'expired_token'
	| 'invalid_grant'
	| 'slow_down';

export type BackchannelExchangeResult =
	| {
			access_token: string;
			expires_in: number;
			id_token: string;
			ok: true;
			refresh_token: string;
			scope: string;
			token_type: 'Bearer' | 'DPoP';
	  }
	| { error: BackchannelExchangeError; ok: false };

export const exchangeBackchannelAuth = async <UserType>({
	authReqId,
	clientCertThumbprint,
	clientId,
	config,
	dpopJkt,
	now = Date.now()
}: {
	authReqId: string;
	clientCertThumbprint?: string;
	clientId: string;
	config: OidcProviderConfig<UserType>;
	dpopJkt?: string;
	now?: number;
}): Promise<BackchannelExchangeResult> => {
	if (!config.backchannelAuthStore) {
		return { error: 'invalid_grant', ok: false };
	}
	const record = await config.backchannelAuthStore.findByAuthReqId(authReqId);
	if (!record || record.clientId !== clientId) {
		return { error: 'invalid_grant', ok: false };
	}
	if (record.expiresAt < now) {
		await config.backchannelAuthStore.deleteByAuthReqId(authReqId);

		return { error: 'expired_token', ok: false };
	}
	// Poll-rate enforcement: if the client polls faster than `intervalSeconds` since
	// its last poll, bump the interval and return slow_down per spec.
	if (
		record.lastPolledAt !== undefined &&
		now - record.lastPolledAt < record.intervalSeconds * MS_PER_SECOND
	) {
		return { error: 'slow_down', ok: false };
	}
	await config.backchannelAuthStore.recordPoll(authReqId, now);

	if (record.status === 'pending') {
		return { error: 'authorization_pending', ok: false };
	}
	if (record.status === 'denied' || record.userSub === undefined) {
		return { error: 'access_denied', ok: false };
	}

	// Single-use: drop the record before minting so a replay can't double-issue.
	await config.backchannelAuthStore.deleteByAuthReqId(authReqId);
	const tokenSet = await issueTokenSet({
		clientCertThumbprint,
		clientId,
		config,
		dpopJkt,
		now,
		scopes: record.scopes,
		sub: record.userSub
	});

	return { ...tokenSet, ok: true };
};

/** Find a client the way the OIDC routes do: a stored (pre- or dynamically
 *  registered) client first, then a Client ID Metadata Document. */
export const resolveOAuthClient = async (
	config: Pick<
		OidcProviderConfig<unknown>,
		'clientStore' | 'resolveClientIdMetadata'
	>,
	clientId: string
) =>
	(await config.clientStore.findClient(clientId)) ??
	config.resolveClientIdMetadata?.(clientId);
