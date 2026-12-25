// A registered relying party — the apps that "Sign in with <yourapp>".
export type OAuthClient = {
	// OIDC back-channel logout endpoint. When present, this client receives signed
	// `logout_token` POSTs whenever a user with active refresh tokens for it signs out.
	backchannelLogoutUri?: string;
	clientId: string;
	/** Grant types this dynamically registered client declared. Undefined preserves
	 * the historical authorization-code default for statically configured clients. */
	grantTypes?: string[];
	// SHA-256 hash of the client secret. Omitted for public (PKCE-only) clients.
	hashedSecret?: string;
	// Inline JWKS for `private_key_jwt` client auth (RFC 7521/7523). The client signs a
	// `client_assertion` JWT with their private key; we verify it against one of these
	// public keys. Either this or `jwksUri` (or both) authenticates the client without
	// shared secrets — the form Microsoft Entra / Apple Business / FAPI expect.
	jwks?: JsonWebKey[];
	// URL we fetch + cache the client's JWKS from for `private_key_jwt`. Refreshed on
	// kid miss; consumers control cache TTL via the OidcProviderConfig.
	jwksUri?: string;
	name: string;
	// OIDC RP-initiated logout — the redirect targets allowed in `post_logout_redirect_uri`.
	postLogoutRedirectUris?: string[];
	redirectUris: string[];
	// FAPI-style hardening: when true, `/authorize` rejects requests that didn't go through
	// `/oauth2/par` first. Off by default — opt-in per client.
	requirePushedAuthorizationRequests?: boolean;
	// FAPI-style hardening: when true, `/authorize` requires a signed `request=<jwt>`
	// parameter (RFC 9101 JAR). Plain query-string requests are rejected with
	// `invalid_request_object`. Off by default — opt-in per client.
	requireSignedRequestObject?: boolean;
	scopes: string[];
	// RFC 8705 `self_signed_tls_client_auth` — when set, the client authenticates at the
	// token endpoint by presenting a TLS client cert whose SHA-256 thumbprint (base64url)
	// matches one entry in this list. Issued access tokens get a `cnf.x5t#S256` binding
	// (sender-constrained — a stolen bearer is useless without the cert's private key).
	tlsCertificateBoundThumbprints?: string[];
};

// One-use `jti` ledger for `client_assertion` JWTs — RFC 7523 §3 requires us to reject
// replays within the assertion's validity window. Entries are short-lived (~5 min by
// default; bounded by the assertion `exp`); a cleanup pass can prune expired ones.
export type ClientAssertionJtiStore = {
	// Returns true if this is the first time we've seen this (clientId, jti) pair AND
	// records it; false if we've seen it before (replay).
	recordIfFresh: (
		clientId: string,
		jti: string,
		expiresAt: number
	) => Promise<boolean>;
};

// A Pushed Authorization Request (RFC 9126). The RP POSTs the full authorize params to
// `/oauth2/par`; we store them under an opaque `request_uri` (90s TTL) and the RP redirects
// the user to `/authorize?client_id=...&request_uri=...`. Closes the URL-shoving attack
// surface — request params never traverse the user's browser.
export type PushedAuthorizationRequest = {
	clientId: string;
	createdAt: number;
	expiresAt: number;
	// Stored param bag — exactly what the RP POSTed (minus client auth fields). Whatever
	// `/authorize` would have read from the query string, we replay from here. Typed as
	// Record<string, string> because URL-encoded form bodies are flat strings.
	params: Record<string, string>;
	requestUriHash: string;
};

export type PushedAuthorizationRequestStore = {
	consumeRequest: (
		requestUriHash: string
	) => Promise<PushedAuthorizationRequest | undefined>;
	saveRequest: (request: PushedAuthorizationRequest) => Promise<void>;
};

export type OAuthClientStore = {
	// Optional — only needed when Dynamic Client Registration (RFC 7591/7592) is enabled.
	// Without these, DCR returns 501 unsupported, and the existing static-client model
	// (pre-registered via findClient) continues to work unchanged.
	deleteClient?: (clientId: string) => Promise<void>;
	findClient: (clientId: string) => Promise<OAuthClient | undefined>;
	saveClient?: (client: OAuthClient) => Promise<void>;
	updateClient?: (clientId: string, client: OAuthClient) => Promise<void>;
};

// The credential a Dynamic Client Registration client uses to manage its own registration
// (RFC 7592). Issued at registration time, hashed at rest, rotatable on update. One per client.
export type ClientRegistrationToken = {
	clientId: string;
	createdAt: number;
	tokenHash: string;
};

export type ClientRegistrationTokenStore = {
	deleteByClientId: (clientId: string) => Promise<void>;
	// Optional evidence-bearing operator variant. Package-owned stores implement it.
	deleteForClient?: (clientId: string) => Promise<number>;
	findByTokenHash: (
		tokenHash: string
	) => Promise<ClientRegistrationToken | undefined>;
	saveToken: (token: ClientRegistrationToken) => Promise<void>;
};

// Optional gate on Dynamic Client Registration — when configured, the POST /oauth2/register
// caller must present a valid `initial_access_token` in the Authorization header. Lets
// operators run a closed federation (only pre-issued tokens can register clients) without
// requiring open public DCR. Tokens are opaque + consumed on use.
export type InitialAccessTokenStore = {
	consumeToken: (tokenHash: string) => Promise<boolean>;
};

// A short-lived, single-use authorization code (PKCE- and optionally DPoP-bound).
export type AuthorizationCode = {
	// RFC 9470 — ACR value the user satisfied at /authorize time. Propagated as the
	// `acr` claim in the id_token (and access_token when present).
	acr?: string;
	audience?: string;
	claims?: Record<string, unknown>;
	clientId: string;
	codeChallenge: string;
	codeHash: string;
	createdAt: number;
	dpopJkt?: string;
	expiresAt: number;
	nonce?: string;
	redirectUri: string;
	scopes: string[];
	userId: string;
};

export type AuthorizationCodeStore = {
	// Atomically fetch and delete (codes are single-use).
	consumeCode: (codeHash: string) => Promise<AuthorizationCode | undefined>;
	// Optional operator boundary for globally revoking one client registration.
	deleteForClient?: (clientId: string) => Promise<number>;
	deleteForUserClient: (userId: string, clientId: string) => Promise<number>;
	saveCode: (code: AuthorizationCode) => Promise<void>;
};

// A refresh token — opaque, stored by hash, rotated on every use.
export type OidcRefreshToken = {
	// RFC 9470 — ACR satisfied at issuance time. Preserved across refresh so the new
	// id_token carries the same `acr` claim (the user hasn't re-authenticated since).
	acr?: string;
	audience?: string;
	claims?: Record<string, unknown>;
	clientId: string;
	createdAt: number;
	dpopJkt?: string;
	expiresAt: number;
	/** Stable identifier shared by every rotation descendant of one grant. */
	familyId: string;
	scopes: string[];
	tokenHash: string;
	userId: string;
};

export type OidcRefreshTokenConnection = {
	clientId: string;
	userId: string;
};

/**
 * One active refresh-token family: a single device or app grant and every rotation
 * descended from it. Public metadata only — token hashes never cross this boundary.
 */
export type OidcRefreshTokenFamily = {
	audience?: string;
	clientId: string;
	expiresAt: number;
	familyId: string;
	/** When the family's current refresh token was issued (its latest use). */
	issuedAt: number;
	scopes: string[];
	userId: string;
};

export type OidcRefreshTokenStore = {
	// `familyId` comes from the token itself, in the three methods that take it. A store can
	// use it to find the family by index; one that ignores it still works.
	// Atomically delete the family of a token, active or already used, and return it.
	consumeToken: (
		tokenHash: string,
		familyId?: string
	) => Promise<OidcRefreshToken | undefined>;
	deleteForUser: (userId: string) => Promise<void>;
	// Optional operator boundary for globally revoking one client registration.
	deleteForClient?: (clientId: string) => Promise<number>;
	// Removes every refresh-token family member for one relying party connection.
	// Hosts use this for per-client disconnect controls without revoking unrelated apps.
	deleteForUserClient: (userId: string, clientId: string) => Promise<number>;
	// Non-consuming lookup — only used by the introspection endpoint (RFC 7662).
	getToken: (tokenHash: string) => Promise<OidcRefreshToken | undefined>;
	// Distinct client ids holding non-expired refresh tokens for the user. Used by
	// OIDC back-channel logout to know which RPs to push a `logout_token` to.
	listClientIdsForUser: (userId: string) => Promise<string[]>;
	// Batch posture for operator connection inventories. Returns public ids only;
	// token hashes and credential material never cross this boundary.
	listConnections: () => Promise<OidcRefreshTokenConnection[]>;
	// Per-grant inventory for "connected devices" screens: every active family for a
	// user, optionally narrowed to one client. Expired and revoked families are omitted.
	listFamilies?: (
		userId: string,
		clientId?: string
	) => Promise<OidcRefreshTokenFamily[]>;
	// Active family lookup by id. Resource servers that stamp the family id into access
	// tokens (see `getAccessTokenClaims`) use this to reject tokens from a revoked grant
	// before their natural expiry.
	getFamily?: (
		familyId: string
	) => Promise<OidcRefreshTokenFamily | undefined>;
	// Revokes one family owned by `userId`, leaving the user's other grants for the same
	// client intact. Returns false when no such active family exists.
	revokeFamily?: (userId: string, familyId: string) => Promise<boolean>;
	/** Revoke a family when a previously consumed token is presented again. */
	revokeByConsumedToken: (
		tokenHash: string,
		familyId?: string
	) => Promise<boolean>;
	/** Atomically replace the active family token, or revoke on detected reuse. */
	rotateToken: (
		currentTokenHash: string,
		replacement: OidcRefreshToken,
		familyId?: string
	) => Promise<boolean>;
	saveToken: (token: OidcRefreshToken) => Promise<void>;
};

/** Server-side record for a short-lived, one-time WebSocket bootstrap ticket. */
export type SocketTicket = {
	audience: string;
	clientId: string;
	expiresAt: number;
	scopes: string[];
	subject: string;
	ticketHash: string;
};

export type SocketTicketStore = {
	/** Atomically delete and return a ticket. Expired tickets return undefined. */
	consumeTicket: (
		ticketHash: string,
		now?: number
	) => Promise<SocketTicket | undefined>;
	saveTicket: (ticket: SocketTicket) => Promise<void>;
};

// RFC 8628 device authorization. The device polls for the access token using `device_code`;
// the user authorizes on a second-device browser by entering `user_code` at the
// `verification_uri`. `status` flips pending→approved (or denied) when the user authenticates
// + confirms; `userSub` is populated at approval time so the device can mint a user-bound token.
export type DeviceAuthorizationStatus = 'approved' | 'denied' | 'pending';

export type DeviceAuthorization = {
	audience?: string;
	clientId: string;
	createdAt: number;
	deviceCodeHash: string;
	expiresAt: number;
	intervalSeconds: number;
	scopes: string[];
	status: DeviceAuthorizationStatus;
	userCode: string;
	userSub?: string;
};

// A back-channel `logout_token` delivery the dispatcher gave up on (network error or
// non-2xx from the RP). Persisted to the optional `LogoutDeliveryStore` so consumers can
// inspect (alerting), replay, or `removeFailure(id)` once handled.
export type LogoutDelivery = {
	attempts: number;
	clientId: string;
	createdAt: number;
	endpointUrl: string;
	id: string;
	lastError?: string;
	lastStatus?: number;
	logoutToken: string;
	userId: string;
};

export type LogoutDeliveryStore = {
	listFailed: (limit?: number) => Promise<LogoutDelivery[]>;
	recordFailure: (delivery: LogoutDelivery) => Promise<void>;
	removeFailure: (deliveryId: string) => Promise<void>;
};

export type DeviceAuthorizationStore = {
	deleteByDeviceCodeHash: (deviceCodeHash: string) => Promise<void>;
	// Includes pending device authorizations that are not yet user-bound.
	deleteForClient?: (clientId: string) => Promise<number>;
	deleteForUserClient: (userId: string, clientId: string) => Promise<number>;
	findByDeviceCodeHash: (
		deviceCodeHash: string
	) => Promise<DeviceAuthorization | undefined>;
	findByUserCode: (
		userCode: string
	) => Promise<DeviceAuthorization | undefined>;
	saveDeviceAuthorization: (
		deviceAuthorization: DeviceAuthorization
	) => Promise<void>;
	updateStatus: (
		deviceCodeHash: string,
		status: DeviceAuthorizationStatus,
		userSub?: string
	) => Promise<void>;
};

// OIDC Client-Initiated Backchannel Authentication (CIBA Core 1.0). The user authorizes
// on a second device — desktop client hits `/oauth2/bc-authorize`, server pushes a
// notification to the user's phone via the consumer's `onBackchannelAuthRequest` hook,
// user approves; client polls `/oauth2/token` with `grant_type=urn:openid:params:grant-type:ciba`
// and gets the tokens. Used by banking + healthcare + B2B-internal apps where the device
// initiating the request isn't where the user authenticates.

export type BackchannelAuthStatus = 'approved' | 'denied' | 'pending';

export type BackchannelAuthRequest = {
	authReqId: string;
	bindingMessage?: string;
	clientId: string;
	createdAt: number;
	expiresAt: number;
	/** Poll-mode interval seconds. Bumped by 5 each time the client polls faster than
	 *  allowed (returns `slow_down` until the new interval has elapsed). */
	intervalSeconds: number;
	lastPolledAt?: number;
	scopes: string[];
	status: BackchannelAuthStatus;
	userSub?: string;
};

export type BackchannelAuthStore = {
	deleteByAuthReqId: (authReqId: string) => Promise<void>;
	findByAuthReqId: (
		authReqId: string
	) => Promise<BackchannelAuthRequest | undefined>;
	recordPoll: (authReqId: string, at: number) => Promise<void>;
	saveBackchannelAuth: (request: BackchannelAuthRequest) => Promise<void>;
	updateStatus: (
		authReqId: string,
		status: BackchannelAuthStatus,
		userSub?: string
	) => Promise<void>;
};
