import type { SignInRelay } from './signInRelay';
import {
	CredentialsFor,
	CustomProviderCredentials,
	NonEmptyArray,
	OAuth2Client,
	OAuth2TokenResponse,
	ProviderConfig,
	ProviderOption,
	ProvidersMap
} from 'citra';
import {
	Cookie,
	type ElysiaStatus,
	type StatusMap,
	status as statusType,
	redirect as redirectType
} from 'elysia';
import type { ApiKeysConfig } from './apikeys/config';
import type { AgentAuthConfig } from './agents/config';
import type { AuditConfig } from './audit/config';
import type { AuthorizationConfig } from './authorization/config';
import type { ComplianceConfig } from './compliance/config';
import type { CredentialsConfig } from './credentials/config';
import type { AuthIdentityConflict } from './errors';
import type { AuthHtmxConfig, AuthHtmxUser } from './htmx/types';
import type { LockoutConfig } from './lockout/config';
import type { MfaConfig } from './mfa/config';
import type { VerificationProvider } from './verification/types';
import type { OidcProviderConfig } from './oidc/config';
import type { OrganizationsConfig } from './organizations/config';
import type { PasswordlessConfig } from './passwordless/config';
import type { PortalConfig } from './portal/config';
import type { RolesConfig } from './roles/config';
import type { ScimConfig } from './scim/config';
import type { SessionsConfig } from './session/sessionsConfig';
import type { IdentitiesConfig } from './identities/config';
import type { AuthSessionStore } from './session/types';
import type { SSOConfig } from './sso/config';
import type { TracingConfig } from './telemetry/tracing';
import type { WebAuthnConfig } from './webauthn/config';
import type { WebhooksConfig } from './webhooks/config';

export type AuthIntent = 'login' | 'link_identity' | 'link_connector';

export type OAuth2ProviderClientConfiguration<Provider extends ProviderOption> =
	{
		credentials: CredentialsFor<Provider>;
		searchParams?: [string, string][];
	} & (ProvidersMap[Provider]['scopeRequired'] extends true
		? { scope: NonEmptyArray<string> }
		: { scope?: string[] });

export type OAuth2ProviderConfiguration<Provider extends ProviderOption> =
	| OAuth2ProviderClientConfiguration<Provider>
	| Record<string, OAuth2ProviderClientConfiguration<Provider>>;

export type OAuth2ConfigurationOptions = {
	[Provider in ProviderOption]?: OAuth2ProviderConfiguration<Provider>;
};

/** One client of a caller-defined (custom) OAuth provider: the full citra
 *  ProviderConfig plus this app's credentials. Same optional scope /
 *  searchParams knobs as built-in provider clients. */
export type CustomProviderClientConfiguration = {
	credentials: CustomProviderCredentials;
	providerConfig: ProviderConfig;
	scope?: string[];
	searchParams?: [string, string][];
};

/** Caller-defined providers keyed by YOUR provider name (any key that isn't a
 *  built-in citra provider). Single client or named client variants — the same
 *  shape as providersConfiguration. Registered providers get the full route
 *  set (authorize/callback/refresh/revoke/linked-providers) like built-ins. */
export type CustomProvidersConfiguration = Record<
	string,
	| CustomProviderClientConfiguration
	| Record<string, CustomProviderClientConfiguration>
>;

export type UserSessionId = `${string}-${string}-${string}-${string}-${string}`;

/** Stamped on a session created via admin impersonation (`startImpersonation`). RFC 8693
 *  actor semantics: `actorId`/`actorEmail` are the admin acting as the user, `reason` is
 *  required and audited, `returnToSessionId` is the admin's own session to restore on exit.
 *  Surfaced by userStatus so your UI can show an "impersonating" banner.
 *
 *  `readOnly` is the RFC 8693 §6 "down-scope the delegated session" lever, surfaced for the
 *  app to enforce: when true this is a GHOST/observe-only session — the app should reject
 *  writes (and suppress side-effects) so an admin can watch a member's account without
 *  disturbing them. The package only CARRIES the flag (it can't know your routes); enforce
 *  it in your own request guard. Absent/false = full-access acting session. */
export type Impersonator = {
	actorEmail?: string;
	actorId: string;
	/** Set when the actor is not a member (`startExternalImpersonation`): the
	 *  kind of account the app vouched for, such as `admin`. */
	actorKind?: string;
	readOnly?: boolean;
	reason: string;
	returnToSessionId?: UserSessionId;
	startedAt: number;
	/** Sandbox lever, surfaced for the app to enforce: when true, the app should
	 *  suppress outbound side-effects (emails / SMS / push / notifications)
	 *  triggered while acting as the member — so an admin can run a flow and watch
	 *  the behavior WITHOUT the member or their partners being contacted. Like
	 *  `readOnly`, the package only carries it; enforce it at your emitters.
	 *  Independent of `readOnly` (a session can act AND suppress = "sandbox"). */
	suppressSideEffects?: boolean;
};

export type SessionData<UserType> = {
	/** Snapshot of your user, serialized into the session at login and handed to
	 *  `protectRoute`/`userStatus` as-is — it is NOT re-read from your user table per
	 *  request. Mutations made after login (role grants, bans, tier changes) stay
	 *  invisible to existing sessions until you rewrite the snapshot with
	 *  `refreshUserSessions`. */
	user: UserType;
	/** OAuth provider access token. Optional: credential / SSO sessions are not backed
	 *  by a provider token, so they omit it. Only the OAuth routes (profile, refresh,
	 *  revoke) read it, and they are all gated on an `auth_provider`. */
	accessToken?: string;
	refreshToken?: string;
	/** Normalized OAuth subject retained for provider operations that target an
	 *  account identifier instead of a token, such as Withings revocation. */
	oauthSubject?: string | number;
	expiresAt: number;
	/** When the session was last established by an actual authentication (login, OAuth
	 *  callback, or MFA challenge — NOT a token refresh). Drives step-up `requireRecentAuth`. */
	authenticatedAt?: number;
	/** SAML SP-initiated Single Logout context, captured at the SAML ACS. Lets
	 *  `{ssoRoute}/saml/:org/logout` build a signed LogoutRequest (the IdP needs the original
	 *  NameID + SessionIndex) for the connection the session was created from. */
	samlLogout?: {
		connectionId: string;
		nameId: string;
		sessionIndex?: string;
	};
	/** Present only when this session was created via admin impersonation. */
	impersonator?: Impersonator;
	/** True for a guest/anonymous session (createAnonymousSession) that can later be
	 *  upgraded by a real login. */
	anonymous?: boolean;
	/** How this session signed in: an OAuth provider name (`google`), `passkey`,
	 *  `password`, `magic_link`, `otp` or `sso`. Shown in session lists. */
	signInMethod?: string;
	/** The browser's User-Agent at sign-in, for "Chrome on Windows" in session lists. */
	userAgent?: string;
};

export type SessionRecord<UserType> = Record<
	UserSessionId,
	SessionData<UserType>
>;

export type UnregisteredSessionData = {
	userIdentity?: JsonObject;
	sessionInformation?: JsonObject;
	expiresAt: number;
	accessToken?: string;
	refreshToken?: string;
	oauthSubject?: string | number;
};

export type UnregisteredSessionRecord = Record<
	UserSessionId,
	UnregisteredSessionData
>;

export type ResolvedOAuthAuthorization = {
	userIdentity: JsonObject;
	accessToken: string;
	oauthSubject?: string | number;
	refreshToken?: string;
	expiresAt?: number;
	tokenType?: string;
};

// `status` + `response` is the shape every Elysia 2 beta shares: through
// 2.0.0-beta.6 `status` is a getter beside `code`, and from 2.0.0-beta.21
// `code` is gone. Picking `code` made every `status(...)` returned from an
// auth callback a type error on newer Elysia; `isStatusResponse` already
// detects a status box by `status` at runtime.
export type StatusReturn = Pick<
	ElysiaStatus<number | keyof StatusMap, unknown>,
	'response' | 'status'
>;

export type OnNewUser<UserType> = (
	userIdentity: JsonObject
) =>
	| UserType
	| StatusReturn
	| Response
	| Promise<UserType | StatusReturn | Response>;

export type GetUser<UserType> = (
	userIdentity: JsonObject
) =>
	| UserType
	| StatusReturn
	| Response
	| null
	| undefined
	| Promise<UserType | StatusReturn | Response | null | undefined>;

export type CallbackCookie = Record<string, Cookie<unknown>> & {
	auth_client: Cookie<string | undefined>;
	auth_intent: Cookie<AuthIntent | undefined>;
	user_session_id: Cookie<UserSessionId | undefined>;
};

export type CallbackContext<UserType> = {
	providerInstance: OAuth2Client<ProviderOption>;
	/** Configured provider name — a built-in citra key or a customProviders key. */
	authProvider: string;
	/** The provider's citra config — pass to instantiateUserSession so identity
	 *  extraction works for custom providers too. */
	providerConfiguration: ProviderConfig;
	authClient?: string;
	authIntent: AuthIntent;
	tokenResponse: OAuth2TokenResponse;
	session: SessionRecord<UserType>;
	unregisteredSession: UnregisteredSessionRecord;
	/** Fresh, cookie-backed ID for login; prior records are removed from the
	 *  context. Linking retains the existing ID. instantiateUserSession rotates
	 *  again: after calling it, use cookie.user_session_id.value, not this snapshot. */
	userSessionId: UserSessionId;
	originUrl: string;
	cookie: CallbackCookie;
	currentUser?: UserType;
	/** The callback request; pass it to `instantiateUserSession` to record the device. */
	request?: Request;
	status: typeof statusType;
	redirect: typeof redirectType;
};

export type ResolveAuthIntent<UserType> =
	| (({
			authProvider,
			authClient,
			originUrl,
			session,
			userSessionId,
			currentUser
	  }: {
			authProvider: string;
			authClient?: string;
			originUrl: string;
			session: SessionRecord<UserType>;
			userSessionId?: UserSessionId;
			currentUser?: UserType;
	  }) => AuthIntent | Promise<AuthIntent>)
	| undefined;

export type OnCallbackSuccess<UserType> =
	| ((
			context: CallbackContext<UserType>
	  ) =>
			| void
			| Response
			| StatusReturn
			| Promise<void | Response | StatusReturn>)
	| undefined;

export type OnLinkIdentity<UserType> =
	| ((
			context: CallbackContext<UserType>
	  ) =>
			| void
			| Response
			| StatusReturn
			| Promise<void | Response | StatusReturn>)
	| undefined;

export type OnLinkIdentityConflict<UserType> =
	| ((
			context: CallbackContext<UserType> & {
				conflict: AuthIdentityConflict;
			}
	  ) =>
			| void
			| Response
			| StatusReturn
			| Promise<void | Response | StatusReturn>)
	| undefined;

export type OnLinkConnector<UserType> =
	| ((
			context: CallbackContext<UserType>
	  ) =>
			| void
			| Response
			| StatusReturn
			| Promise<void | Response | StatusReturn>)
	| undefined;

export type OnCallbackError =
	| (({
			error,
			authProvider,
			originUrl
	  }: {
			authProvider: string;
			authClient?: string;
			error: unknown;
			originUrl: string;
	  }) => void | Promise<void>)
	| undefined;

export type OnAuthorizeSuccess =
	| (({
			authProvider,
			authClient,
			authIntent,
			authorizationUrl
	  }: {
			authProvider: string;
			authClient?: string;
			authIntent?: AuthIntent;
			authorizationUrl: URL;
	  }) => void | Promise<void>)
	| undefined;

export type OnAuthorizeError =
	| (({
			error,
			authProvider
	  }: {
			authProvider: string;
			authClient?: string;
			error: unknown;
	  }) => void | Promise<void>)
	| undefined;

export type OnRefreshSuccess =
	| (({
			tokenResponse,
			authProvider
	  }: {
			tokenResponse: OAuth2TokenResponse;
			authProvider: string;
			authClient?: string;
	  }) => void | Promise<void>)
	| undefined;

export type OnRefreshError =
	| (({
			error,
			authProvider
	  }: {
			authProvider: string;
			authClient?: string;
			error: unknown;
	  }) => void | Promise<void>)
	| undefined;

export type OnProfileSuccess =
	| (({
			userProfile,
			authProvider
	  }: {
			userProfile: Record<string, unknown>;
			authProvider: string;
			authClient?: string;
	  }) => void | Promise<void>)
	| undefined;

export type OnProfileError =
	| (({
			error,
			authProvider
	  }: {
			authProvider: string;
			authClient?: string;
			error: unknown;
	  }) => void | Promise<void>)
	| undefined;

export type OnRevocationSuccess =
	| (({
			tokenToRevoke,
			authProvider
	  }: {
			tokenToRevoke: string | number;
			authProvider: string;
			authClient?: string;
	  }) => void | Promise<void>)
	| undefined;

export type OnRevocationError =
	| (({
			error,
			authProvider
	  }: {
			authProvider: string;
			authClient?: string;
			error: unknown;
	  }) => void | Promise<void>)
	| undefined;

export type OnStatus<UserType> =
	| (({
			impersonator,
			user
	  }: {
			impersonator?: Impersonator;
			user: UserType | null;
	  }) => void | Promise<void>)
	| undefined;

export type OnSignOut<UserType> =
	| (({
			authProvider,
			userSessionId,
			session
	  }: {
			/** Set only when the session was minted by the OAuth2 `/authorize` flow —
			 *  credentials, MFA, passwordless, SSO, WebAuthn, and impersonation-minted
			 *  sessions sign out without one. Use it to revoke the upstream provider
			 *  token when present; ignore when undefined. */
			authProvider: string | undefined;
			userSessionId: UserSessionId;
			session: SessionRecord<UserType>;
	  }) => void | Promise<void>)
	| undefined;

export type OnSessionCleanup<UserType> =
	| (({
			removedSessionCount,
			removedSessions,
			removedUnregisteredSessionCount,
			removedUnregisteredSessions
	  }: {
			/** Total removed, including SQL fast-path rows whose values were never loaded. */
			removedSessionCount: number;
			removedSessions: Map<UserSessionId, SessionData<UserType>>;
			/** Total unregistered sessions removed, including SQL fast-path rows. */
			removedUnregisteredSessionCount: number;
			removedUnregisteredSessions: Map<
				UserSessionId,
				UnregisteredSessionData
			>;
	  }) => void | Promise<void>)
	| undefined;

export type RouteString = `/${string}`;
export type AuthorizeRoute = `${string}/:provider${'' | `/${string}`}`;

export type AuthConfig<UserType> = {
	/** Canonical user resolver: load the application user for a session subject
	 *  (`sub`). REQUIRED, and the single source of truth for `UserType` — every
	 *  other user-typed callback (`credentials.getUserByEmail`,
	 *  `sso.getSsoUser`, `onCallbackSuccess`, …) is checked against the shape
	 *  `getUser` returns (via `NoInfer`), so they cannot disagree. This is also
	 *  the resolver the package uses to hydrate the typed `user` in
	 *  `protectRoute`'s context. */
	getUser: (sub: string) => UserType | null | Promise<UserType | null>;
	/** Authenticated, server-owned web and native push registration. Requires `oidc`. */
	push?: import('./nativePush').PushConfig<NoInfer<UserType>>;
	/** @deprecated Use `push`. */
	nativePush?: import('./nativePush').NativePushConfig<NoInfer<UserType>>;
	providersConfiguration: OAuth2ConfigurationOptions;
	/** Bring-your-own OAuth providers (citra createCustomOAuth2Client) — keys
	 *  must not collide with built-in provider names. */
	customProviders?: CustomProvidersConfiguration;
	/** Override the `Secure` attribute on every cookie the package sets (session, OAuth state,
	 *  code_verifier, SSO nonce, ring, etc.). When omitted, defaults to
	 *  `process.env.NODE_ENV === 'production'` — matching the convention used by
	 *  express-session / iron-session / lucia / better-auth, and the only way non-browser
	 *  HTTP clients (curl, SSR fetch, test runners) can round-trip cookies on a plain-HTTP
	 *  dev server. If you run prod without setting `NODE_ENV=production`, set
	 *  `cookieSecure: true` explicitly. */
	cookieSecure?: boolean;
	/** OpenTelemetry instrumentation. Pass your configured `TracerProvider` (from
	 *  `@opentelemetry/sdk-trace-node` / `-web` / `-bun`) and the package emits spans for
	 *  every key flow: `auth.credentials.login`, `auth.oauth.callback`, `auth.mfa.challenge`,
	 *  `auth.webhook.deliver`, etc. Pipe the spans into Datadog / Honeycomb / Grafana Tempo /
	 *  Sentry / Jaeger / whichever APM you already pay for. `@opentelemetry/api` is an
	 *  OPTIONAL peer dep — consumers that leave `tracing` unset never load it. */
	tracing?: TracingConfig;
	authorizeRoute?: AuthorizeRoute;
	/** Let sign-ins start and finish on a copy's own address that the
	 *  provider doesn't return to (a preview at a new address each time, an
	 *  alias): its state carries, signed, that copy's own address, and the
	 *  public callback sends the browser back there. See `SignInRelay`. */
	signInRelay?: SignInRelay;
	profileRoute?: RouteString;
	callbackRoute?: RouteString;
	refreshRoute?: RouteString;
	revokeRoute?: RouteString;
	signoutRoute?: RouteString;
	/** Where an AbsoluteJS sign-in (`absolutejs`) says that someone was signed out or
	 *  suspended there, which ends their sessions here. Defaults to
	 *  `/oauth2/backchannel-logout`. */
	backchannelLogoutRoute?: RouteString;
	statusRoute?: RouteString;
	/** How often this instance sweeps expired sessions. `false` leaves it to the host,
	 *  which one process serving many tenants needs: one sweep, not one per tenant. */
	cleanupIntervalMs?: number | false;
	maxSessions?: number;
	sessionDurationMs?: number;
	authSessionStore?: AuthSessionStore<NoInfer<UserType>>;
	/** Append-only audit logging. When present, `auth()` emits structured events
	 *  (register, login, mfa_*, password_reset, logout, …) from every flow into the
	 *  `auditStore` and/or `onAuditEvent` hook. SOC 2 prerequisite. */
	audit?: AuditConfig<NoInfer<UserType>>;
	/** Local email/password (credentials) block. Additive and optional — when present,
	 *  mounts register / verify-email / login / reset-password routes that produce the
	 *  same `SessionData<UserType>` as OAuth, transparent to `protectRoute`. */
	credentials?: CredentialsConfig<NoInfer<UserType>>;
	/** Passwordless login: magic links + email OTP. When present, mounts the magic-link flow
	 *  (if `onSendMagicLink` is set) and/or the OTP flow (if `onSendOtp` is set) under
	 *  `{passwordlessRoute}`; each verify route resolves the email to a user and mints the same
	 *  `SessionData<UserType>` as every other flow. */
	passwordless?: PasswordlessConfig<NoInfer<UserType>>;
	/** Multi-factor auth (TOTP + backup codes). When present alongside `credentials`,
	 *  `auth()` auto-wires the login MFA gate, mounts the enroll/challenge routes, and
	 *  promotes the parked session once a factor is verified. */
	mfa?: MfaConfig<NoInfer<UserType>>;
	/** Provider-managed phone verification (Twilio Verify, etc.). When absent,
	 * MFA can use the built-in locally generated code flow through onSendSmsCode. */
	verificationProvider?: VerificationProvider;
	/** Per-identity attempt throttling + account lockout on the credential login route
	 *  (progressive: locks after `maxAttempts` failures within `windowMs`). */
	lockout?: LockoutConfig;
	/** Self-service session management: `GET /auth/sessions` (list the caller's active
	 *  sessions) and `DELETE /auth/sessions/:id` (remote revoke). Requires an
	 *  `authSessionStore` that can enumerate sessions. */
	sessions?: SessionsConfig<NoInfer<UserType>>;
	/** Sign-in identities: several provider accounts opening one user. Mounts
	 *  `GET /auth/identities` (the caller's linked sign-in methods) and
	 *  `DELETE /auth/identities/:id` (unlink, never the last way in). Link new ones from
	 *  `onLinkIdentity` with `linkCallbackIdentity`. */
	identities?: IdentitiesConfig<NoInfer<UserType>>;
	/** Per-organization enterprise SSO (the WorkOS-style model). When present, mounts
	 *  `GET {ssoRoute}/oidc/:organizationId/authorize` + `.../callback`, resolves the org's
	 *  OIDC connection from `ssoConnectionStore`, verifies the id_token in-house against the
	 *  issuer's JWKS, and mints the same `SessionData<UserType>` as every other flow. */
	sso?: SSOConfig<NoInfer<UserType>>;
	/** SCIM 2.0 auto-provisioning for enterprise directory sync (Okta / Azure AD). When present,
	 *  mounts `{scimRoute}/Users` (+ `/ServiceProviderConfig`) with per-org bearer-token auth via
	 *  `scimTokenStore`, and maps SCIM resources to the consumer's user store through hooks. */
	scim?: ScimConfig;
	/** Machine-to-machine authentication: static API keys (`sk_…`) + the OAuth2
	 *  client_credentials grant. When `apiClientStore` + `accessTokenStore` are set,
	 *  mounts `{tokenRoute}` (defaults `/auth/api/token`) so registered clients can
	 *  exchange `client_id`/`client_secret` for short-lived `at_…` access tokens.
	 *  Pair with the exported `createApiKey` / `resolveApiPrincipal` / `hasScopes`
	 *  helpers to issue and guard with static keys. */
	apikeys?: ApiKeysConfig;
	/** Standards-first delegated agent authorization. Mounts RFC 9728 protected-resource
	 * metadata and contributes `protectAgent`, while protocol adapters normalize verified
	 * credentials into durable agent registrations + user delegations. */
	agentAuth?: AgentAuthConfig;
	/** OAuth2 / OIDC provider — makes your app an identity provider ("Sign in with
	 *  <yourapp>"). Mounts `{oidcRoute}/authorize` + `/token` + `/jwks` and
	 *  `/.well-known/openid-configuration`: authorization_code + mandatory PKCE, ES256
	 *  JWTs signed by a key you own (self-hosted JWKS), refresh-token rotation, and
	 *  optional DPoP (RFC 9449) sender-constrained tokens. The authorize endpoint reuses
	 *  the package session, so the IdP login gets passkeys / MFA / SSO for free. */
	oidc?: OidcProviderConfig<NoInfer<UserType>>;
	/** First-class multi-tenancy (the WorkOS model). When present, mounts organization +
	 *  membership + invitation routes under `{organizationsRoute}`: list the caller's orgs, create
	 *  one (caller becomes owner), invite/accept/revoke by email, and list/remove members. Ties the
	 *  bare `organizationId` used by SSO/SCIM/RBAC into a real tenant model with org-scoped roles. */
	organizations?: OrganizationsConfig<NoInfer<UserType>>;
	/** Admin portal — the WorkOS self-serve "setup link" model, headless. When present, mounts
	 *  `{portalRoute}` endpoints a customer's IT admin (holding a scoped setup token from
	 *  `createSetupSession`) calls to read the service-provider URLs and configure their own SSO
	 *  connection / SCIM token. JSON contract, so the portal UI can be built in any framework. */
	portal?: PortalConfig;
	/** Org-scoped roles & permissions (builds on `organizations`). When present, mounts routes to
	 *  list an org's role definitions and set a member's roles. Pair with
	 *  `createMembershipPermissionResolver` to make `authorization.hasPermission` turnkey. */
	roles?: RolesConfig<NoInfer<UserType>>;
	/** Role-based / attribute-based access control (E4). When present, `auth()` exposes a
	 *  `protectPermission(check, handler)` derive (alongside `protectRoute`) that delegates the
	 *  decision to your `hasPermission` hook — the package stays schema-agnostic about roles. */
	authorization?: AuthorizationConfig<NoInfer<UserType>>;
	/** GDPR/CCPA self-service compliance (E5). When present, mounts `GET {complianceRoute}/export`
	 *  (right to access) and `DELETE {complianceRoute}` (right to erasure — runs your delete hook,
	 *  revokes the user's sessions, clears the cookie). Pair with `audit.redact` for PII redaction. */
	compliance?: ComplianceConfig<NoInfer<UserType>>;
	/** Lets AbsoluteJS Studio sign its AI in as a test account the person
	 *  approved, in development only. See `StudioTestSessionConfig`. */
	studioTestSession?: import('./studioTestSession/config').StudioTestSessionConfig<
		NoInfer<UserType>
	>;
	/** Passwordless / passkey auth (WebAuthn). When present, mounts the registration ceremony
	 *  (`{webauthnRoute}/register/options` + `/verify`, adds a passkey to the authenticated caller)
	 *  and the authentication ceremony (`.../authenticate/options` + `/verify`, passwordless sign-in
	 *  → mints the same `SessionData<UserType>`). A `webauthnAdapter` wraps a vetted library (e.g.
	 *  `@simplewebauthn/server`); the package never bundles the WebAuthn crypto. */
	webauthn?: WebAuthnConfig<NoInfer<UserType>>;
	/** Signed outbound webhooks. When present, every emitted auth event (the audit taxonomy) is
	 *  HMAC-signed (Standard Webhooks scheme) and POSTed to each endpoint. Delivery is best-effort
	 *  and isolated per endpoint; configuring this alone (without `audit`) is enough to turn on
	 *  event emission. PII redaction (`audit.redact`) applies before delivery. */
	webhooks?: WebhooksConfig;
	/** Records what auth sees while it runs (store calls, provider
	 *  sign-ins, sent codes, cleanup, audit and webhook delivery) for the
	 *  checks in `@absolutejs/auth/health`. Create it with
	 *  `createAuthHealthMonitor()` and hand the same monitor to
	 *  `createAuthHealthChecks`. */
	health?: import('./health/monitor').AuthHealthMonitor;
	/** Enable the built-in HTMX fragment routes (login, identities, connectors,
	 *  account, signout, delete-account). Supply provider display data + the
	 *  identity/connector data actions; the package owns the route wiring and
	 *  renderers. See @absolutejs/auth/ui to override individual fragments.
	 *
	 *  Only available when `UserType` has the fields the fragments render
	 *  (`sub` + optional email/name); users that don't enable HTMX are never
	 *  constrained. */
	htmx?: NoInfer<UserType> extends AuthHtmxUser ? AuthHtmxConfig : never;
	unregisteredSessionDurationMs?: number;
	/** Require connector/identity consent to return to the session that started it. */
	bindLinkingToSession?: boolean;
	resolveAuthIntent?: ResolveAuthIntent<NoInfer<UserType>>;
	onAuthorizeSuccess?: OnAuthorizeSuccess;
	onAuthorizeError?: OnAuthorizeError;
	onCallbackSuccess?: OnCallbackSuccess<NoInfer<UserType>>;
	onLinkIdentity?: OnLinkIdentity<NoInfer<UserType>>;
	onLinkIdentityConflict?: OnLinkIdentityConflict<NoInfer<UserType>>;
	onLinkConnector?: OnLinkConnector<NoInfer<UserType>>;
	onCallbackError?: OnCallbackError;
	onStatus?: OnStatus<NoInfer<UserType>>;
	onRefreshSuccess?: OnRefreshSuccess;
	onRefreshError?: OnRefreshError;
	onSignOut?: OnSignOut<NoInfer<UserType>>;
	onRevocationSuccess?: OnRevocationSuccess;
	onRevocationError?: OnRevocationError;
	onProfileSuccess?: OnProfileSuccess;
	onProfileError?: OnProfileError;
	onSessionCleanup?: OnSessionCleanup<NoInfer<UserType>>;
};

/** The serializable subset of `AuthConfig` — the route paths, session durations, and
 *  limits that can live in a data file (`auth.config.ts` via `defineAuthSettings`) and
 *  be edited from tooling, separate from the code wiring (stores, hooks, callbacks)
 *  that stays in the `auth()` call. Spread alongside the rest:
 *  `auth({ ...defineAuthSettings({...}), authSessionStore, providersConfiguration })`. */
export type AuthSettings = Pick<
	AuthConfig<unknown>,
	| 'authorizeRoute'
	| 'backchannelLogoutRoute'
	| 'callbackRoute'
	| 'cleanupIntervalMs'
	| 'maxSessions'
	| 'profileRoute'
	| 'refreshRoute'
	| 'revokeRoute'
	| 'sessionDurationMs'
	| 'signoutRoute'
	| 'statusRoute'
	| 'unregisteredSessionDurationMs'
>;

export type ClientProviderEntry = {
	providerConfiguration: ProviderConfig;
	requiresPKCE: boolean;
	clientName?: string;
	providerInstance: OAuth2Client<ProviderOption>;
	scope?: string[];
	searchParams?: [string, string][];
};

export type ClientProviderGroup = {
	entries: Record<string, ClientProviderEntry>;
	isSingleClient: boolean;
};

export type ClientProviders = Record<string, ClientProviderGroup>;

export type InsantiateUserSessionProps<UserType> = {
	authProvider: string;
	/** Required for custom providers (names outside the citra registry). */
	providerConfiguration?: ProviderConfig;
	tokenResponse: OAuth2TokenResponse;
	session: SessionRecord<UserType>;
	unregisteredSession: UnregisteredSessionRecord;
	providerInstance: OAuth2Client<ProviderOption>;
	user_session_id: Cookie<UserSessionId | undefined>;
	onNewUser: OnNewUser<NoInfer<UserType>>;
	getUser: GetUser<NoInfer<UserType>>;
	cookieSecure?: boolean;
	resolvedAuthorization?: ResolvedOAuthAuthorization;
	sessionDurationMs?: number;
	unregisteredSessionDurationMs?: number;
	/** Records the sign-in device on the session (its User-Agent). */
	request?: Request;
	/** Defaults to `authProvider`. */
	signInMethod?: string;
	/** Keep the session cookie for `sessionDurationMs`, across browser restarts,
	 *  instead of dropping it when the browser closes. */
	persistentCookie?: boolean;
};
export type JsonPrimitive = boolean | null | number | string;
export type JsonValue = JsonPrimitive | JsonObject | JsonValue[];
export type JsonObject = { [key: string]: JsonValue };

export const isJsonValue = (value: unknown): value is JsonValue => {
	if (
		value === null ||
		typeof value === 'boolean' ||
		typeof value === 'string'
	)
		return true;
	if (typeof value === 'number') return Number.isFinite(value);
	if (Array.isArray(value)) return value.every(isJsonValue);
	if (typeof value !== 'object') return false;

	return Object.values(value).every(isJsonValue);
};

export const parseJsonObject = (value: unknown) => {
	if (
		!isJsonValue(value) ||
		value === null ||
		Array.isArray(value) ||
		typeof value !== 'object'
	)
		throw new TypeError('Expected a JSON object');

	return value;
};
