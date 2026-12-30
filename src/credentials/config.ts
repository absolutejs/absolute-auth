import type { RecoveryDelivery } from '../recoveryDelivery';
import { MILLISECONDS_IN_A_DAY, MILLISECONDS_IN_AN_HOUR } from '../constants';
import type { LockoutGuard } from '../lockout/config';
import type { AuthSessionStore } from '../session/types';
import type { OrganizationId } from '../tenancy';
import type { TrustedOriginPolicy } from '../csrf';
import type { RouteString, StatusReturn, UserSessionId } from '../types';
import type { PasswordPolicy } from './passwordPolicy';
import type { CredentialStore } from './types';

export const DEFAULT_CREDENTIAL_SESSION_TTL_MS = MILLISECONDS_IN_A_DAY;
export const DEFAULT_RESET_TOKEN_TTL_MS = MILLISECONDS_IN_AN_HOUR;
export const DEFAULT_VERIFICATION_TOKEN_TTL_MS = MILLISECONDS_IN_A_DAY;

export type CredentialIdentity = {
	email: string;
	organizationId?: OrganizationId;
};

export type CredentialEmailType = 'reset_password' | 'verify_email';

export type CredentialEmailMessage = {
	email: string;
	expiresAt: number;
	token: string;
	type: CredentialEmailType;
};

// The consumer owns the user table; the package asks for users through these hooks and
// owns only password hashes + tokens via `credentialStore`. Every block is additive and
// routes are overridable, matching the existing OAuth config surface.
/** Why a password cannot be reset: `unknown` when no account or password has this address,
 *  `pending` when a sign-up was never confirmed, `disabled` when the password is not active. */
export type PasswordResetUnavailableReason = 'disabled' | 'pending' | 'unknown';

export type CredentialsConfig<UserType> = {
	recoveryDelivery?: RecoveryDelivery;
	// When true, a successful login also checks the password against HIBP; if it
	// has since appeared in a breach the session is still issued but the response
	// carries `passwordCompromised: true` so the consumer can force a reset.
	checkBreachesOnLogin?: boolean;
	credentialStore: CredentialStore;
	/** When `trustedOrigins` is set, whether an untrusted Origin is REJECTED
	 *  (default true) or merely reported via `onUntrustedOrigin` (false = a
	 *  report-only rollout that never blocks). */
	enforceTrustedOrigins?: boolean;
	getUserByEmail: (
		email: string
	) => Promise<UserType | null | undefined> | UserType | null | undefined;
	// Decide whether this user must complete an MFA challenge before the session is
	// promoted. Receives request context (IP, UA, Cloudflare headers, etc.) so the
	// consumer can adapt the gate to the request — e.g. always require MFA when
	// `scoreRisk(...)` says the login is unusual, while letting trusted devices skip.
	// Original `(user) => boolean` signatures keep working unchanged because the new
	// `context` is the optional second positional argument.
	isMfaRequired?: (
		user: UserType,
		context?: { headers: Record<string, string | undefined>; ip?: string }
	) => boolean | Promise<boolean>;
	// The header a CDN in front of this app sets to the client's address, such as
	// `cf-connecting-ip` (Cloudflare) or `do-connecting-ip` (DigitalOcean App
	// Platform). Only that CDN can be trusted to set it, and any client can send
	// it otherwise, so it is read only when named here. Without it the client IP
	// is the first `x-forwarded-for` entry, which a reverse proxy sets.
	clientIpHeader?: string;
	// Optional custom password verifier — overrides the default `Bun.password.verify`
	// (which already handles argon2id + bcrypt natively). Wire this when imported
	// credentials use a non-bcrypt/argon2 algorithm (Auth0 PBKDF2, AWS Cognito
	// SHA-256, scrypt, …) — see `legacyHashers.ts` for shipped helpers.
	passwordVerifier?: (
		plainPassword: string,
		storedHash: string
	) => Promise<boolean>;
	// When true, after a successful login against a stored hash that is NOT native
	// Argon2id or bcrypt, re-hash the plaintext with Argon2id + save it back to the
	// credential store. Lets imported users transparently migrate to the native hash
	// on their next sign-in.
	rehashOnLogin?: boolean;
	loginRoute?: RouteString;
	// `identity` carries the normalized email plus any extra register-body fields
	// (e.g. given_name) the consumer's signup form sends — read them off `identity`.
	onCreateCredentialUser: (
		identity: CredentialIdentity & Record<string, unknown>
	) =>
		| Promise<Response | StatusReturn | UserType>
		| Response
		| StatusReturn
		| UserType;
	onCredentialsLoginError?: (context: {
		email: string;
		error: unknown;
	}) => void | Promise<void>;
	onCredentialsLoginSuccess?: (context: {
		user: UserType;
		userSessionId: UserSessionId;
	}) => void | Promise<void>;
	onEmailVerified?: (context: { email: string }) => void | Promise<void>;
	/** Called (in the enumeration-safe default) when someone tries to register an
	 *  email that already exists — send the real owner a "you already have an
	 *  account, sign in" email out-of-band. Not called when
	 *  `revealRegistrationConflicts` is true. */
	onExistingAccount?: (context: { email: string }) => void | Promise<void>;
	onPasswordReset?: (context: { email: string }) => void | Promise<void>;
	/** Called when someone asks to reset a password that cannot be reset. The answer to
	 *  them stays the same either way; this is where to tell the inbox itself, so nobody
	 *  waits for a link that never comes. Runs with the reset email, after the answer. */
	onPasswordResetUnavailable?: (context: {
		email: string;
		reason: PasswordResetUnavailableReason;
	}) => void | Promise<void>;
	onRegistrationSuccess?: (context: {
		email: string;
		user: UserType;
	}) => void | Promise<void>;
	onSendEmail: (message: CredentialEmailMessage) => void | Promise<void>;
	/** Called on login/register when the request's Origin is not in
	 *  `trustedOrigins`. Fires whether or not `enforceTrustedOrigins` blocks the
	 *  request, so it can drive a report-only rollout (log/surface the Origin). */
	onUntrustedOrigin?: (context: {
		origin: string | null;
		request: Request;
	}) => void | Promise<void>;
	passwordPolicy?: PasswordPolicy;
	/** With requireEmailVerification, a correct password for a pending
	 *  registration may prompt verification before the user exists.
	 *  Defaults to false. No session is created by the prompt. */
	promptPendingVerification?: boolean;
	registerRoute?: RouteString;
	/** When true, registration stores only a pending credential and does NOT call
	 *  `onCreateCredentialUser` until a verification token is accepted. No user
	 *  account or session exists before email ownership is proven. Default false
	 *  creates the user immediately and auto-logs them in. */
	requireEmailVerification?: boolean;
	/** When true, `POST /register` returns 409 "Email is already registered" for a
	 *  known email. Default false = enumeration-safe: return the same generic
	 *  response a new pending registration does and call `onExistingAccount`
	 *  instead of confirming the account exists. */
	revealRegistrationConflicts?: boolean;
	resetPasswordRoute?: RouteString;
	resetTokenDurationMs?: number;
	sessionDurationMs?: number;
	/** When set, login/register reject requests whose Origin is not allowed by
	 *  this list or request-aware policy (defense against login/registration
	 *  CSRF). Omit to disable. */
	trustedOrigins?: TrustedOriginPolicy;
	verificationTokenDurationMs?: number;
	verifyEmailRoute?: RouteString;
};

// The route modules also need the top-level `authSessionStore` (threaded in by `auth()`)
// to persist promoted sessions, so they accept this superset of the public config.
export type CredentialRouteProps<UserType> = CredentialsConfig<UserType> & {
	authSessionStore?: AuthSessionStore<UserType>;
	cookieSecure?: boolean;
	lockoutGuard?: LockoutGuard;
};
