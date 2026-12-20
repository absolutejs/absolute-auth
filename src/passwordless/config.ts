import type { RecoveryDelivery } from '../recoveryDelivery';
import type { AuditEmitter } from '../audit/config';
import { MILLISECONDS_IN_A_DAY, MILLISECONDS_IN_A_SECOND } from '../constants';
import type { LockoutStore } from '../lockout/types';
import type { AuthSessionStore } from '../session/types';
import type { RouteString, UserSessionId } from '../types';
import type { PasswordlessLimits } from './sendLimit';
import type { PasswordlessTokenStore } from './types';

const SECONDS_IN_TEN_MINUTES = 600;
const DEFAULT_OTP_DIGITS = 6;

export const DEFAULT_MAGIC_LINK_TTL_MS =
	MILLISECONDS_IN_A_SECOND * SECONDS_IN_TEN_MINUTES;
export const DEFAULT_OTP_LENGTH = DEFAULT_OTP_DIGITS;
export const DEFAULT_OTP_TTL_MS =
	MILLISECONDS_IN_A_SECOND * SECONDS_IN_TEN_MINUTES;
export const DEFAULT_PASSWORDLESS_ROUTE: RouteString = '/auth/passwordless';
export const DEFAULT_PASSWORDLESS_SESSION_TTL_MS = MILLISECONDS_IN_A_DAY;

export type MagicLinkMessage = {
	email: string;
	expiresAt: number;
	// The single-use plaintext token; embed it in the link to your verify page.
	token: string;
};

export type PasswordlessOtpMessage = {
	// The single-use plaintext code to read back to the user.
	code: string;
	email: string;
	expiresAt: number;
};

// Passwordless login (magic links + email OTP). Additive and optional. The magic-link flow
// mounts only when `onSendMagicLink` is set; the OTP flow only when `onSendOtp` is set (the token
// is delivered out-of-band — never returned from the request route, since it is unauthenticated).
// Both verify routes mint the same `SessionData<UserType>` as every other flow.
export type PasswordlessConfig<UserType> = {
	recoveryDelivery?: RecoveryDelivery;
	// Resolve the email to a user. Return null/undefined to fall back to `onCreateUser` (or reject).
	getUserByEmail: (
		email: string
	) => Promise<UserType | null | undefined> | UserType | null | undefined;
	passwordlessTokenStore: PasswordlessTokenStore;
	// Header carrying the client's address when a CDN sets one (e.g. `cf-connecting-ip`). Named
	// explicitly because any client can send such a header to an app with no CDN in front.
	// Otherwise the first `x-forwarded-for` entry, then the socket address.
	clientIpHeader?: string;
	// Stable per-user key, used only to label the audit event when present.
	getUserId?: (user: UserType) => string;
	// Limits on sending (per address and per client IP) and on OTP guesses (per address).
	// On by default (`DEFAULT_PASSWORDLESS_LIMITS`); a refused request answers 429 with
	// `retryAfterMs` and Retry-After. `false` turns them off for an app that limits these
	// routes in front of auth.
	limits?: PasswordlessLimits | false;
	magicLinkTokenDurationMs?: number;
	// Create the user on first passwordless login (signup). When omitted, an unknown email is
	// rejected at verify.
	onCreateUser?: (context: { email: string }) => Promise<UserType> | UserType;
	onPasswordlessLogin?: (context: {
		user: UserType;
		userSessionId: UserSessionId;
	}) => void | Promise<void>;
	onSendMagicLink?: (message: MagicLinkMessage) => void | Promise<void>;
	onSendOtp?: (message: PasswordlessOtpMessage) => void | Promise<void>;
	otpDurationMs?: number;
	otpLength?: number;
	passwordlessRoute?: RouteString;
	sessionDurationMs?: number;
};

export type PasswordlessRouteProps<UserType> = PasswordlessConfig<UserType> & {
	mfa?: import('../mfa/config').MfaConfig<UserType>;
	authSessionStore?: AuthSessionStore<UserType>;
	cookieSecure?: boolean;
	emit?: AuditEmitter;
	// Durable counters already configured for auth (`lockout.lockoutStore`), used for the
	// limits when `limits.store` isn't given.
	lockoutStore?: LockoutStore;
};
