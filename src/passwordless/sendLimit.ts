import { MILLISECONDS_IN_A_MINUTE } from '../constants';
import { createInMemoryLockoutStore } from '../lockout/inMemoryLockoutStore';
import type { LockoutStore } from '../lockout/types';

export type PasswordlessRateWindow = {
	max: number;
	windowMs: number;
};

// Limits on the unauthenticated passwordless routes. Sending is limited per address (so one
// inbox can't be flooded) and per client IP (so one caller can't spray many inboxes from the
// app's sender); OTP verification is limited per address, so a short code can't be guessed.
// Counters live in `store`: the `lockout.lockoutStore` when auth has one, otherwise memory
// (per process — pass a durable store when the app runs more than one instance).
export type PasswordlessLimits = {
	otpVerifyPerEmail?: PasswordlessRateWindow;
	sendPerEmail?: PasswordlessRateWindow;
	sendPerIp?: PasswordlessRateWindow;
	store?: LockoutStore;
};

const LIMIT_WINDOW_MINUTES = 60;
const OTP_WINDOW_MINUTES = 15;
const DEFAULT_SENDS_PER_EMAIL = 5;
const DEFAULT_SENDS_PER_IP = 20;
const DEFAULT_OTP_VERIFIES_PER_EMAIL = 5;

export const DEFAULT_PASSWORDLESS_LIMITS = {
	otpVerifyPerEmail: {
		max: DEFAULT_OTP_VERIFIES_PER_EMAIL,
		windowMs: MILLISECONDS_IN_A_MINUTE * OTP_WINDOW_MINUTES
	},
	sendPerEmail: {
		max: DEFAULT_SENDS_PER_EMAIL,
		windowMs: MILLISECONDS_IN_A_MINUTE * LIMIT_WINDOW_MINUTES
	},
	sendPerIp: {
		max: DEFAULT_SENDS_PER_IP,
		windowMs: MILLISECONDS_IN_A_MINUTE * LIMIT_WINDOW_MINUTES
	}
} as const satisfies Required<Omit<PasswordlessLimits, 'store'>>;

export type LimitVerdict =
	| { allowed: true }
	| { allowed: false; retryAfterMs: number };

const KEY_PREFIX = 'passwordless';

// Counts one attempt against a window and says whether it is within the limit. Every attempt
// counts, refused ones included, but the window never moves: it ends `windowMs` after its
// first attempt, so a caller who keeps trying is let back in on schedule.
const countAttempt = async (
	store: LockoutStore,
	key: string,
	{ max, windowMs }: PasswordlessRateWindow
): Promise<LimitVerdict> => {
	const record = await store.increment(key, windowMs);
	if (record.failedAttempts <= max) return { allowed: true };

	return {
		allowed: false,
		retryAfterMs: Math.max(
			1,
			record.windowStartedAt + windowMs - Date.now()
		)
	};
};

export const createPasswordlessLimiter = (
	limits: PasswordlessLimits | undefined,
	fallbackStore: LockoutStore | undefined
) => {
	const store =
		limits?.store ?? fallbackStore ?? createInMemoryLockoutStore();
	const sendPerEmail =
		limits?.sendPerEmail ?? DEFAULT_PASSWORDLESS_LIMITS.sendPerEmail;
	const sendPerIp =
		limits?.sendPerIp ?? DEFAULT_PASSWORDLESS_LIMITS.sendPerIp;
	const otpVerifyPerEmail =
		limits?.otpVerifyPerEmail ??
		DEFAULT_PASSWORDLESS_LIMITS.otpVerifyPerEmail;

	return {
		// One OTP verification attempt for an address. A correct code clears the count.
		otpVerified: (email: string) =>
			store.reset(`${KEY_PREFIX}:otp-verify:${email}`),
		otpVerify: (email: string) =>
			countAttempt(
				store,
				`${KEY_PREFIX}:otp-verify:${email}`,
				otpVerifyPerEmail
			),
		// One send (magic link or code). The IP is checked first, so a caller spraying many
		// addresses is stopped without spending each address's allowance.
		send: async (email: string, clientIp: string | undefined) => {
			if (clientIp !== undefined) {
				const byIp = await countAttempt(
					store,
					`${KEY_PREFIX}:send:ip:${clientIp}`,
					sendPerIp
				);
				if (!byIp.allowed) return byIp;
			}

			return countAttempt(
				store,
				`${KEY_PREFIX}:send:email:${email}`,
				sendPerEmail
			);
		}
	};
};

// The caller's address: the header the app names (a CDN's client-address header), else the
// first `x-forwarded-for` entry its reverse proxy sets, else the socket's address. Same rule
// as the credential login route.
export const readClientIp = (
	request: Request,
	clientIpHeader: string | undefined,
	socketIp: string | undefined
) => {
	const named = clientIpHeader
		? request.headers.get(clientIpHeader)?.trim()
		: undefined;
	if (named) return named;
	const forwarded = request.headers
		.get('x-forwarded-for')
		?.split(',')[0]
		?.trim();

	return forwarded || socketIp || undefined;
};
