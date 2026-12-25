/**
 * What auth saw while it ran: store calls, provider sign-ins, sent codes
 * and links, background cleanup, audit and webhook delivery. Health checks
 * (`@absolutejs/auth/health`) read it; nothing in auth depends on it.
 *
 *   const health = createAuthHealthMonitor();
 *   const app = await auth({ ...config, health });
 *   const checks = createAuthHealthChecks(health);
 *
 * Everything here is evidence of something that happened. A process that
 * has signed nobody in has recorded nothing, and nothing is wrong with it.
 */

import type { SamlConnection } from '../sso/types';

/** How a provider sign-in (an authorization code exchange) ended. */
export type OAuthOutcome =
	/** The provider issued tokens. */
	| 'success'
	/** The provider refused this user's code: expired, replayed, cancelled.
	 *  The user's problem, not the app's. */
	| 'rejected'
	/** The provider refused the app itself: client credentials revoked or
	 *  expired, or a redirect address it no longer accepts. Every sign-in
	 *  with this provider fails until someone fixes the configuration. */
	| 'configuration'
	/** The provider could not be reached or answered with a server error. */
	| 'upstream';

/** Where a sign-in code or link goes out. */
export type SendChannel =
	| 'magic_link'
	| 'otp'
	| 'email_verification'
	| 'password_reset'
	| 'sms';

/** How a captcha verification ended. */
export type CaptchaOutcome = 'passed' | 'rejected' | 'error' | 'configuration';

/** The stores auth keeps its state in. */
export type AuthStoreName = 'sessions' | 'lockout' | 'passwordless';

export type AuthHealthEvent = {
	at: number;
	ok: boolean;
	/** An outcome finer than ok/failed (`OAuthOutcome`, a provider error kind). */
	kind?: string;
	error?: string;
};

export type CleanupRun = {
	at: number;
	ok: boolean;
	durationMs: number;
	/** In-memory sessions removed because the cap was reached, not because
	 *  they expired. */
	evicted: number;
	error?: string;
};

/** What the app configured, so only the checks that mean something exist. */
export type AuthHealthFeatures = {
	sessionStore: boolean;
	lockout: boolean;
	passwordless: boolean;
	providers: string[];
	email: SendChannel[];
	sms: boolean;
	audit: boolean;
	webhooks: boolean;
	tokenSigning: boolean;
	logoutDelivery: boolean;
	sso: boolean;
	/** `false` when the host sweeps sessions itself. */
	cleanupIntervalMs: number | false;
};

type FailedListing = (limit?: number) => Promise<{ createdAt: number }[]>;

export type AuthHealthMonitor = {
	readonly startedAt: number;
	now: () => number;
	/** Set by `auth()` when it is built with this monitor. */
	features: AuthHealthFeatures | undefined;
	/** Readers of the dead-letter queues auth writes undelivered work to. */
	deadLetters: { webhooks?: FailedListing; logout?: FailedListing };
	/** Reads the enabled SAML connections, for certificate expiry. */
	samlConnections?: () => Promise<SamlConnection[]>;
	record: (series: string, event: Omit<AuthHealthEvent, 'at'>) => void;
	/** Every event of a series, oldest first. */
	events: (series: string) => readonly AuthHealthEvent[];
	/** Series whose name starts with `prefix`. */
	seriesNamed: (prefix: string) => string[];
	recordCleanup: (run: Omit<CleanupRun, 'at'>) => void;
	cleanupRuns: () => readonly CleanupRun[];
	/** A captcha verifier was built with this monitor. Captcha is wired by
	 *  the app, not by `auth()`, so it is marked here. */
	captchaUsed: boolean;
};

export type AuthHealthMonitorOptions = {
	/** How long events are kept. Default 1 hour. */
	retentionMs?: number;
	/** Most events kept per series. Default 500. */
	maxEvents?: number;
	/** For tests. */
	now?: () => number;
};

const HOUR = 3_600_000;

const emptyFeatures = (): AuthHealthFeatures => ({
	audit: false,
	cleanupIntervalMs: HOUR,
	email: [],
	lockout: false,
	logoutDelivery: false,
	passwordless: false,
	providers: [],
	sessionStore: false,
	sms: false,
	sso: false,
	tokenSigning: false,
	webhooks: false
});

const DEFAULT_MAX_EVENTS = 500;
const MAX_ERROR_LENGTH = 300;

export const createAuthHealthMonitor = (
	options: AuthHealthMonitorOptions = {}
): AuthHealthMonitor => {
	const now = options.now ?? Date.now;
	const retentionMs = options.retentionMs ?? HOUR;
	const maxEvents = options.maxEvents ?? DEFAULT_MAX_EVENTS;
	const series = new Map<string, AuthHealthEvent[]>();
	const runs: CleanupRun[] = [];

	const prune = (list: { at: number }[]) => {
		const oldest = now() - retentionMs;
		while (list.length > maxEvents || (list[0] && list[0].at < oldest))
			list.shift();
	};

	return {
		captchaUsed: false,
		deadLetters: {},
		features: undefined,
		now,
		startedAt: now(),
		cleanupRuns: () => runs,
		events: (name) => {
			const list = series.get(name);
			if (!list) return [];
			prune(list);

			return list;
		},
		record: (name, event) => {
			const list = series.get(name) ?? [];
			list.push({ ...event, at: now() });
			prune(list);
			series.set(name, list);
		},
		recordCleanup: (run) => {
			runs.push({ ...run, at: now() });
			prune(runs);
		},
		seriesNamed: (prefix) =>
			[...series.keys()].filter((name) => name.startsWith(prefix))
	};
};
/** The error's message, short enough to show on a dashboard. */
export const describeError = (error: unknown) => {
	let message = 'unknown error';
	if (error instanceof Error) ({ message } = error);
	else if (typeof error === 'string') message = error;

	return message.length > MAX_ERROR_LENGTH
		? `${message.slice(0, MAX_ERROR_LENGTH - 3)}...`
		: message;
};
export const featuresWith = (
	partial: Partial<AuthHealthFeatures>
): AuthHealthFeatures => ({ ...emptyFeatures(), ...partial });

/* Messages citra's OAuth requests throw (`HTTP 400 Bad Request for <url>`
 * followed by the provider's JSON, or `OAuth token exchange failed: <code>`)
 * and the network errors fetch throws. */
const CONFIGURATION_ERRORS =
	/\b(invalid_client|unauthorized_client|redirect_uri_mismatch|invalid_redirect_uri|unsupported_grant_type)\b/u;
const REJECTED_ERRORS =
	/\b(invalid_grant|access_denied|invalid_request|expired_token|bad_verification_code)\b/u;
const SERVER_STATUS = /\bHTTP (5\d\d|429)\b/u;
const CLIENT_STATUS = /\bHTTP 4\d\d\b/u;
const NETWORK_ERRORS =
	/(fetch failed|ECONNREFUSED|ECONNRESET|ENOTFOUND|ETIMEDOUT|EAI_AGAIN|socket|network|timed? ?out|aborted)/iu;

/** Sorts a failed authorization code exchange into whose problem it is. */
export const classifyOAuthError = (error: unknown) => {
	const message = describeError(error);
	if (CONFIGURATION_ERRORS.test(message)) return 'configuration';
	if (REJECTED_ERRORS.test(message)) return 'rejected';
	if (SERVER_STATUS.test(message)) return 'upstream';
	if (NETWORK_ERRORS.test(message)) return 'upstream';
	if (error instanceof TypeError) return 'upstream';
	// Another 4xx is the provider refusing this request, which is this
	// user's sign-in, not the provider being down.
	if (CLIENT_STATUS.test(message)) return 'rejected';

	return 'upstream';
};
