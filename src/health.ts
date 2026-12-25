/**
 * `@absolutejs/auth/health` — auth's own health checks, for
 * `@absolutejs/health`. Each check is described, so a status page can
 * import it: what it is called, what a failure means for the people
 * signing in, and whether the public sees it.
 *
 *   const health = createAuthHealthMonitor();
 *   const app = await auth({ ...config, health });
 *   const checker = createHealthChecker({
 *     checks: [...createAuthHealthChecks(health)]
 *   });
 *
 * Only what the app configured gets a check: no passwordless, no email
 * check. Quiet is never broken: a process nobody has signed in to has no
 * evidence against it and passes. A check fails on what happened: a
 * store that keeps erroring, a provider refusing the app's credentials,
 * sign-in emails that do not go out, a sweep that stopped running.
 */
import type {
	CheckResult,
	HealthCheckDefinition,
	HealthDescription,
	HealthStatus
} from '@absolutejs/health';
import { X509Certificate } from 'node:crypto';
import {
	describeError,
	type AuthHealthEvent,
	type AuthHealthMonitor,
	type CleanupRun
} from './health/monitor';

export {
	classifyOAuthError,
	createAuthHealthMonitor,
	type AuthHealthEvent,
	type AuthHealthFeatures,
	type AuthHealthMonitor,
	type AuthHealthMonitorOptions,
	type CaptchaOutcome,
	type CleanupRun,
	type OAuthOutcome,
	type SendChannel
} from './health/monitor';

export type AuthHealthCheckName =
	| 'auth_session_store'
	| 'auth_lockout_store'
	| 'auth_passwordless_store'
	| 'auth_oauth'
	| 'auth_email'
	| 'auth_sms'
	| 'auth_token_signing'
	| 'auth_sso'
	| 'auth_sso_certificates'
	| 'auth_session_cleanup'
	| 'auth_audit'
	| 'auth_webhooks'
	| 'auth_logout_delivery'
	| 'auth_captcha'
	| 'auth_lockouts';

export type AuthHealthOptions = {
	/** Public name of signing in. Default `'Sign-in'`. */
	title?: string;
	/** Suggested status page heading for the public checks. */
	group?: string;
	/** The window failures are counted over. Default 5 min. */
	windowMs?: number;
	/** Failures in a row, with no success between, that fail a check.
	 *  Default 3. */
	failAfter?: number;
	/** After start, how long a check that cannot know yet passes. Default 2 min. */
	graceMs?: number;
	/** Accounts locked within the window that warn / fail: one at a time
	 *  is someone forgetting a password; hundreds is an attack, or a login
	 *  form that rejects everyone. Default 20 / 100. */
	lockouts?: { warnAt?: number; failAt?: number };
	/** Undelivered webhooks or logout notices waiting in a dead-letter
	 *  queue that fail the check. Default 25. */
	deadLetterFailAt?: number;
	/** Days before an IdP signing certificate expires that the
	 *  certificate check warns. Default 30. */
	certificateWarnDays?: number;
	/** Per check: change its title, impact, audience, group or summary. */
	describe?: Partial<Record<AuthHealthCheckName, Partial<HealthDescription>>>;
};

const SOURCE = '@absolutejs/auth';
const MINUTE = 60_000;
const DEFAULT_WINDOW_MS = 5 * MINUTE;
const DEFAULT_GRACE_MS = 2 * MINUTE;
const DEFAULT_FAIL_AFTER = 3;
const DEFAULT_DEAD_LETTER_FAIL_AT = 25;
const DEFAULT_LOCKOUT_WARN_AT = 20;
const DEFAULT_LOCKOUT_FAIL_AT = 100;
/* A sweep is due once per interval; this many missed means it stopped. */
const MISSED_SWEEPS = 3;
const DAY = 86_400_000;
const DEFAULT_CERTIFICATE_WARN_DAYS = 30;

/* An IdP certificate as stored: PEM, or the bare base64 body many IdP
 * metadata screens hand out. */
const readCertificate = (stored: string) => {
	const body = stored
		.replace(/-----(BEGIN|END) CERTIFICATE-----/gu, '')
		.replace(/\s+/gu, '');
	const pem = `-----BEGIN CERTIFICATE-----\n${body.match(/.{1,64}/gu)?.join('\n') ?? ''}\n-----END CERTIFICATE-----\n`;

	return new X509Certificate(pem);
};

type Verdict = CheckResult;

const pass = (
	message: string,
	observed?: Record<string, unknown>
): Verdict => ({
	message,
	status: 'pass',
	...(observed && { observed })
});
const verdict = (
	status: HealthStatus,
	message: string,
	observed?: Record<string, unknown>
): Verdict => ({ message, status, ...(observed && { observed }) });

/** Failures since the last success, newest last. */
const failuresInRow = (events: readonly AuthHealthEvent[]) => {
	let count = 0;
	for (let index = events.length - 1; index >= 0; index -= 1) {
		if (events[index]?.ok) break;
		count += 1;
	}

	return count;
};

const plural = (count: number, word: string) =>
	`${count} ${word}${count === 1 ? '' : 's'}`;

export const createAuthHealthChecks = (
	monitor: AuthHealthMonitor,
	options: AuthHealthOptions = {}
) => {
	const { features } = monitor;
	if (!features)
		throw new Error(
			'createAuthHealthChecks: build auth with this monitor first (`auth({ ...config, health })`), so the checks know what the app uses'
		);
	const windowMs = options.windowMs ?? DEFAULT_WINDOW_MS;
	const failAfter = options.failAfter ?? DEFAULT_FAIL_AFTER;
	const graceMs = options.graceMs ?? DEFAULT_GRACE_MS;
	const title = options.title ?? 'Sign-in';
	const { group } = options;
	const now = () => monitor.now();
	const inWindow = (events: readonly AuthHealthEvent[]) =>
		events.filter((event) => event.at >= now() - windowMs);

	const checks: HealthCheckDefinition[] = [];
	const add = (
		name: AuthHealthCheckName,
		description: HealthDescription,
		check: () => Verdict | Promise<Verdict>
	) =>
		checks.push({
			describe: {
				source: SOURCE,
				...(group && description.audience === 'public' && { group }),
				...description,
				...options.describe?.[name]
			},
			kind: 'readiness',
			name,
			check: async () => check()
		});

	/* One series of calls that either worked or did not: fails once
	 * `failAfter` failed in a row, warns on any failure in the window. */
	const outcomes = (series: string, noun: string) => () => {
		const events = monitor.events(series);
		const recent = inWindow(events);
		const failed = recent.filter((event) => !event.ok);
		const row = failuresInRow(events);
		const lastError = failed.at(-1)?.error;
		const observed: Record<string, unknown> = {
			failed: failed.length,
			failuresInRow: row,
			succeeded: recent.length - failed.length,
			...(lastError && { lastError })
		};
		if (row >= failAfter)
			return verdict(
				'fail',
				`${noun}: the last ${plural(row, 'call')} failed (${lastError ?? 'no error message'})`,
				observed
			);
		if (failed.length > 0)
			return verdict(
				'warn',
				`${noun}: ${plural(failed.length, 'failure')} in the last ${windowMs / MINUTE} min, recovering (${lastError ?? 'no error message'})`,
				observed
			);

		return pass(
			recent.length === 0
				? `${noun}: no calls in the window`
				: `${noun}: working`,
			observed
		);
	};

	if (features.sessionStore)
		add(
			'auth_session_store',
			{
				audience: 'public',
				impact: 'major_outage',
				summary: 'People cannot sign in or stay signed in.',
				title
			},
			outcomes('store:sessions', 'session store')
		);
	if (features.lockout)
		add(
			'auth_lockout_store',
			{
				impact: 'major_outage',
				summary:
					'Password sign-in fails: every attempt is checked against this store first.',
				title: 'Sign-in attempt limits'
			},
			outcomes('store:lockout', 'lockout store')
		);
	if (features.passwordless)
		add(
			'auth_passwordless_store',
			{
				audience: 'public',
				impact: 'partial_outage',
				summary:
					'Email links and one-time codes cannot be issued or used.',
				title: 'Email sign-in'
			},
			outcomes('store:passwordless', 'passwordless token store')
		);

	if (features.providers.length > 0)
		add(
			'auth_oauth',
			{
				audience: 'public',
				impact: 'partial_outage',
				summary:
					'Signing in with a provider fails; email and password sign-in are unaffected.',
				title: 'Sign in with Google, GitHub and others'
			},
			() => {
				const providers = monitor
					.seriesNamed('oauth:')
					.map((series) => {
						const events = monitor.events(series);
						const recent = inWindow(events);
						const failures = events.filter(
							(event) => event.kind !== 'rejected'
						);
						const configuration = recent.filter(
							(event) => event.kind === 'configuration'
						);
						const upstream = recent.filter(
							(event) => event.kind === 'upstream'
						);
						const lastSuccess = events.findLast(
							(event) => event.ok
						);
						const configuredWrong =
							configuration.length > 0 &&
							(!lastSuccess ||
								lastSuccess.at <
									(configuration.at(-1)?.at ?? 0));

						return {
							configuredWrong,
							failing: failuresInRow(failures),
							lastError: [...configuration, ...upstream].at(-1)
								?.error,
							name: series.slice('oauth:'.length),
							rejected: recent.filter(
								(event) => event.kind === 'rejected'
							).length,
							succeeded: recent.filter((event) => event.ok)
								.length,
							upstream: upstream.length
						};
					});
				const observed: Record<string, unknown> = { providers };
				const broken = providers.filter(
					(provider) =>
						provider.configuredWrong ||
						provider.failing >= failAfter
				);
				if (broken.length > 0)
					return verdict(
						'fail',
						broken
							.map((provider) =>
								provider.configuredWrong
									? `${provider.name} refuses the app's credentials or redirect address (${provider.lastError ?? ''})`
									: `${provider.name} cannot be reached (${provider.lastError ?? ''})`
							)
							.join('; '),
						observed
					);
				const flaky = providers.filter(
					(provider) => provider.upstream > 0
				);
				if (flaky.length > 0)
					return verdict(
						'warn',
						flaky
							.map(
								(provider) =>
									`${provider.name}: ${plural(provider.upstream, 'failed exchange')}, recovering`
							)
							.join('; '),
						observed
					);

				return pass(
					providers.length === 0
						? 'no provider sign-ins yet'
						: 'providers answering',
					observed
				);
			}
		);

	if (features.email.length > 0)
		add(
			'auth_email',
			{
				audience: 'public',
				impact: 'partial_outage',
				summary:
					'Sign-in links, one-time codes, verification and password reset emails are not going out.',
				title: 'Sign-in emails'
			},
			() => {
				const channels = features.email.map((channel) => {
					const events = monitor.events(`send:${channel}`);
					const recent = inWindow(events);

					return {
						channel,
						failed: recent.filter((event) => !event.ok).length,
						failuresInRow: failuresInRow(events),
						lastError: recent.findLast((event) => !event.ok)?.error,
						sent: recent.filter((event) => event.ok).length
					};
				});
				const observed: Record<string, unknown> = { channels };
				const broken = channels.filter(
					(channel) => channel.failuresInRow >= failAfter
				);
				if (broken.length > 0)
					return verdict(
						'fail',
						broken
							.map(
								(channel) =>
									`${channel.channel}: the last ${plural(channel.failuresInRow, 'send')} failed (${channel.lastError ?? ''})`
							)
							.join('; '),
						observed
					);
				const failing = channels.filter(
					(channel) => channel.failed > 0
				);
				if (failing.length > 0)
					return verdict(
						'warn',
						failing
							.map(
								(channel) =>
									`${channel.channel}: ${plural(channel.failed, 'failed send')}`
							)
							.join('; '),
						observed
					);

				return pass('sending', observed);
			}
		);

	if (features.sms)
		add(
			'auth_sms',
			{
				audience: 'public',
				impact: 'partial_outage',
				summary:
					'Text message codes are not arriving, so people who use them cannot finish signing in.',
				title: 'Text message codes'
			},
			outcomes('send:sms', 'text message codes')
		);

	if (features.tokenSigning)
		add(
			'auth_token_signing',
			{
				audience: 'public',
				impact: 'major_outage',
				summary:
					'Apps and APIs that sign in through this server get no tokens: the signing key cannot be used.',
				title: 'App and API sign-in'
			},
			outcomes('signing', 'token signing')
		);

	if (features.sso)
		add(
			'auth_sso',
			{
				impact: 'partial_outage',
				summary:
					"An organization's single sign-on keeps failing, so its people cannot sign in.",
				title: 'Single sign-on'
			},
			() => {
				const organizations = monitor
					.seriesNamed('sso:')
					.map((series) => {
						const events = monitor.events(series);
						const recent = inWindow(events);

						return {
							failed: recent.filter((event) => !event.ok).length,
							failuresInRow: failuresInRow(events),
							lastError: events.findLast((event) => !event.ok)
								?.error,
							organizationId: series.slice('sso:'.length),
							succeeded: recent.filter((event) => event.ok).length
						};
					});
				const observed: Record<string, unknown> = { organizations };
				/* One person's rejected assertion is theirs; the same
				 * organization failing again and again, with nobody getting
				 * through, is its connection. */
				const broken = organizations.filter(
					(organization) => organization.failuresInRow >= failAfter
				);
				if (broken.length > 0)
					return verdict(
						'fail',
						broken
							.map(
								(organization) =>
									`${organization.organizationId}: the last ${plural(organization.failuresInRow, 'sign-in')} failed (${organization.lastError ?? ''})`
							)
							.join('; '),
						observed
					);
				const failing = organizations.filter(
					(organization) => organization.failed > 0
				);
				if (failing.length > 0)
					return verdict(
						'warn',
						failing
							.map(
								(organization) =>
									`${organization.organizationId}: ${plural(organization.failed, 'failed sign-in')}`
							)
							.join('; '),
						observed
					);

				return pass('signing in', observed);
			}
		);

	const { samlConnections } = monitor;
	if (samlConnections) {
		const warnDays =
			options.certificateWarnDays ?? DEFAULT_CERTIFICATE_WARN_DAYS;
		add(
			'auth_sso_certificates',
			{
				impact: 'partial_outage',
				summary:
					"An identity provider's signing certificate has expired or is about to, and that organization's sign-ins will be refused.",
				title: 'Single sign-on certificates'
			},
			async () => {
				const connections = await samlConnections();
				const certificates = connections.map((connection) => {
					try {
						const expiresAt = Date.parse(
							readCertificate(connection.config.idpX509Cert)
								.validTo
						);

						return {
							connectionId: connection.connectionId,
							daysLeft: Math.floor((expiresAt - now()) / DAY),
							expiresAt: new Date(expiresAt).toISOString(),
							organizationId: connection.organizationId
						};
					} catch (error) {
						return {
							connectionId: connection.connectionId,
							error: describeError(error),
							organizationId: connection.organizationId
						};
					}
				});
				const observed: Record<string, unknown> = {
					certificates,
					warnDays
				};
				const label = (certificate: (typeof certificates)[number]) =>
					`${certificate.organizationId} (${certificate.connectionId})`;
				const unreadable = certificates.filter(
					(certificate) => certificate.error !== undefined
				);
				const expired = certificates.filter(
					(certificate) => (certificate.daysLeft ?? 0) < 0
				);
				if (expired.length > 0 || unreadable.length > 0)
					return verdict(
						'fail',
						[
							...expired.map(
								(certificate) =>
									`${label(certificate)}: certificate expired`
							),
							...unreadable.map(
								(certificate) =>
									`${label(certificate)}: certificate cannot be read`
							)
						].join('; '),
						observed
					);
				const expiring = certificates.filter(
					(certificate) =>
						certificate.daysLeft !== undefined &&
						certificate.daysLeft < warnDays
				);
				if (expiring.length > 0)
					return verdict(
						'warn',
						expiring
							.map(
								(certificate) =>
									`${label(certificate)}: certificate expires in ${plural(certificate.daysLeft ?? 0, 'day')}`
							)
							.join('; '),
						observed
					);

				return pass(
					`${plural(certificates.length, 'certificate')} valid`,
					observed
				);
			}
		);
	}

	add(
		'auth_session_cleanup',
		{
			impact: 'degraded',
			summary:
				'Expired sessions are not being removed: storage grows, and a capped in-memory store drops live sessions.',
			title: 'Session cleanup'
		},
		() => {
			const runs = monitor.cleanupRuns();
			const interval = features.cleanupIntervalMs;
			if (interval === false)
				return pass('the host sweeps sessions itself');
			const last: CleanupRun | undefined = runs.at(-1);
			const lastSuccess = runs.findLast((run) => run.ok);
			let row = 0;
			for (
				let index = runs.length - 1;
				index >= 0 && !runs[index]?.ok;
				index -= 1
			)
				row += 1;
			const observed: Record<string, unknown> = {
				intervalMs: interval,
				runs: runs.length,
				...(last && {
					lastDurationMs: last.durationMs,
					lastRunAt: new Date(last.at).toISOString()
				}),
				...(last?.error && { lastError: last.error }),
				...(lastSuccess && { evicted: lastSuccess.evicted })
			};
			const expectedBy =
				(lastSuccess?.at ?? monitor.startedAt) +
				interval * MISSED_SWEEPS;
			if (row >= failAfter)
				return verdict(
					'fail',
					`the last ${plural(row, 'sweep')} failed (${last?.error ?? ''})`,
					observed
				);
			if (now() > expectedBy + graceMs)
				return verdict(
					'fail',
					`no sweep finished in ${Math.round((now() - (lastSuccess?.at ?? monitor.startedAt)) / MINUTE)} min; one runs every ${Math.round(interval / MINUTE)} min`,
					observed
				);
			if (last && !last.ok)
				return verdict(
					'warn',
					`the last sweep failed (${last.error ?? ''})`,
					observed
				);
			if (lastSuccess && lastSuccess.evicted > 0)
				return verdict(
					'warn',
					`the session cap was reached: ${plural(lastSuccess.evicted, 'live session')} dropped to make room`,
					observed
				);

			return pass(
				last ? 'sweeping on schedule' : 'first sweep not due yet',
				observed
			);
		}
	);

	if (features.audit)
		add(
			'auth_audit',
			{
				impact: 'degraded',
				summary:
					'Audit events are not being recorded, and the sign-ins and changes that emit them fail with them.',
				title: 'Audit trail'
			},
			outcomes('audit', 'audit sink')
		);

	const deadLetterFailAt =
		options.deadLetterFailAt ?? DEFAULT_DEAD_LETTER_FAIL_AT;
	const deadLetters =
		(
			read: (() => Promise<{ createdAt: number }[]>) | undefined,
			recent: () => readonly AuthHealthEvent[],
			noun: string
		) =>
		async () => {
			const failures = inWindow(recent());
			const waiting = read ? await read() : [];
			const oldest = waiting.reduce(
				(earliest, item) => Math.min(earliest, item.createdAt),
				Number.POSITIVE_INFINITY
			);
			const observed: Record<string, unknown> = {
				failedInWindow: failures.length,
				waiting: waiting.length,
				...(waiting.length > 0 && {
					oldestAt: new Date(oldest).toISOString()
				}),
				...(failures.at(-1)?.error && {
					lastError: failures.at(-1)?.error
				})
			};
			if (waiting.length >= deadLetterFailAt)
				return verdict(
					'fail',
					`${plural(waiting.length, noun)} undelivered, waiting to be replayed`,
					observed
				);
			if (waiting.length > 0 || failures.length > 0)
				return verdict(
					'warn',
					waiting.length > 0
						? `${plural(waiting.length, noun)} undelivered, waiting to be replayed`
						: `${plural(failures.length, noun)} failed to deliver in the last ${windowMs / MINUTE} min`,
					observed
				);

			return pass('delivering', observed);
		};

	if (features.webhooks)
		add(
			'auth_webhooks',
			{
				impact: 'degraded',
				summary:
					'Systems subscribed to sign-in events are not receiving them.',
				title: 'Sign-in event webhooks'
			},
			deadLetters(
				monitor.deadLetters.webhooks &&
					(() =>
						monitor.deadLetters.webhooks?.(deadLetterFailAt) ??
						Promise.resolve([])),
				() => monitor.events('webhook'),
				'webhook'
			)
		);
	if (features.logoutDelivery)
		add(
			'auth_logout_delivery',
			{
				impact: 'degraded',
				summary:
					'Signing out here does not sign people out of the apps connected to it.',
				title: 'Sign-out across apps'
			},
			deadLetters(
				monitor.deadLetters.logout &&
					(() =>
						monitor.deadLetters.logout?.(deadLetterFailAt) ??
						Promise.resolve([])),
				() => [],
				'logout notice'
			)
		);

	if (monitor.captchaUsed)
		add(
			'auth_captcha',
			{
				impact: 'partial_outage',
				summary:
					'The captcha provider cannot be reached or refuses the site, so real people are turned away as bots.',
				title: 'Bot protection'
			},
			() => {
				const series = monitor.seriesNamed('captcha:');
				const providers = series.map((name) => {
					const events = monitor.events(name);
					const recent = inWindow(events);
					const faults = events.filter((event) => !event.ok);

					return {
						errors: recent.filter((event) => event.kind === 'error')
							.length,
						failuresInRow: failuresInRow(events),
						lastError: faults.at(-1)?.error,
						misconfigured: events.at(-1)?.kind === 'configuration',
						name: name.slice('captcha:'.length),
						passed: recent.filter(
							(event) => event.kind === 'passed'
						).length,
						rejected: recent.filter(
							(event) => event.kind === 'rejected'
						).length
					};
				});
				const observed: Record<string, unknown> = { providers };
				const broken = providers.filter(
					(provider) =>
						provider.misconfigured ||
						provider.failuresInRow >= failAfter
				);
				if (broken.length > 0)
					return verdict(
						'fail',
						broken
							.map(
								(provider) =>
									`${provider.name}: ${provider.lastError ?? 'failing'}`
							)
							.join('; '),
						observed
					);
				const erroring = providers.filter(
					(provider) => provider.errors > 0
				);
				if (erroring.length > 0)
					return verdict(
						'warn',
						erroring
							.map(
								(provider) =>
									`${provider.name}: ${plural(provider.errors, 'verification')} could not reach the provider`
							)
							.join('; '),
						observed
					);

				return pass('verifying', observed);
			}
		);

	if (features.lockout) {
		const warnAt = options.lockouts?.warnAt ?? DEFAULT_LOCKOUT_WARN_AT;
		const failAt = options.lockouts?.failAt ?? DEFAULT_LOCKOUT_FAIL_AT;
		add(
			'auth_lockouts',
			{
				impact: 'degraded',
				summary:
					'Unusually many accounts are being locked: an attack on passwords, or a sign-in form that rejects everyone.',
				title: 'Account lockouts'
			},
			() => {
				const locks = inWindow(monitor.events('lockout:locked')).length;
				const observed: Record<string, unknown> = {
					failAt,
					locked: locks,
					warnAt,
					windowMs
				};
				if (locks >= failAt)
					return verdict(
						'fail',
						`${plural(locks, 'account')} locked in ${windowMs / MINUTE} min`,
						observed
					);
				if (locks >= warnAt)
					return verdict(
						'warn',
						`${plural(locks, 'account')} locked in ${windowMs / MINUTE} min`,
						observed
					);

				return pass(
					`${plural(locks, 'account')} locked in the window`,
					observed
				);
			}
		);
	}

	/* Startup grace: in the first minutes a store or provider still
	 * connecting is not an outage. */
	return checks.map((definition) => ({
		...definition,
		check: async () => {
			const result = await definition.check();
			if (
				result.status === 'pass' ||
				now() - monitor.startedAt >= graceMs
			)
				return result;

			return {
				message: `starting: ${result.message ?? result.status}`,
				observed: { ...result.observed, wouldBe: result.status },
				status: 'pass' as const
			};
		}
	}));
};
