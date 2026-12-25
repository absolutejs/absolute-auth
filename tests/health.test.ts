import { recoveryWork } from './recoveryWork';
import { describe, expect, test } from 'bun:test';
import { createHealthChecker } from '@absolutejs/health';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Elysia } from 'elysia';
import { verifyTurnstile } from '../src/abuse/captcha';
import {
	classifyOAuthError,
	createAuthHealthChecks,
	createAuthHealthMonitor,
	type AuthHealthMonitor
} from '../src/health';
import { featuresWith } from '../src/health/monitor';
import { auth } from '../src/index';
import { createInMemoryLockoutStore } from '../src/lockout/inMemoryLockoutStore';
import { createInMemoryPasswordlessTokenStore } from '../src/passwordless/inMemoryPasswordlessTokenStore';
import { createInMemoryAuthSessionStore } from '../src/session/inMemoryStore';
import { createInMemorySsoConnectionStore } from '../src/sso/inMemorySsoConnectionStore';
import type { SamlConnection } from '../src/sso/types';

const MINUTE = 60_000;

/** A monitor on a clock the test moves, past the startup grace. */
const monitorAt = (features: Parameters<typeof featuresWith>[0] = {}) => {
	let clock = 1_000_000;
	const monitor = createAuthHealthMonitor({ now: () => clock });
	monitor.features = featuresWith(features);
	const advance = (elapsed: number) => {
		clock += elapsed;
	};
	advance(3 * MINUTE);

	return { advance, monitor };
};

const run = async (monitor: AuthHealthMonitor, name: string) => {
	const check = createAuthHealthChecks(monitor).find(
		(definition) => definition.name === name
	);
	if (!check) throw new Error(`no check named ${name}`);

	return check.check();
};

const names = (monitor: AuthHealthMonitor) =>
	createAuthHealthChecks(monitor).map((definition) => definition.name);

describe('which checks exist', () => {
	test('only what the app configured, plus session cleanup', () => {
		const { monitor } = monitorAt({ sessionStore: true });
		expect(names(monitor)).toEqual([
			'auth_session_store',
			'auth_session_cleanup'
		]);
	});

	test('a monitor auth was never built with is refused, not guessed at', () => {
		expect(() => createAuthHealthChecks(createAuthHealthMonitor())).toThrow(
			'build auth with this monitor first'
		);
	});

	test('every check describes itself, public ones under the app group', () => {
		const { monitor } = monitorAt({
			email: ['magic_link'],
			providers: ['google'],
			sessionStore: true
		});
		const checks = createAuthHealthChecks(monitor, { group: 'Accounts' });
		const store = checks.find(
			(check) => check.name === 'auth_session_store'
		);
		expect(store?.describe).toMatchObject({
			audience: 'public',
			group: 'Accounts',
			impact: 'major_outage',
			source: '@absolutejs/auth',
			title: 'Sign-in'
		});
		const cleanup = checks.find(
			(check) => check.name === 'auth_session_cleanup'
		);
		expect(cleanup?.describe?.audience).toBeUndefined();
		expect(cleanup?.describe?.group).toBeUndefined();
	});

	test('the app overrides a description', () => {
		const { monitor } = monitorAt({ sessionStore: true });
		const [store] = createAuthHealthChecks(monitor, {
			describe: {
				auth_session_store: { audience: 'team', title: 'Logins' }
			}
		});
		expect(store?.describe).toMatchObject({
			audience: 'team',
			title: 'Logins'
		});
	});
});

describe('stores', () => {
	test('quiet is healthy', async () => {
		const { monitor } = monitorAt({ sessionStore: true });
		expect((await run(monitor, 'auth_session_store')).status).toBe('pass');
	});

	test('a failure warns; three in a row fail; a success recovers', async () => {
		const { monitor } = monitorAt({ sessionStore: true });
		monitor.record('store:sessions', {
			error: 'connection refused',
			ok: false
		});
		const warned = await run(monitor, 'auth_session_store');
		expect(warned.status).toBe('warn');
		expect(warned.message).toContain('connection refused');
		monitor.record('store:sessions', {
			error: 'connection refused',
			ok: false
		});
		monitor.record('store:sessions', {
			error: 'connection refused',
			ok: false
		});
		expect((await run(monitor, 'auth_session_store')).status).toBe('fail');
		monitor.record('store:sessions', { ok: true });
		expect((await run(monitor, 'auth_session_store')).status).toBe('warn');
	});

	test('failures leave the window and the check passes again', async () => {
		const { advance, monitor } = monitorAt({ sessionStore: true });
		monitor.record('store:sessions', { error: 'boom', ok: false });
		monitor.record('store:sessions', { ok: true });
		advance(6 * MINUTE);
		expect((await run(monitor, 'auth_session_store')).status).toBe('pass');
	});

	test('during startup grace a failure passes, and says what it would be', async () => {
		const monitor = createAuthHealthMonitor({ now: () => 1000 });
		monitor.features = featuresWith({ sessionStore: true });
		for (let index = 0; index < 3; index += 1)
			monitor.record('store:sessions', { error: 'starting', ok: false });
		const result = await run(monitor, 'auth_session_store');
		expect(result.status).toBe('pass');
		expect(result.observed?.wouldBe).toBe('fail');
	});
});

describe('provider sign-in', () => {
	test('classifies the errors citra throws', () => {
		expect(
			classifyOAuthError(
				new Error(
					'HTTP 401 Unauthorized for https://oauth2.googleapis.com/token\n{"error":"invalid_client"}'
				)
			)
		).toBe('configuration');
		expect(
			classifyOAuthError(
				new Error(
					'HTTP 400 Bad Request for https://github.com/login/oauth/access_token\n{"error":"invalid_grant"}'
				)
			)
		).toBe('rejected');
		expect(
			classifyOAuthError(
				new Error('OAuth token exchange failed: bad_verification_code')
			)
		).toBe('rejected');
		expect(
			classifyOAuthError(
				new Error('HTTP 503 Service Unavailable for https://x')
			)
		).toBe('upstream');
		expect(classifyOAuthError(new TypeError('fetch failed'))).toBe(
			'upstream'
		);
		expect(
			classifyOAuthError(new Error('HTTP 403 Forbidden for https://x'))
		).toBe('rejected');
	});

	test("users' bad codes never fail it", async () => {
		const { monitor } = monitorAt({ providers: ['google'] });
		for (let index = 0; index < 10; index += 1)
			monitor.record('oauth:google', { kind: 'rejected', ok: false });
		expect((await run(monitor, 'auth_oauth')).status).toBe('pass');
	});

	test('the provider refusing the app fails at once, until a sign-in works', async () => {
		const { monitor } = monitorAt({ providers: ['google'] });
		monitor.record('oauth:google', {
			error: 'invalid_client',
			kind: 'configuration',
			ok: false
		});
		const failed = await run(monitor, 'auth_oauth');
		expect(failed.status).toBe('fail');
		expect(failed.message).toContain(
			"google refuses the app's credentials"
		);
		monitor.record('oauth:google', { kind: 'success', ok: true });
		expect((await run(monitor, 'auth_oauth')).status).toBe('pass');
	});

	test('an unreachable provider warns, then fails three in a row', async () => {
		const { monitor } = monitorAt({ providers: ['github'] });
		monitor.record('oauth:github', {
			error: 'HTTP 502',
			kind: 'upstream',
			ok: false
		});
		expect((await run(monitor, 'auth_oauth')).status).toBe('warn');
		monitor.record('oauth:github', { kind: 'rejected', ok: false });
		monitor.record('oauth:github', {
			error: 'HTTP 502',
			kind: 'upstream',
			ok: false
		});
		monitor.record('oauth:github', {
			error: 'HTTP 502',
			kind: 'upstream',
			ok: false
		});
		const failed = await run(monitor, 'auth_oauth');
		expect(failed.status).toBe('fail');
		expect(failed.message).toContain('github cannot be reached');
	});
});

describe('session cleanup', () => {
	const hourly = { cleanupIntervalMs: 60 * MINUTE };

	test('before the first sweep is due, it passes', async () => {
		const { monitor } = monitorAt(hourly);
		expect((await run(monitor, 'auth_session_cleanup')).status).toBe(
			'pass'
		);
	});

	test('a sweep the host runs itself never counts as missed', async () => {
		const { advance, monitor } = monitorAt({
			...hourly,
			cleanupIntervalMs: false
		});
		advance(24 * 60 * MINUTE);
		expect((await run(monitor, 'auth_session_cleanup')).status).toBe(
			'pass'
		);
	});

	test('three missed sweeps fail: the loop stopped', async () => {
		const { advance, monitor } = monitorAt(hourly);
		advance(3 * 60 * MINUTE);
		const result = await run(monitor, 'auth_session_cleanup');
		expect(result.status).toBe('fail');
		expect(result.message).toContain('no sweep finished');
	});

	test('a failed sweep warns, three fail, a good one recovers', async () => {
		const { monitor } = monitorAt(hourly);
		monitor.recordCleanup({
			durationMs: 5,
			error: 'store down',
			evicted: 0,
			ok: false
		});
		expect((await run(monitor, 'auth_session_cleanup')).status).toBe(
			'warn'
		);
		monitor.recordCleanup({
			durationMs: 5,
			error: 'store down',
			evicted: 0,
			ok: false
		});
		monitor.recordCleanup({
			durationMs: 5,
			error: 'store down',
			evicted: 0,
			ok: false
		});
		expect((await run(monitor, 'auth_session_cleanup')).status).toBe(
			'fail'
		);
		monitor.recordCleanup({ durationMs: 5, evicted: 0, ok: true });
		expect((await run(monitor, 'auth_session_cleanup')).status).toBe(
			'pass'
		);
	});

	test('live sessions dropped at the cap warn', async () => {
		const { monitor } = monitorAt(hourly);
		monitor.recordCleanup({ durationMs: 5, evicted: 12, ok: true });
		const result = await run(monitor, 'auth_session_cleanup');
		expect(result.status).toBe('warn');
		expect(result.message).toContain('12 live sessions dropped');
	});
});

describe('dead letters', () => {
	test('undelivered webhooks warn, and fail past the limit', async () => {
		const { monitor } = monitorAt({ webhooks: true });
		let waiting: { createdAt: number }[] = [];
		monitor.deadLetters.webhooks = async () => waiting;
		expect((await run(monitor, 'auth_webhooks')).status).toBe('pass');
		waiting = [{ createdAt: 1 }];
		expect((await run(monitor, 'auth_webhooks')).status).toBe('warn');
		waiting = Array.from({ length: 25 }, () => ({ createdAt: 1 }));
		expect((await run(monitor, 'auth_webhooks')).status).toBe('fail');
	});
});

describe('lockouts', () => {
	test('one lock is a forgotten password; many warn, then fail', async () => {
		const { monitor } = monitorAt({ lockout: true });
		monitor.record('lockout:locked', { ok: true });
		expect((await run(monitor, 'auth_lockouts')).status).toBe('pass');
		for (let index = 0; index < 19; index += 1)
			monitor.record('lockout:locked', { ok: true });
		expect((await run(monitor, 'auth_lockouts')).status).toBe('warn');
		for (let index = 0; index < 80; index += 1)
			monitor.record('lockout:locked', { ok: true });
		expect((await run(monitor, 'auth_lockouts')).status).toBe('fail');
	});
});

describe('captcha', () => {
	const respond = (body: unknown, status = 200) => {
		const original = globalThis.fetch;
		globalThis.fetch = Object.assign(
			async () => new Response(JSON.stringify(body), { status }),
			{ preconnect: original.preconnect }
		);

		return () => {
			globalThis.fetch = original;
		};
	};

	test('bots turned away are not a fault; an unreachable provider is', async () => {
		const { monitor } = monitorAt();
		const verify = verifyTurnstile({ health: monitor, secret: 's' });
		expect(names(monitor)).toContain('auth_captcha');
		let restore = respond({ success: false });
		expect(await verify('token', {})).toBe(false);
		restore();
		expect((await run(monitor, 'auth_captcha')).status).toBe('pass');
		restore = respond({}, 503);
		await verify('token', {});
		restore();
		expect((await run(monitor, 'auth_captcha')).status).toBe('warn');
	});

	test('a secret the provider refuses fails at once', async () => {
		const { monitor } = monitorAt();
		const verify = verifyTurnstile({ health: monitor, secret: 'wrong' });
		const restore = respond({
			'error-codes': ['invalid-input-secret'],
			success: false
		});
		await verify('token', {});
		restore();
		expect((await run(monitor, 'auth_captcha')).status).toBe('fail');
	});
});

describe('through auth', () => {
	const post = (
		app: { handle: (request: Request) => Promise<Response> },
		path: string,
		body: unknown
	) =>
		app.handle(
			new Request(`http://localhost${path}`, {
				body: JSON.stringify(body),
				headers: { 'content-type': 'application/json' },
				method: 'POST'
			})
		);

	test('magic links that fail to send fail the email check', async () => {
		const work = recoveryWork();
		let clock = 0;
		const health = createAuthHealthMonitor({ now: () => clock });
		const authInstance = await auth<{ email: string; sub: string }>({
			authSessionStore: createInMemoryAuthSessionStore(),
			health,
			passwordless: {
				passwordlessTokenStore: createInMemoryPasswordlessTokenStore(),
				recoveryDelivery: {
					...work.delivery,
					onFailure: () => undefined
				},
				getUserByEmail: (email) => ({ email, sub: email }),
				getUserId: (user) => user.sub,
				onSendMagicLink: () => {
					throw new Error('SMTP 421 service not available');
				}
			},
			providersConfiguration: {}
		});
		const app = new Elysia().use(authInstance);
		clock = 3 * MINUTE;
		expect(names(health)).toEqual([
			'auth_session_store',
			'auth_passwordless_store',
			'auth_email',
			'auth_session_cleanup'
		]);
		// One after another, so the three failures are three in a row.
		await post(app, '/auth/passwordless/magic-link', {
			email: 'a@example.com'
		});
		await post(app, '/auth/passwordless/magic-link', {
			email: 'b@example.com'
		});
		await post(app, '/auth/passwordless/magic-link', {
			email: 'c@example.com'
		});
		await work.drain();
		const email = await run(health, 'auth_email');
		expect(email.status).toBe('fail');
		expect(email.message).toContain('SMTP 421');
		// The token store and the session store worked throughout.
		expect((await run(health, 'auth_passwordless_store')).status).toBe(
			'pass'
		);
	});

	test('served at /readyz through @absolutejs/health', async () => {
		const health = createAuthHealthMonitor();
		await auth({
			authSessionStore: createInMemoryAuthSessionStore(),
			health,
			lockout: { lockoutStore: createInMemoryLockoutStore() },
			providersConfiguration: {}
		});
		const checker = createHealthChecker({
			checks: createAuthHealthChecks(health)
		});
		const described = checker.describe();
		expect(described.checks.map((check) => check.name)).toEqual([
			'auth_session_store',
			'auth_lockout_store',
			'auth_session_cleanup',
			'auth_lockouts'
		]);
	});
});

describe('the cleanup loop', () => {
	test('a store that throws is recorded and retried, never an unhandled rejection', async () => {
		const health = createAuthHealthMonitor();
		const store = createInMemoryAuthSessionStore<{ sub: string }>();
		const broken = {
			...store,
			deleteExpired: async () => {
				throw new Error('database is starting up');
			}
		};
		const unhandled: unknown[] = [];
		const onUnhandled = (reason: unknown) => unhandled.push(reason);
		process.on('unhandledRejection', onUnhandled);
		const app = new Elysia().use(
			await auth({
				authSessionStore: broken,
				cleanupIntervalMs: 20,
				health,
				providersConfiguration: {}
			})
		);
		app.listen(0);
		await Bun.sleep(120);
		await app.stop();
		process.off('unhandledRejection', onUnhandled);
		const runs = health.cleanupRuns();
		expect(runs.length).toBeGreaterThanOrEqual(2);
		expect(runs.every((cleanupRun) => !cleanupRun.ok)).toBe(true);
		expect(runs[0]?.error).toContain('database is starting up');
		expect(unhandled).toEqual([]);
	});
});

/** A self-signed certificate good for `days`, as the bare base64 body
 *  IdP screens hand out. */
const certificate = (days: number) => {
	const directory = mkdtempSync(join(tmpdir(), 'auth-health-cert-'));
	try {
		const made = Bun.spawnSync([
			'openssl',
			'req',
			'-x509',
			'-newkey',
			'ec',
			'-pkeyopt',
			'ec_paramgen_curve:prime256v1',
			'-nodes',
			'-subj',
			'/CN=idp.example.com',
			'-days',
			String(days),
			'-keyout',
			join(directory, 'key.pem'),
			'-out',
			join(directory, 'cert.pem')
		]);
		if (made.exitCode !== 0) throw new Error(made.stderr.toString());

		return readFileSync(join(directory, 'cert.pem'), 'utf8')
			.replace(/-----(BEGIN|END) CERTIFICATE-----/gu, '')
			.replace(/\s+/gu, '');
	} finally {
		rmSync(directory, { force: true, recursive: true });
	}
};

const samlConnection = (
	connectionId: string,
	idpX509Cert: string,
	enabled = true
): SamlConnection => ({
	config: {
		idpEntityId: 'https://idp.example.com',
		idpSsoUrl: 'https://idp.example.com/sso',
		idpX509Cert
	},
	connectionId,
	createdAt: 0,
	enabled,
	organizationId: `org_${connectionId}`,
	type: 'saml',
	updatedAt: 0
});

describe('single sign-on', () => {
	test("one person's rejected assertion warns; an organization failing in a row fails", async () => {
		const { monitor } = monitorAt({ sso: true });
		monitor.record('sso:org_a', { error: 'audience mismatch', ok: false });
		monitor.record('sso:org_b', { ok: true });
		expect((await run(monitor, 'auth_sso')).status).toBe('warn');
		monitor.record('sso:org_a', { error: 'signature invalid', ok: false });
		monitor.record('sso:org_a', { error: 'signature invalid', ok: false });
		const failed = await run(monitor, 'auth_sso');
		expect(failed.status).toBe('fail');
		expect(failed.message).toContain('org_a');
		expect(failed.message).not.toContain('org_b');
	});

	test('certificates: valid passes, near expiry warns, expired or unreadable fails', async () => {
		const store = createInMemorySsoConnectionStore();
		await store.saveConnection(samlConnection('year', certificate(365)));
		await store.saveConnection(
			samlConnection('off', 'not a certificate', false)
		);
		let clock = Date.now();
		const health = createAuthHealthMonitor({ now: () => clock });
		await auth({
			health,
			providersConfiguration: {},
			sso: { ssoConnectionStore: store, getSsoUser: () => ({}) }
		});
		clock += 3 * MINUTE;
		// A disabled connection is not checked.
		expect((await run(health, 'auth_sso_certificates')).status).toBe(
			'pass'
		);

		await store.saveConnection(samlConnection('soon', certificate(10)));
		const soon = await run(health, 'auth_sso_certificates');
		expect(soon.status).toBe('warn');
		expect(soon.message).toContain(
			'org_soon (soon): certificate expires in'
		);

		clock += 11 * 24 * 60 * MINUTE;
		const expired = await run(health, 'auth_sso_certificates');
		expect(expired.status).toBe('fail');
		expect(expired.message).toContain(
			'org_soon (soon): certificate expired'
		);

		await store.saveConnection(samlConnection('soon', 'garbage'));
		expect((await run(health, 'auth_sso_certificates')).message).toContain(
			'certificate cannot be read'
		);
	});

	test('a PEM with headers reads the same as the bare body', async () => {
		const body = certificate(365);
		const pem = `-----BEGIN CERTIFICATE-----\n${body}\n-----END CERTIFICATE-----`;
		const store = createInMemorySsoConnectionStore();
		await store.saveConnection(samlConnection('pem', pem));
		const health = createAuthHealthMonitor({
			now: () => Date.now() + 3 * MINUTE
		});
		await auth({
			health,
			providersConfiguration: {},
			sso: { ssoConnectionStore: store, getSsoUser: () => ({}) }
		});
		expect((await run(health, 'auth_sso_certificates')).status).toBe(
			'pass'
		);
	});
});
