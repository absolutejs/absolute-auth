import { recoveryWork } from './recoveryWork';
import { describe, expect, test } from 'bun:test';
import { existsSync, mkdtempSync, readFileSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Elysia } from 'elysia';
import { auth, devInboxFile } from '../src/index';
import { createInMemoryLockoutStore } from '../src/lockout/inMemoryLockoutStore';
import type { LockoutStore } from '../src/lockout/types';
import type {
	MagicLinkMessage,
	PasswordlessOtpMessage
} from '../src/passwordless/config';
import { createInMemoryPasswordlessTokenStore } from '../src/passwordless/inMemoryPasswordlessTokenStore';
import type { PasswordlessLimits } from '../src/passwordless/sendLimit';
import { createInMemoryAuthSessionStore } from '../src/session/inMemoryStore';

type TestUser = {
	email: string;
	sub: string;
};

const HTTP_OK = 200;
const HTTP_BAD_REQUEST = 400;
const HTTP_TOO_MANY_REQUESTS = 429;
const PERMISSION_BITS = 0o777;
const OWNER_READ_WRITE = 0o600;

// Runs `attempt` for 0..count-1 one after another: each limit counts attempts in order.
const inSequence = <T>(count: number, attempt: (index: number) => Promise<T>) =>
	Array.from({ length: count }, (_, index) => index).reduce<Promise<T[]>>(
		async (previous, index) => [...(await previous), await attempt(index)],
		Promise.resolve([])
	);

const buildApp = async (
	options: {
		limits?: PasswordlessLimits | false;
		lockoutStore?: LockoutStore;
	} = {}
) => {
	const authSessionStore = createInMemoryAuthSessionStore<TestUser>();
	const passwordlessTokenStore = createInMemoryPasswordlessTokenStore();
	const users = new Map<string, TestUser>();
	const links: MagicLinkMessage[] = [];
	const codes: PasswordlessOtpMessage[] = [];
	const work = recoveryWork();
	const authInstance = await auth<TestUser>({
		authSessionStore,
		lockout: options.lockoutStore
			? { lockoutStore: options.lockoutStore }
			: undefined,
		passwordless: {
			limits: options.limits,
			passwordlessTokenStore,
			recoveryDelivery: work.delivery,
			getUserByEmail: (email) => users.get(email) ?? null,
			getUserId: (user) => user.sub,
			onCreateUser: ({ email }) => {
				const user: TestUser = { email, sub: `user:${email}` };
				users.set(email, user);

				return user;
			},
			onSendMagicLink: (message) => {
				links.push(message);
			},
			onSendOtp: (message) => {
				codes.push(message);
			}
		},
		providersConfiguration: {}
	});

	const server = new Elysia().use(authInstance);
	const app = {
		handle: async (request: Request) => {
			const response = await server.handle(request);
			await work.drain();

			return response;
		}
	};

	return { app, codes, links };
};

const post = (
	app: { handle: (request: Request) => Promise<Response> },
	path: string,
	body: unknown,
	headers: Record<string, string> = {}
) =>
	app.handle(
		new Request(`http://localhost${path}`, {
			body: JSON.stringify(body),
			headers: { 'content-type': 'application/json', ...headers },
			method: 'POST'
		})
	);

const sessionCookie = (response: Response) =>
	response.headers
		.getSetCookie()
		.find((cookie) => cookie.startsWith('user_session_id='))
		?.split(';')[0] ?? '';

describe('passwordless magic links', () => {
	test('request → verify signs the user in (creating on first login)', async () => {
		const { app, links } = await buildApp();

		const requested = await post(app, '/auth/passwordless/magic-link', {
			email: 'new@example.com'
		});
		expect(requested.status).toBe(HTTP_OK);
		expect(links).toHaveLength(1);

		const verified = await post(
			app,
			'/auth/passwordless/magic-link/verify',
			{ token: links[0]?.token ?? '' }
		);

		expect(verified.status).toBe(HTTP_OK);
		expect((await verified.json()).status).toBe('authenticated');
		expect(sessionCookie(verified)).toContain('user_session_id=');
	});

	test('a magic-link token is single-use', async () => {
		const { app, links } = await buildApp();
		await post(app, '/auth/passwordless/magic-link', {
			email: 'once@example.com'
		});
		const token = links[0]?.token ?? '';

		expect(
			(await post(app, '/auth/passwordless/magic-link/verify', { token }))
				.status
		).toBe(HTTP_OK);
		expect(
			(await post(app, '/auth/passwordless/magic-link/verify', { token }))
				.status
		).toBe(HTTP_BAD_REQUEST);
	});
});

describe('passwordless OTP', () => {
	test('request → verify with the emailed code signs the user in', async () => {
		const { app, codes } = await buildApp();

		await post(app, '/auth/passwordless/otp', { email: 'otp@example.com' });
		expect(codes).toHaveLength(1);

		const verified = await post(app, '/auth/passwordless/otp/verify', {
			code: codes[0]?.code ?? '',
			email: 'otp@example.com'
		});

		expect(verified.status).toBe(HTTP_OK);
		expect(sessionCookie(verified)).toContain('user_session_id=');
	});

	test('a wrong OTP code is rejected', async () => {
		const { app, codes } = await buildApp();
		await post(app, '/auth/passwordless/otp', {
			email: 'otp2@example.com'
		});
		const real = codes[0]?.code ?? '';
		const wrong = real === '111111' ? '222222' : '111111';

		const verified = await post(app, '/auth/passwordless/otp/verify', {
			code: wrong,
			email: 'otp2@example.com'
		});

		expect(verified.status).toBe(HTTP_BAD_REQUEST);
	});
});

describe('passwordless limits', () => {
	const fromIp = (address: string) => ({ 'x-forwarded-for': address });

	test('one address gets at most five links an hour; others are unaffected', async () => {
		const { app, links } = await buildApp();
		const sent = await inSequence(5, (index) =>
			post(
				app,
				'/auth/passwordless/magic-link',
				{ email: 'Target@Example.com' },
				fromIp(`10.0.0.${index}`)
			)
		);
		expect(sent.map((response) => response.status)).toEqual(
			Array(5).fill(HTTP_OK)
		);

		const refused = await post(
			app,
			'/auth/passwordless/magic-link',
			{ email: 'target@example.com' },
			fromIp('10.0.0.99')
		);
		expect(refused.status).toBe(HTTP_TOO_MANY_REQUESTS);
		const body = await refused.json();
		expect(body.retryAfterMs).toBeGreaterThan(0);
		expect(body.retryAfterMs).toBeLessThanOrEqual(60 * 60 * 1000);
		expect(Number(refused.headers.get('retry-after'))).toBeGreaterThan(0);
		expect(links).toHaveLength(5);

		const other = await post(
			app,
			'/auth/passwordless/magic-link',
			{ email: 'someone-else@example.com' },
			fromIp('10.0.0.99')
		);
		expect(other.status).toBe(HTTP_OK);
		expect(links).toHaveLength(6);
	});

	test('one caller spraying many addresses is stopped at twenty an hour', async () => {
		const { app, links } = await buildApp();
		const sent = await inSequence(20, (index) =>
			post(
				app,
				'/auth/passwordless/magic-link',
				{ email: `victim${index}@example.com` },
				fromIp('203.0.113.7')
			)
		);
		expect(sent.map((response) => response.status)).toEqual(
			Array(20).fill(HTTP_OK)
		);

		const refused = await post(
			app,
			'/auth/passwordless/otp',
			{ email: 'victim-next@example.com' },
			fromIp('203.0.113.7')
		);
		expect(refused.status).toBe(HTTP_TOO_MANY_REQUESTS);
		expect(links).toHaveLength(20);

		const elsewhere = await post(
			app,
			'/auth/passwordless/magic-link',
			{ email: 'victim-next@example.com' },
			fromIp('198.51.100.1')
		);
		expect(elsewhere.status).toBe(HTTP_OK);
	});

	test('the window ends on schedule even for a caller who keeps trying', async () => {
		const { app, links } = await buildApp({
			limits: { sendPerEmail: { max: 1, windowMs: 80 } }
		});
		const send = () =>
			post(app, '/auth/passwordless/magic-link', {
				email: 'patient@example.com'
			});

		expect((await send()).status).toBe(HTTP_OK);
		expect((await send()).status).toBe(HTTP_TOO_MANY_REQUESTS);
		await Bun.sleep(40);
		expect((await send()).status).toBe(HTTP_TOO_MANY_REQUESTS);
		await Bun.sleep(60);
		expect((await send()).status).toBe(HTTP_OK);
		expect(links).toHaveLength(2);
	});

	test('a code cannot be guessed: five wrong tries lock the address until the window ends', async () => {
		const { app, codes } = await buildApp();
		await post(app, '/auth/passwordless/otp', {
			email: 'guess@example.com'
		});
		const real = codes[0]?.code ?? '';
		const wrong = real === '111111' ? '222222' : '111111';

		const guesses = await inSequence(5, () =>
			post(app, '/auth/passwordless/otp/verify', {
				code: wrong,
				email: 'guess@example.com'
			})
		);
		expect(guesses.map((response) => response.status)).toEqual(
			Array(5).fill(HTTP_BAD_REQUEST)
		);

		const locked = await post(app, '/auth/passwordless/otp/verify', {
			code: real,
			email: 'guess@example.com'
		});
		expect(locked.status).toBe(HTTP_TOO_MANY_REQUESTS);
		expect(sessionCookie(locked)).toBe('');
	});

	test('a correct code clears the failed tries', async () => {
		const { app, codes } = await buildApp();
		const email = 'typo@example.com';
		await post(app, '/auth/passwordless/otp', { email });
		const first = codes[0]?.code ?? '';
		const wrong = first === '111111' ? '222222' : '111111';
		await inSequence(4, () =>
			post(app, '/auth/passwordless/otp/verify', { code: wrong, email })
		);
		expect(
			(
				await post(app, '/auth/passwordless/otp/verify', {
					code: first,
					email
				})
			).status
		).toBe(HTTP_OK);

		await post(app, '/auth/passwordless/otp', { email });
		const second = codes[1]?.code ?? '';
		const wrongAgain = second === '111111' ? '222222' : '111111';
		await inSequence(4, () =>
			post(app, '/auth/passwordless/otp/verify', {
				code: wrongAgain,
				email
			})
		);
		expect(
			(
				await post(app, '/auth/passwordless/otp/verify', {
					code: second,
					email
				})
			).status
		).toBe(HTTP_OK);
	});

	test("counts go to auth's lockout store when it has one", async () => {
		const lockoutStore = createInMemoryLockoutStore();
		const { app } = await buildApp({ lockoutStore });
		await post(
			app,
			'/auth/passwordless/magic-link',
			{ email: 'durable@example.com' },
			fromIp('192.0.2.4')
		);

		expect(
			(
				await lockoutStore.get(
					'passwordless:send:email:durable@example.com'
				)
			)?.failedAttempts
		).toBe(1);
		expect(
			(await lockoutStore.get('passwordless:send:ip:192.0.2.4'))
				?.failedAttempts
		).toBe(1);
	});

	test('limits: false leaves sending unlimited', async () => {
		const { app, links } = await buildApp({ limits: false });
		const sent = await inSequence(25, () =>
			post(app, '/auth/passwordless/magic-link', {
				email: 'unlimited@example.com'
			})
		);
		expect(sent.map((response) => response.status)).toEqual(
			Array(25).fill(HTTP_OK)
		);
		expect(links).toHaveLength(25);
	});
});

describe('passwordless dev inbox', () => {
	const withInbox = async <T>(
		env: Record<string, string | undefined>,
		run: () => Promise<T>
	) => {
		const saved = {
			inbox: process.env.ABSOLUTE_AUTH_DEV_INBOX,
			nodeEnv: process.env.NODE_ENV
		};
		Object.assign(process.env, env);
		for (const [key, value] of Object.entries(env))
			if (value === undefined) delete process.env[key];
		try {
			return await run();
		} finally {
			restore('ABSOLUTE_AUTH_DEV_INBOX', saved.inbox);
			restore('NODE_ENV', saved.nodeEnv);
		}
	};
	const restore = (key: string, value: string | undefined) => {
		if (value === undefined) delete process.env[key];
		else process.env[key] = value;
	};

	test('links and codes go to the inbox, not the app sender, and sign in', async () => {
		const directory = mkdtempSync(join(tmpdir(), 'auth-inbox-'));
		await withInbox(
			{ ABSOLUTE_AUTH_DEV_INBOX: directory, NODE_ENV: 'development' },
			async () => {
				const { app, codes, links } = await buildApp();
				await post(app, '/auth/passwordless/magic-link', {
					email: 'Preview@Example.com'
				});
				expect(links).toHaveLength(0);
				const file = devInboxFile(directory, 'preview@example.com');
				const message = JSON.parse(readFileSync(file, 'utf8'));
				expect(message.kind).toBe('magic-link');
				expect(message.email).toBe('preview@example.com');
				expect(statSync(file).mode & PERMISSION_BITS).toBe(
					OWNER_READ_WRITE
				);
				const verified = await post(
					app,
					'/auth/passwordless/magic-link/verify',
					{ token: message.token }
				);
				expect(verified.status).toBe(HTTP_OK);
				expect(sessionCookie(verified)).toContain('user_session_id=');

				await post(app, '/auth/passwordless/otp', {
					email: 'preview@example.com'
				});
				expect(codes).toHaveLength(0);
				expect(JSON.parse(readFileSync(file, 'utf8')).kind).toBe('otp');
			}
		);
	});

	test('production ignores the inbox and uses the app sender', async () => {
		const directory = mkdtempSync(join(tmpdir(), 'auth-inbox-'));
		await withInbox(
			{ ABSOLUTE_AUTH_DEV_INBOX: directory, NODE_ENV: 'production' },
			async () => {
				const { app, links } = await buildApp();
				await post(app, '/auth/passwordless/magic-link', {
					email: 'live@example.com'
				});
				expect(links).toHaveLength(1);
				expect(
					existsSync(devInboxFile(directory, 'live@example.com'))
				).toBe(false);
			}
		);
	});
});
