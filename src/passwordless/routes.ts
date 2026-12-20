import { deferRecovery } from '../recoveryDelivery';
import { readUserAgent, resolveCookieSecure } from '../utils';
import { createMfaGate } from '../mfa/gate';
import { type Cookie, Elysia, type HTTPHeaders, t } from 'elysia';
import { MILLISECONDS_IN_A_SECOND } from '../constants';
import { generateSecureToken, hashToken } from '../crypto';
import { promoteToSession } from '../session/promote';
import { sessionStore } from '../session/state';
import { userSessionIdTypebox } from '../typebox';
import type {
	SessionRecord,
	UnregisteredSessionRecord,
	UnregisteredSessionData,
	UserSessionId
} from '../types';
import {
	DEFAULT_MAGIC_LINK_TTL_MS,
	DEFAULT_OTP_LENGTH,
	DEFAULT_OTP_TTL_MS,
	DEFAULT_PASSWORDLESS_ROUTE,
	DEFAULT_PASSWORDLESS_SESSION_TTL_MS,
	type MagicLinkMessage,
	type PasswordlessOtpMessage,
	type PasswordlessRouteProps
} from './config';
import { deliverToDevInbox, devInboxDirectory } from './devInbox';
import {
	createPasswordlessLimiter,
	type LimitVerdict,
	readClientIp
} from './sendLimit';

const DECIMAL_DIGITS = 10;

// Numeric OTP. The slight modulo bias over 0-255 is negligible for a short-lived one-time code.
const generateOtpCode = (length: number) => {
	const bytes = new Uint8Array(length);
	crypto.getRandomValues(bytes);

	return Array.from(bytes, (byte) => (byte % DECIMAL_DIGITS).toString()).join(
		''
	);
};

// Passwordless login: magic links and email OTP, each mounted only when its send hook is
// configured (the token is delivered out-of-band — never returned from the unauthenticated request
// route). Both verify routes resolve the email to a user and mint the standard session. `auth()`
// mounts this before `protectRoutePlugin` when a `passwordless` block is supplied.
export const passwordlessRoutes = <UserType>({
	authSessionStore,
	mfa,
	clientIpHeader,
	cookieSecure,
	emit,
	getUserByEmail,
	getUserId,
	limits,
	lockoutStore,
	magicLinkTokenDurationMs = DEFAULT_MAGIC_LINK_TTL_MS,
	onCreateUser,
	onPasswordlessLogin,
	onSendMagicLink,
	onSendOtp,
	otpDurationMs = DEFAULT_OTP_TTL_MS,
	otpLength = DEFAULT_OTP_LENGTH,
	passwordlessRoute = DEFAULT_PASSWORDLESS_ROUTE,
	passwordlessTokenStore,
	recoveryDelivery,
	sessionDurationMs = DEFAULT_PASSWORDLESS_SESSION_TTL_MS
}: PasswordlessRouteProps<UserType>) => {
	// In a development server with a dev inbox, links and codes go to the inbox, never out.
	const inbox = devInboxDirectory();
	const deliverMagicLink =
		inbox && onSendMagicLink
			? (message: MagicLinkMessage) =>
					deliverToDevInbox(inbox, { kind: 'magic-link', ...message })
			: onSendMagicLink;
	const deliverOtp =
		inbox && onSendOtp
			? (message: PasswordlessOtpMessage) =>
					deliverToDevInbox(inbox, { kind: 'otp', ...message })
			: onSendOtp;
	const limiter =
		limits === false
			? undefined
			: createPasswordlessLimiter(limits, lockoutStore);
	const refusal = (
		verdict: Extract<LimitVerdict, { allowed: false }>,
		headers: HTTPHeaders
	) => {
		headers['Retry-After'] = String(
			Math.ceil(verdict.retryAfterMs / MILLISECONDS_IN_A_SECOND)
		);

		return {
			error: 'Too many requests',
			retryAfterMs: verdict.retryAfterMs
		};
	};

	const cookie = t.Cookie({
		user_session_id: t.Optional(userSessionIdTypebox)
	});

	// Resolve the email to a user (creating one when `onCreateUser` is set), mint a session, and
	// fire the audit event + login hook. Returns the new session id, or undefined to reject.
	const completeLogin = async (
		email: string,
		userSessionCookie: Cookie<UserSessionId | undefined>,
		session: SessionRecord<UserType>,
		signInMethod: 'magic_link' | 'otp',
		request: Request,
		unregisteredSession: UnregisteredSessionRecord
	) => {
		const existing = await getUserByEmail(email);
		const user =
			existing ?? (onCreateUser ? await onCreateUser({ email }) : null);
		if (!user) return undefined;
		if (mfa && (await createMfaGate(mfa)(user))) {
			const id = crypto.randomUUID();
			const pending: UnregisteredSessionData = {
				expiresAt: Date.now() + DEFAULT_MAGIC_LINK_TTL_MS,
				sessionInformation: {
					mfaSignInMethod: signInMethod,
					mfaUserAgent: readUserAgent(request) ?? '',
					mfaUserId: mfa.getUserId(user)
				}
			};
			if (authSessionStore)
				await authSessionStore.setUnregisteredSession(id, pending);
			else unregisteredSession[id] = pending;
			userSessionCookie.set({
				httpOnly: true,
				sameSite: 'lax',
				secure: resolveCookieSecure(cookieSecure),
				value: id
			});
			await emit?.({
				at: Date.now(),
				metadata: { signInMethod },
				type: 'passwordless_mfa_required',
				userId: mfa.getUserId(user)
			});

			return 'mfa_required' as const;
		}

		const userSessionId = await promoteToSession({
			authSessionStore,
			cookie: userSessionCookie,
			cookieSecure,
			inMemorySession: session,
			sessionDurationMs,
			signInMethod,
			user,
			userAgent: readUserAgent(request)
		});
		await emit?.({
			at: Date.now(),
			metadata: { email },
			type: 'passwordless_login',
			userId: getUserId?.(user)
		});
		await onPasswordlessLogin?.({ user, userSessionId });

		return 'authenticated' as const;
	};

	const magicLink = onSendMagicLink
		? new Elysia()
				.use(sessionStore<UserType>())
				.post(
					`${passwordlessRoute}/magic-link`,
					{ body: t.Object({ email: t.String() }) },
					async ({
						body: { email },
						request,
						server,
						set,
						status
					}) => {
						const normalizedEmail = email.trim().toLowerCase();
						const verdict = await limiter?.send(
							normalizedEmail,
							readClientIp(
								request,
								clientIpHeader,
								server?.requestIP(request)?.address
							)
						);
						if (verdict && !verdict.allowed)
							return status(
								'Too Many Requests',
								refusal(verdict, set.headers)
							);
						const token = generateSecureToken();
						const expiresAt = Date.now() + magicLinkTokenDurationMs;
						await passwordlessTokenStore.saveToken({
							email: normalizedEmail,
							expiresAt,
							tokenHash: await hashToken(token)
						});
						deferRecovery(
							'magic_link',
							recoveryDelivery,
							async () => {
								await deliverMagicLink?.({
									email: normalizedEmail,
									expiresAt,
									token
								});
							}
						);

						return status('OK', { status: 'magic_link_sent' });
					}
				)
				.post(
					`${passwordlessRoute}/magic-link/verify`,
					{ body: t.Object({ token: t.String() }), cookie },
					async ({
						body: { token },
						request,
						cookie: { user_session_id },
						status,
						store: { session, unregisteredSession }
					}) => {
						const consumed =
							await passwordlessTokenStore.consumeToken(
								await hashToken(token)
							);
						if (!consumed || consumed.expiresAt < Date.now()) {
							return status(
								'Bad Request',
								'Invalid or expired link'
							);
						}

						const userSessionId = await completeLogin(
							consumed.email,
							user_session_id,
							session,
							'magic_link',
							request,
							unregisteredSession
						);
						if (!userSessionId) {
							return status(
								'Unauthorized',
								'No account for this email'
							);
						}

						return status('OK', { status: userSessionId });
					}
				)
		: new Elysia();

	const otp = onSendOtp
		? new Elysia()
				.use(sessionStore<UserType>())
				.post(
					`${passwordlessRoute}/otp`,
					{ body: t.Object({ email: t.String() }) },
					async ({
						body: { email },
						request,
						server,
						set,
						status
					}) => {
						const normalizedEmail = email.trim().toLowerCase();
						const verdict = await limiter?.send(
							normalizedEmail,
							readClientIp(
								request,
								clientIpHeader,
								server?.requestIP(request)?.address
							)
						);
						if (verdict && !verdict.allowed)
							return status(
								'Too Many Requests',
								refusal(verdict, set.headers)
							);
						const code = generateOtpCode(otpLength);
						const expiresAt = Date.now() + otpDurationMs;
						await passwordlessTokenStore.saveToken({
							email: normalizedEmail,
							expiresAt,
							tokenHash: await hashToken(
								`${normalizedEmail}:${code}`
							)
						});
						await deliverOtp?.({
							code,
							email: normalizedEmail,
							expiresAt
						});

						return status('OK', { status: 'otp_sent' });
					}
				)
				.post(
					`${passwordlessRoute}/otp/verify`,
					{
						body: t.Object({
							code: t.String(),
							email: t.String()
						}),
						cookie
					},
					async ({
						body: { code, email },
						request,
						cookie: { user_session_id },
						set,
						status,
						store: { session, unregisteredSession }
					}) => {
						const normalizedEmail = email.trim().toLowerCase();
						const verdict =
							await limiter?.otpVerify(normalizedEmail);
						if (verdict && !verdict.allowed)
							return status(
								'Too Many Requests',
								refusal(verdict, set.headers)
							);
						const consumed =
							await passwordlessTokenStore.consumeToken(
								await hashToken(`${normalizedEmail}:${code}`)
							);
						if (!consumed || consumed.expiresAt < Date.now()) {
							return status(
								'Bad Request',
								'Invalid or expired code'
							);
						}
						await limiter?.otpVerified(normalizedEmail);

						const userSessionId = await completeLogin(
							consumed.email,
							user_session_id,
							session,
							'otp',
							request,
							unregisteredSession
						);
						if (!userSessionId) {
							return status(
								'Unauthorized',
								'No account for this email'
							);
						}

						return status('OK', { status: userSessionId });
					}
				)
		: new Elysia();

	return new Elysia().use(magicLink).use(otp);
};
