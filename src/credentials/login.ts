import { normalizeEmailAddress } from '../emailAddress';
import type { RouteString } from '../types';
import { Elysia, t } from 'elysia';
import { MILLISECONDS_IN_AN_HOUR } from '../constants';
import { hashPassword, verifyPassword } from '../crypto';
import { resolveOriginAllowed } from '../csrf';
import { rehashCredentialPassword } from './import';
import { isLegacyHash } from './legacyHashers';
import { createSessionCompatibilityLayer } from '../session/access';
import {
	persistWhen,
	createAccountSession as promoteToSession
} from '../session/promote';
import { sessionStore } from '../session/state';
import { withSpan } from '../telemetry/tracing';
import { userSessionIdTypebox } from '../typebox';
import { resolveCookieSecure, readUserAgent } from '../utils';
import {
	type CredentialRouteProps,
	DEFAULT_CREDENTIAL_SESSION_TTL_MS
} from './config';
import { isPasswordCompromised } from './passwordPolicy';

// A constant, valid argon2id hash used only to burn verification time on the
// "no such account" branch of login, so an attacker can't tell a missing email
// from a wrong password by response time (argon2id verification is slow, and
// skipping it entirely on the miss branch is a user-enumeration oracle).
// Computed lazily once per process.
let dummyPasswordHashPromise: Promise<string> | undefined;
const dummyPasswordHash = () =>
	(dummyPasswordHashPromise ??= hashPassword(
		'absolutejs-auth-timing-equalizer'
	));

export const credentialsLogin = <UserType>(
	configuration: CredentialRouteProps<UserType>
) =>
	credentialsLoginRoute<UserType, RouteString>({
		...configuration,
		loginRoute: configuration.loginRoute ?? '/auth/login'
	});
export const credentialsLoginRoute = <
	UserType,
	const Route extends RouteString = RouteString
>({
	authSessionStore,
	checkBreachesOnLogin,
	clientIpHeader,
	cookieSecure,
	credentialStore,
	enforceTrustedOrigins,
	getUserByEmail,
	isMfaRequired,
	lockoutGuard,
	loginRoute,
	onCredentialsLoginError,
	onCredentialsLoginSuccess,
	onUntrustedOrigin,
	passwordVerifier,
	promptPendingVerification = false,
	rehashOnLogin = false,
	requireEmailVerification = false,
	sessionDurationMs = DEFAULT_CREDENTIAL_SESSION_TTL_MS,
	trustedOrigins
}: Omit<CredentialRouteProps<UserType>, 'loginRoute'> & {
	loginRoute: Route;
}) =>
	new Elysia().use(sessionStore<UserType>()).post(
		loginRoute,
		{
			body: t.Object({ email: t.String(), password: t.String() }),
			cookie: t.Cookie({ user_session_id: userSessionIdTypebox })
		},
		async ({
			body: { email, password },
			cookie: { user_session_id },
			request,
			status,
			store: { session, unregisteredSession }
		}) =>
			withSpan('auth.credentials.login', undefined, async (span) => {
				if (
					!(await resolveOriginAllowed({
						enforce: enforceTrustedOrigins,
						onUntrustedOrigin,
						request,
						trustedOrigins
					}))
				) {
					return status('Forbidden', 'Request origin is not allowed');
				}
				// Build the loose request-context bag we expose to `isMfaRequired` so
				// the consumer can adapt the gate per-request (e.g. plug in `scoreRisk`).
				const headerBag: Record<string, string | undefined> = {};
				request.headers.forEach((value, key) => {
					headerBag[key] = value;
				});
				const mfaContext: {
					headers: Record<string, string | undefined>;
					ip?: string;
				} = {
					headers: headerBag,
					// A CDN's client-address header counts only when the consumer
					// names it (`clientIpHeader`): any client can send
					// `cf-connecting-ip` to an app with no CDN in front, and the address
					// feeds MFA and risk decisions. Otherwise the first
					// `x-forwarded-for` entry, which the reverse proxy sets.
					ip:
						(clientIpHeader
							? headerBag[clientIpHeader.toLowerCase()]?.trim()
							: undefined) ??
						headerBag['x-forwarded-for']?.split(',')[0]?.trim() ??
						undefined
				};
				const normalizedEmail =
					normalizeEmailAddress(email) ?? email.trim().toLowerCase();
				const lockState = lockoutGuard
					? await lockoutGuard.check(normalizedEmail)
					: undefined;
				if (lockState?.locked) {
					return status('Too Many Requests', {
						retryAfterMs: lockState.retryAfterMs,
						status: 'account_locked'
					});
				}

				const credential =
					await credentialStore.getCredentialByEmail(normalizedEmail);
				const user = await getUserByEmail(normalizedEmail);
				// `passwordVerifier` overrides the default Bun verify when configured —
				// the consumer routes to legacy-hash verifiers (Auth0 PBKDF2, Cognito
				// SHA-256, etc.) and still falls back to Bun for argon2id+bcrypt.
				const verifyHash = passwordVerifier ?? verifyPassword;
				let passwordValid: boolean;
				if (credential === undefined) {
					// Burn the same argon2id work a real verify would, then fail,
					// so the missing-account branch is not measurably faster.
					await verifyPassword(password, await dummyPasswordHash());
					passwordValid = false;
				} else {
					passwordValid = await verifyHash(
						password,
						credential.passwordHash
					);
				}

				// Reuse this verification after the lockout check. Pending signups
				// have no user to sign in until email ownership is proven.
				if (
					promptPendingVerification &&
					requireEmailVerification &&
					!user &&
					credential?.status === 'active' &&
					!credential.emailVerified &&
					credential.registrationData !== undefined &&
					passwordValid
				) {
					return status('Forbidden', {
						status: 'email_not_verified'
					});
				}

				// One generic failure (message + status) to avoid account enumeration.
				if (
					!credential ||
					!user ||
					credential.status !== 'active' ||
					!passwordValid
				) {
					await lockoutGuard?.recordFailure(normalizedEmail);
					await onCredentialsLoginError?.({
						email: normalizedEmail,
						error: new Error('invalid_credentials')
					});

					return status('Unauthorized', 'Invalid email or password');
				}

				await lockoutGuard?.recordSuccess(normalizedEmail);
				// Note: consumers can attach an `auth.user.sub` attribute from inside
				// their `onCredentialsLoginSuccess` hook by wrapping with `withSpan`;
				// we can't safely access UserType-internal fields from generic code.
				void span;

				// Migration upgrade path: imported users that came in with a non-native
				// hash (Auth0 PBKDF2, Cognito SHA-256, custom scrypt, etc.) get their
				// password re-hashed with Argon2id on first successful login, so the next
				// login uses the package's native verify path.
				if (rehashOnLogin && isLegacyHash(credential.passwordHash)) {
					await rehashCredentialPassword({
						credentialStore,
						current: credential,
						plainPassword: password
					});
				}

				if (requireEmailVerification && !credential.emailVerified) {
					return status('Forbidden', {
						status: 'email_not_verified'
					});
				}

				// MFA seam: when a factor is enrolled OR adaptive risk says so, keep an
				// unregistered session and defer promotion to the (Workstream B) challenge route.
				if (await isMfaRequired?.(user, mfaContext)) {
					const compatibilityLayer =
						await createSessionCompatibilityLayer({
							authSessionStore,
							userSessionId: user_session_id.value
						});
					const pendingUnregistered = authSessionStore
						? compatibilityLayer.unregisteredSession
						: unregisteredSession;
					const pendingSessionId = crypto.randomUUID();
					pendingUnregistered[pendingSessionId] = {
						expiresAt: Date.now() + MILLISECONDS_IN_AN_HOUR,
						sessionInformation: { mfaSignInMethod: 'password' },
						userIdentity: { email: normalizedEmail }
					};
					user_session_id.set({
						httpOnly: true,
						sameSite: 'lax',
						secure: resolveCookieSecure(cookieSecure),
						value: pendingSessionId
					});
					await persistWhen(
						authSessionStore !== undefined,
						compatibilityLayer.persist
					);

					return status('OK', { status: 'mfa_required' });
				}

				// Login-time breach check: never block (the user is already verified),
				// just flag so the consumer can prompt a reset on next screen.
				const passwordCompromised = checkBreachesOnLogin
					? await isPasswordCompromised(password)
					: false;

				const userSessionId = await promoteToSession({
					authSessionStore,
					cookie: user_session_id,
					cookieSecure,
					inMemorySession: session,
					sessionDurationMs,
					signInMethod: 'password',
					user,
					userAgent: readUserAgent(request)
				});
				await onCredentialsLoginSuccess?.({ user, userSessionId });

				return status('OK', {
					passwordCompromised,
					status: 'authenticated'
				});
			})
	);
