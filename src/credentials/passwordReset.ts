import { deferRecovery } from '../recoveryDelivery';
import { normalizeEmailAddress } from '../emailAddress';
import type { RouteString } from '../types';
import { Elysia, t } from 'elysia';
import { generateSecureToken, hashPassword, hashToken } from '../crypto';
import { type CredentialsConfig, DEFAULT_RESET_TOKEN_TTL_MS } from './config';
import { evaluatePassword } from './passwordPolicy';

export const credentialsPasswordReset = <UserType>(
	configuration: CredentialsConfig<UserType>
) =>
	credentialsPasswordResetRoute<UserType, RouteString>({
		...configuration,
		resetPasswordRoute:
			configuration.resetPasswordRoute ?? '/auth/reset-password'
	});
export const credentialsPasswordResetRoute = <
	UserType,
	const Route extends RouteString = RouteString
>({
	credentialStore,
	getUserByEmail,
	onPasswordReset,
	onPasswordResetUnavailable,
	onSendEmail,
	passwordPolicy,
	recoveryDelivery,
	resetPasswordRoute,
	resetTokenDurationMs = DEFAULT_RESET_TOKEN_TTL_MS
}: Omit<CredentialsConfig<UserType>, 'resetPasswordRoute'> & {
	resetPasswordRoute: Route;
}) =>
	new Elysia()
		.post(
			`${resetPasswordRoute}/request`,
			{ body: t.Object({ email: t.String() }) },
			({ body: { email }, status }) => {
				const address = normalizeEmailAddress(email);
				const normalizedEmail = address ?? email.trim().toLowerCase();
				deferRecovery('password_reset', recoveryDelivery, async () => {
					const credential =
						await credentialStore.getCredentialByEmail(
							normalizedEmail
						);

					// Always 200 regardless of existence to avoid account enumeration.
					// A pending registration is not an account and cannot use account
					// recovery as an alternate materialization path. It must complete the
					// explicit email-verification flow first, unless the address got its
					// account another way: then this is how it gets a password.
					// An account with no password yet (imported from another
					// platform, or OAuth-only) sets its first one here: the emailed
					// link proves the inbox, as a reset does.
					const established =
						credential !== undefined &&
						credential.registrationData === undefined;
					const disabled =
						(credential?.status ?? 'active') !== 'active';
					const recoverable =
						!disabled &&
						(established ||
							Boolean(await getUserByEmail(normalizedEmail)));
					if (!recoverable) {
						// Nothing that is not an address gets a message.
						if (address === null) return;
						const missing =
							credential === undefined ? 'unknown' : 'pending';
						await onPasswordResetUnavailable?.({
							email: normalizedEmail,
							reason: disabled ? 'disabled' : missing
						});

						return;
					}
					const token = generateSecureToken();
					const expiresAt = Date.now() + resetTokenDurationMs;
					await credentialStore.saveResetToken({
						email: normalizedEmail,
						expiresAt,
						tokenHash: await hashToken(token)
					});
					await onSendEmail({
						email: normalizedEmail,
						expiresAt,
						token,
						type: 'reset_password'
					});
				});

				return status('OK', { status: 'reset_requested' });
			}
		)
		.post(
			resetPasswordRoute,
			{
				body: t.Object({ password: t.String(), token: t.String() })
			},
			async ({ body: { password, token }, status }) => {
				// Before the token is spent, so a refused password leaves the link working.
				const policy = await evaluatePassword(password, passwordPolicy);
				if (!policy.ok) {
					return status('Bad Request', {
						message: 'Password does not meet the policy',
						violations: policy.violations
					});
				}

				const consumed = await credentialStore.consumeResetToken(
					await hashToken(token)
				);
				if (!consumed) {
					return status(
						'Bad Request',
						'Invalid or expired reset token'
					);
				}
				// Defense in depth: do not trust the store to filter expired
				// tokens. A custom CredentialStore whose consumeResetToken returns
				// the row without an expiry check would otherwise accept expired
				// reset tokens forever.
				if (consumed.expiresAt < Date.now()) {
					return status(
						'Bad Request',
						'Invalid or expired reset token'
					);
				}

				const existing = await credentialStore.getCredentialByEmail(
					consumed.email
				);
				const now = Date.now();
				await credentialStore.saveCredential({
					createdAt: existing?.createdAt ?? now,
					email: consumed.email,
					// Completing a reset proves control of the inbox.
					emailVerified: true,
					organizationId: existing?.organizationId,
					passwordHash: await hashPassword(password),
					status: existing?.status ?? 'active',
					updatedAt: now,
					userId: existing?.userId
				});
				// Consumers should revoke the user's other sessions here — call the
				// exported `revokeUserSessions({ authSessionStore, getUserId, userId })`
				// from this hook (it scans the session store by user).
				await onPasswordReset?.({ email: consumed.email });

				return status('OK', { status: 'password_reset' });
			}
		);
