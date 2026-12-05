import type { AuditEmitter } from '../audit/config';
import { MILLISECONDS_IN_AN_HOUR } from '../constants';
import { toSafeLocalPath } from '../redirect';
import { isStatusResponse } from '../typeGuards';
import type { OnCallbackSuccess, SessionRecord } from '../types';
import type { MfaConfig } from './config';
import { createMfaGate } from './gate';

/** Keep callback-created sessions request-local until the enrollment gate succeeds. */
export const composeOAuthMfa =
	<UserType>(
		onCallbackSuccess: OnCallbackSuccess<UserType>,
		mfa: MfaConfig<UserType>,
		emit?: AuditEmitter
	) =>
	async (
		context: Parameters<NonNullable<OnCallbackSuccess<UserType>>>[0]
	) => {
		const isolated: SessionRecord<UserType> = { ...context.session };
		const result = await onCallbackSuccess?.({
			...context,
			session: isolated
		});
		const id = context.cookie.user_session_id.value;
		const candidate = id ? isolated[id] : undefined;
		const failed =
			(result instanceof Response && result.status >= 400) ||
			(isStatusResponse(result) &&
				Number(Reflect.get(result, 'status')) >= 400);
		if (failed || !id || !candidate) return result;
		const userId = mfa.getUserId(candidate.user);
		if (await createMfaGate(mfa)(candidate.user)) {
			context.unregisteredSession[id] = {
				accessToken: candidate.accessToken,
				expiresAt: Math.min(
					candidate.expiresAt,
					Date.now() + MILLISECONDS_IN_AN_HOUR
				),
				oauthSubject: candidate.oauthSubject,
				refreshToken: candidate.refreshToken,
				sessionInformation: {
					mfaSignInMethod:
						candidate.signInMethod ?? context.authProvider,
					mfaUserAgent:
						context.request?.headers.get('user-agent') ?? '',
					mfaUserId: userId
				}
			};
			await emit?.({
				at: Date.now(),
				metadata: { authProvider: context.authProvider },
				type: 'oauth_mfa_required',
				userId
			});
			const target = new URL(
				toSafeLocalPath(mfa.challengePage ?? '/signin'),
				'https://auth.local'
			);
			target.searchParams.set('mfa', 'required');
			target.searchParams.set(
				'returnUrl',
				toSafeLocalPath(context.originUrl)
			);

			return context.redirect(
				`${target.pathname}${target.search}${target.hash}`
			);
		}
		context.session[id] = candidate;
		await emit?.({
			at: Date.now(),
			metadata: { authProvider: context.authProvider },
			type: 'oauth_login',
			userId
		});

		return result;
	};
