/**
 * Puts a health monitor between auth and what the app gave it: its stores,
 * the callbacks that send codes and links, the verification provider, the
 * webhook delivery error hook and an external token signer. Each call is
 * recorded as it happens and behaves exactly as before: values pass
 * through, errors are rethrown.
 */
import type { AuthConfig } from '../types';
import {
	VerificationProviderError,
	type VerificationProvider
} from '../verification/types';
import {
	describeError,
	featuresWith,
	type AuthHealthMonitor,
	type AuthStoreName,
	type SendChannel
} from './monitor';

const HOUR = 3_600_000;
const ES256_SIGNATURE_BYTES = 64;

const isPromise = (value: unknown): value is Promise<unknown> =>
	typeof value === 'object' &&
	value !== null &&
	typeof Reflect.get(value, 'then') === 'function';

/** Records one call's outcome, sync or async, and hands back its result. */
const observe = <T>(
	call: () => T,
	onDone: (error: unknown, failed: boolean) => void
) => {
	let result: T;
	try {
		result = call();
	} catch (error) {
		onDone(error, true);
		throw error;
	}
	if (!isPromise(result)) {
		onDone(undefined, false);

		return result;
	}
	/* Observe the promise on a side branch and hand back the original: the
	 * caller sees exactly the value or rejection it would have, and the
	 * side branch's rejection handler keeps it from going unhandled. */
	result
		.then(() => onDone(undefined, false))
		.catch((error: unknown) => onDone(error, true));

	return result;
};

/** Every method of a store, recorded under `store:<name>`. A store's own
 *  data (non-function properties) is left as it is. */
export const instrumentStore = <Store extends object>(
	store: Store,
	name: AuthStoreName,
	monitor: AuthHealthMonitor
) =>
	new Proxy(store, {
		get: (target, property, receiver) => {
			const value: unknown = Reflect.get(target, property, receiver);
			if (typeof value !== 'function') return value;

			return (...args: unknown[]) =>
				observe(
					() => Reflect.apply(value, target, args),
					(error, failed) => {
						monitor.record(`store:${name}`, {
							ok: !failed,
							...(failed ? { error: describeError(error) } : {})
						});
						// An account locked: the lockout check counts these.
						if (
							name === 'lockout' &&
							property === 'lock' &&
							!failed
						)
							monitor.record('lockout:locked', { ok: true });
					}
				);
		}
	});

/** An app callback that sends something, recorded under `send:<channel>`. */
const instrumentSend = <Args extends unknown[], Result>(
	send: ((...args: Args) => Result) | undefined,
	channel: SendChannel,
	monitor: AuthHealthMonitor
) =>
	send &&
	((...args: Args) =>
		observe(
			() => send(...args),
			(error, failed) =>
				monitor.record(`send:${channel}`, {
					ok: !failed,
					...(failed ? { error: describeError(error) } : {})
				})
		));

/* A provider's own refusal of a destination or a rate limit is about this
 * user; only `unavailable` (and an untyped failure) is the provider down. */
const verificationFailed = (error: unknown) =>
	!(error instanceof VerificationProviderError) ||
	error.kind === 'unavailable';

const instrumentVerification = (
	provider: VerificationProvider | undefined,
	monitor: AuthHealthMonitor
): VerificationProvider | undefined => {
	if (!provider) return provider;
	const record = (error: unknown, failed: boolean) => {
		const down = failed && verificationFailed(error);
		monitor.record('send:sms', {
			ok: !down,
			...(failed
				? {
						error: describeError(error),
						kind:
							error instanceof VerificationProviderError
								? error.kind
								: 'error'
					}
				: {})
		});
	};

	return {
		name: provider.name,
		cancel: (input) => provider.cancel(input),
		check: (input) => observe(() => provider.check(input), record),
		start: (input) => observe(() => provider.start(input), record)
	};
};

/** The app's configuration with every part auth's checks read recorded,
 *  and the monitor told which features the app uses. */
export const instrumentAuthConfig = <UserType>(
	configuration: AuthConfig<UserType>,
	monitor: AuthHealthMonitor
): AuthConfig<UserType> => {
	const {
		audit,
		authSessionStore,
		credentials,
		lockout,
		mfa,
		oidc,
		passwordless,
		providersConfiguration,
		customProviders,
		sso,
		verificationProvider,
		webhooks
	} = configuration;
	const email: SendChannel[] = [];
	if (passwordless?.onSendMagicLink) email.push('magic_link');
	if (passwordless?.onSendOtp) email.push('otp');
	if (credentials?.onSendEmail)
		email.push('email_verification', 'password_reset');

	monitor.features = featuresWith({
		audit: audit !== undefined || webhooks !== undefined,
		cleanupIntervalMs: configuration.cleanupIntervalMs ?? HOUR,
		email,
		lockout: lockout !== undefined,
		logoutDelivery: oidc?.logoutDeliveryStore !== undefined,
		passwordless: passwordless?.passwordlessTokenStore !== undefined,
		providers: [
			...Object.keys(providersConfiguration ?? {}),
			...Object.keys(customProviders ?? {})
		],
		sessionStore: authSessionStore !== undefined,
		sms:
			mfa?.onSendSmsCode !== undefined ||
			verificationProvider !== undefined,
		sso: sso !== undefined,
		tokenSigning: oidc?.signingKey.sign !== undefined,
		webhooks: webhooks !== undefined
	});
	const ssoStore = sso?.ssoConnectionStore;
	monitor.samlConnections = ssoStore?.listSamlConnections?.bind(ssoStore);
	monitor.deadLetters = {
		logout: oidc?.logoutDeliveryStore?.listFailed.bind(
			oidc.logoutDeliveryStore
		),
		webhooks: webhooks?.deliveryStore?.listFailed.bind(
			webhooks.deliveryStore
		)
	};

	/* The credentials flow sends both kinds through one callback; the
	 * message says which. */
	const credentialsSend = credentials?.onSendEmail;
	const onSendEmail =
		credentialsSend &&
		((message: Parameters<typeof credentialsSend>[0]) =>
			observe(
				() => credentialsSend(message),
				(error, failed) =>
					monitor.record(
						`send:${message.type === 'reset_password' ? 'password_reset' : 'email_verification'}`,
						{
							ok: !failed,
							...(failed ? { error: describeError(error) } : {})
						}
					)
			));

	const signer = oidc?.signingKey.sign;

	return {
		...configuration,
		...(authSessionStore && {
			authSessionStore: instrumentStore(
				authSessionStore,
				'sessions',
				monitor
			)
		}),
		...(credentials &&
			onSendEmail && { credentials: { ...credentials, onSendEmail } }),
		...(lockout && {
			lockout: {
				...lockout,
				...(lockout.lockoutStore && {
					lockoutStore: instrumentStore(
						lockout.lockoutStore,
						'lockout',
						monitor
					)
				})
			}
		}),
		...(mfa && {
			mfa: {
				...mfa,
				onSendSmsCode: instrumentSend(mfa.onSendSmsCode, 'sms', monitor)
			}
		}),
		...(oidc &&
			signer && {
				oidc: {
					...oidc,
					signingKey: {
						...oidc.signingKey,
						sign: async (data: Uint8Array) => {
							try {
								const signature = await signer(data);
								// auth refuses any other length, so it is a failed signing.
								const complete =
									signature.byteLength ===
									ES256_SIGNATURE_BYTES;
								monitor.record('signing', {
									ok: complete,
									...(complete
										? {}
										: {
												error: `signer returned ${signature.byteLength} bytes, not a 64-byte ES256 signature`
											})
								});

								return signature;
							} catch (error) {
								monitor.record('signing', {
									error: describeError(error),
									ok: false
								});
								throw error;
							}
						}
					}
				}
			}),
		...(passwordless && {
			passwordless: {
				...passwordless,
				onSendMagicLink: instrumentSend(
					passwordless.onSendMagicLink,
					'magic_link',
					monitor
				),
				onSendOtp: instrumentSend(
					passwordless.onSendOtp,
					'otp',
					monitor
				),
				...(passwordless.passwordlessTokenStore && {
					passwordlessTokenStore: instrumentStore(
						passwordless.passwordlessTokenStore,
						'passwordless',
						monitor
					)
				})
			}
		}),
		...(sso && {
			sso: {
				...sso,
				onSsoCallbackError: (context) => {
					monitor.record(`sso:${context.organizationId}`, {
						error: describeError(context.error),
						ok: false
					});

					return sso.onSsoCallbackError?.(context);
				},
				onSsoCallbackSuccess: (context) => {
					monitor.record(`sso:${context.identity.organizationId}`, {
						ok: true
					});

					return sso.onSsoCallbackSuccess?.(context);
				}
			}
		}),
		...(verificationProvider && {
			verificationProvider: instrumentVerification(
				verificationProvider,
				monitor
			)
		}),
		...(webhooks && {
			webhooks: {
				...webhooks,
				onDeliveryError: (context) => {
					monitor.record('webhook', {
						error: describeError(context.error),
						ok: false
					});

					return webhooks.onDeliveryError?.(context);
				}
			}
		})
	};
};

/** The audit emitter, with each emit's outcome recorded under `audit`. */
export const recordAuditEmits =
	<Event>(
		emit: (event: Event) => Promise<void>,
		monitor: AuthHealthMonitor
	) =>
	async (event: Event) => {
		try {
			await emit(event);
			monitor.record('audit', { ok: true });
		} catch (error) {
			monitor.record('audit', { error: describeError(error), ok: false });
			throw error;
		}
	};
