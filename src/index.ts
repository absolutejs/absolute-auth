import { instrumentAuthConfig, recordAuditEmits } from './health/instrument';
import { assertSignInRelay } from './signInRelay';
import { createOAuth2Client } from 'citra';
import { type AnyElysia, Elysia } from 'elysia';
import { apiKeysRoutes } from './apikeys/routes';
import { assertTokenRouteConfiguration } from './apikeys/tokenRoutes';
import { agentAuthRoutes } from './agents/routes';
import type { AgentAuthConfig } from './agents/config';
import {
	AGENT_CLAIM_GRANT_TYPE,
	AGENT_IDENTITY_ASSERTION_GRANT_TYPE,
	agentRegistrationDiscoveryMetadata,
	handleAgentTokenGrant
} from './agents/registration';
import {
	agentOAuthGuideUrl,
	generateAgentOAuthGuide
} from './agents/oauthGuide';
import { withClientIp } from './audit/clientIp';
import { createAuditEmitter, type AuditEmitter } from './audit/config';
import {
	composeCallbackAudit,
	composeCredentialsAudit,
	composeMfaAudit,
	composeRevocationAudit,
	composeScimAudit,
	composeSignOutAudit,
	composeSsoAudit
} from './audit/wrap';
import { createAuthContext } from './authContext';
import { complianceRoutes } from './compliance/routes';
import { studioTestSessionRoutes } from './studioTestSession/routes';
import { credentialRoutes } from './credentials/routes';
import { createConfiguredAuthHtmxRoutes } from './htmx/configuredRoutes';
import { createLockoutGuard } from './lockout/config';
import { createMfaGate } from './mfa/gate';
import { composeOAuthMfa } from './mfa/oauth';
import { pushRoutes } from './nativePush';
import { mfaRoutes } from './mfa/routes';
import { oidcProviderRoutes } from './oidc/routes';
import { withAbsoluteNativeAuthClients } from './oidc/nativeClients';
import { organizationRoutes } from './organizations/routes';
import { passwordlessRoutes } from './passwordless/routes';
import { portalRoutes } from './portal/routes';
import { roleRoutes } from './roles/routes';
import { pluginDependencySeed } from './pluginIdentity';
import { buildClientProviders } from './providers/clients';
import { authorize } from './routes/authorize';
import { callback } from './routes/callback';
import { profile } from './routes/profile';
import { refresh } from './routes/refresh';
import { revoke } from './routes/revoke';
import { sessionRoutes } from './routes/sessions';
import { identityRoutes } from './identities/routes';
import {
	backchannelLogout,
	readLogoutIssuers
} from './routes/backchannelLogout';
import { signout } from './routes/signout';
import { userStatus } from './routes/userStatus';
import { scimRoutes } from './scim/routes';
import { sessionCleanup } from './session/cleanup';
import { ssoDiscoveryRoute } from './sso/discoveryRoute';
import { oidcSsoRoutes } from './sso/oidcRoutes';
import { samlSsoRoutes } from './sso/samlRoutes';
import { webauthnRoutes } from './webauthn/routes';
import { createWebhookDispatcher } from './webhooks/dispatcher';
import { initTracing } from './telemetry/tracing';
import type { AuthConfig, ClientProviders } from './types';
import { resolveCookieSecure } from './utils';

const validatePositiveOptions = (
	prefix: string,
	options: Record<string, number | undefined>
) => {
	for (const [name, value] of Object.entries(options)) {
		if (value !== undefined && (!Number.isFinite(value) || value <= 0)) {
			throw new Error(`${prefix}.${name} must be positive`);
		}
	}
};

const delegateAgentAuthorization = async (
	agentAuth: AgentAuthConfig | undefined,
	context: { clientId: string; scopes: string[]; userSub: string },
	auditEmit: AuditEmitter | undefined
) => {
	if (agentAuth === undefined) return;
	const registration = await agentAuth.registrationStore.findByClientId(
		context.clientId
	);
	if (registration === undefined || registration.status !== 'active') return;
	const now = Date.now();
	const existing = await agentAuth.delegationStore.findActiveDelegation({
		agentId: registration.agentId,
		now,
		userId: context.userSub
	});
	const grantedScopes = context.scopes.filter(
		(scope) =>
			registration.allowedScopes.includes(scope) &&
			agentAuth.scopes.includes(scope)
	);
	await agentAuth.delegationStore.saveDelegation({
		agentId: registration.agentId,
		createdAt: existing?.createdAt ?? now,
		delegationId: existing?.delegationId ?? `agd_${crypto.randomUUID()}`,
		scopes: [...new Set([...(existing?.scopes ?? []), ...grantedScopes])],
		status: 'active',
		updatedAt: now,
		userId: context.userSub
	});
	await auditEmit?.({
		at: now,
		metadata: { agentId: registration.agentId },
		type: 'agent_delegated',
		userId: context.userSub
	});
};

const buildAuthApplications = async <UserType>(input: AuthConfig<UserType>) => {
	/* With a health monitor, the stores and send callbacks are recorded as
	 * auth uses them; everything else below sees the same configuration. */
	const configuration = input.health
		? instrumentAuthConfig(input, input.health)
		: input;
	const { health } = configuration;
	const {
		getUser,
		providersConfiguration,
		authorizeRoute,
		signInRelay,
		cookieSecure,
		callbackRoute,
		profileRoute,
		signoutRoute,
		backchannelLogoutRoute,
		statusRoute,
		refreshRoute,
		revokeRoute,
		cleanupIntervalMs,
		maxSessions,
		sessionDurationMs,
		authSessionStore,
		audit,
		credentials,
		customProviders,
		mfa,
		nativePush,
		push,
		verificationProvider,
		passwordless,
		lockout,
		sessions,
		identities,
		sso,
		scim,
		apikeys,
		agentAuth,
		oidc,
		organizations,
		roles,
		portal,
		authorization,
		compliance,
		studioTestSession,
		webauthn,
		webhooks,
		htmx,
		tracing,
		resolveAuthIntent,
		bindLinkingToSession,
		onAuthorizeSuccess,
		onAuthorizeError,
		onProfileSuccess,
		onProfileError,
		onCallbackSuccess,
		onLinkIdentity,
		onLinkIdentityConflict,
		onLinkConnector,
		onCallbackError,
		onStatus,
		onRefreshSuccess,
		onRefreshError,
		onSignOut,
		onRevocationSuccess,
		onRevocationError,
		onSessionCleanup
	} = configuration;
	assertTokenRouteConfiguration(apikeys, oidc);
	if (push && nativePush)
		throw new Error('Configure `push`, not both `push` and `nativePush`');
	const pushConfig = push ?? nativePush;
	if (pushConfig && !oidc) throw new Error('push requires the OIDC provider');
	if (agentAuth?.agentRegistration !== undefined) {
		if (oidc === undefined) {
			throw new Error(
				'agentAuth.agentRegistration requires the OIDC provider'
			);
		}
		if (agentAuth.authorizationServer !== oidc.issuer) {
			throw new Error(
				'agentAuth.authorizationServer must equal oidc.issuer'
			);
		}
		const registration = agentAuth.agentRegistration;
		const unknownScopes = [
			...(registration.preClaimScopes ?? []),
			...registration.postClaimScopes
		].filter((scope) => !agentAuth.scopes.includes(scope));
		if (unknownScopes.length > 0) {
			throw new Error(
				`Agent registration uses undeclared scopes: ${[...new Set(unknownScopes)].join(', ')}`
			);
		}
		if (
			registration.allowAnonymous === true &&
			registration.revokeAccessTokens === undefined
		) {
			throw new Error(
				'Anonymous agent registration requires revokeAccessTokens'
			);
		}
		validatePositiveOptions('agentAuth.agentRegistration', {
			assertionTtlMs: registration.assertionTtlMs,
			attemptTtlMs: registration.attemptTtlMs,
			claimTtlMs: registration.claimTtlMs,
			maxAuthenticationAgeMs: registration.maxAuthenticationAgeMs,
			maxCodeAttempts: registration.maxCodeAttempts,
			pollIntervalSeconds: registration.pollIntervalSeconds,
			tokenTtlMs: registration.tokenTtlMs
		});
	}
	if (agentAuth?.oauthGuide !== undefined) {
		if (oidc === undefined)
			throw new Error('agentAuth.oauthGuide requires the OIDC provider');
		if (agentAuth.authorizationServer !== oidc.issuer)
			throw new Error(
				'agentAuth.authorizationServer must equal oidc.issuer'
			);
		if (
			agentAuth.oauthGuide.authorizationServer !==
			agentAuth.authorizationServer
		)
			throw new Error(
				'agentAuth.oauthGuide.authorizationServer must equal agentAuth.authorizationServer'
			);
		const unknownGuideScopes = agentAuth.oauthGuide.resources
			.flatMap(({ scopes }) => scopes)
			.filter((scope) => !agentAuth.scopes.includes(scope));
		if (unknownGuideScopes.length > 0)
			throw new Error(
				`Agent OAuth guide uses undeclared scopes: ${[
					...new Set(unknownGuideScopes)
				].join(', ')}`
			);
		if (
			agentAuth.agentRegistration !== undefined &&
			(agentAuth.agentRegistration.guideRoute ?? '/auth.md') ===
				(agentAuth.oauthGuide.route ?? '/auth.md')
		)
			throw new Error(
				'Agent OAuth and registration guides cannot use the same route'
			);
		generateAgentOAuthGuide(agentAuth.oauthGuide);
	}
	if (tracing !== undefined) await initTracing(tracing);
	const clientProviders: ClientProviders = await buildClientProviders(
		providersConfiguration,
		createOAuth2Client,
		customProviders
	);
	const resolvedCookieSecure = resolveCookieSecure(cookieSecure);
	if (signInRelay) assertSignInRelay(signInRelay);

	// `webhooks` forwards every emitted event; composing it into the audit emitter means
	// configuring webhooks alone (without `audit`) is enough to turn on event emission.
	const webhookDispatch = webhooks
		? createWebhookDispatcher(webhooks)
		: undefined;
	const recordedEmit =
		audit || webhookDispatch
			? createAuditEmitter<UserType>({
					...audit,
					onAuditEvent: async (event) => {
						await audit?.onAuditEvent?.(event);
						await webhookDispatch?.(event);
					}
				})
			: undefined;
	// An audit sink that throws fails the request it records, so the
	// monitor counts it.
	const auditEmit =
		recordedEmit && health
			? recordAuditEmits(recordedEmit, health)
			: recordedEmit;
	// Privileged flows (impersonation, role changes, sign-out) emit audit
	// events, but only when an audit sink is wired. Warn loudly if none is
	// configured so a deployment doesn't silently run privileged actions with
	// no audit trail — pass `audit` or `webhooks` to satisfy this.
	if (auditEmit === undefined) {
		console.warn(
			'[@absolutejs/auth] No audit sink configured (pass `audit` or `webhooks`). ' +
				'Privileged flows (impersonation, role/permission changes, sign-out) will ' +
				'run WITHOUT an audit trail.'
		);
	}
	const lockoutGuard = lockout ? createLockoutGuard(lockout) : undefined;
	const resolvedAgentAuth =
		agentAuth === undefined
			? undefined
			: {
					...agentAuth,
					oidcRoute: agentAuth.oidcRoute ?? oidc?.oidcRoute
				};
	const oidcConfig = oidc
		? {
				...oidc,
				additionalDiscoveryMetadata: {
					...oidc.additionalDiscoveryMetadata,
					...(resolvedAgentAuth?.oauthGuide === undefined
						? {}
						: {
								service_documentation: agentOAuthGuideUrl(
									resolvedAgentAuth.oauthGuide
								)
							}),
					...(resolvedAgentAuth?.agentRegistration === undefined
						? {}
						: {
								agent_auth:
									agentRegistrationDiscoveryMetadata(
										resolvedAgentAuth
									)
							})
				},
				clientStore: withAbsoluteNativeAuthClients(
					oidc.clientStore,
					oidc.issuer
				),
				publicTokenGrantTypes: [
					...(oidc.publicTokenGrantTypes ?? []),
					...(resolvedAgentAuth?.agentRegistration === undefined
						? []
						: [
								AGENT_CLAIM_GRANT_TYPE,
								AGENT_IDENTITY_ASSERTION_GRANT_TYPE
							])
				],
				handlePublicTokenGrant: async (
					context: Parameters<
						NonNullable<typeof oidc.handlePublicTokenGrant>
					>[0]
				) => {
					const consumerResult =
						await oidc.handlePublicTokenGrant?.(context);
					if (consumerResult !== undefined) return consumerResult;
					if (resolvedAgentAuth?.agentRegistration === undefined) {
						return undefined;
					}

					return handleAgentTokenGrant(
						resolvedAgentAuth,
						context.body
					);
				},
				onAuthorizationCodeApproved: async (
					context: Parameters<
						NonNullable<typeof oidc.onAuthorizationCodeApproved>
					>[0]
				) => {
					await oidc.onAuthorizationCodeApproved?.(context);
					await delegateAgentAuthorization(
						agentAuth,
						context,
						auditEmit
					);
				},
				onClientRegistered: async (
					context: Parameters<
						NonNullable<typeof oidc.onClientRegistered>
					>[0]
				) => {
					await oidc.onClientRegistered?.(context);
					if (agentAuth?.registerDynamicClients !== true) return;
					const now = Date.now();
					await agentAuth.registrationStore.saveRegistration({
						agentId: context.client.clientId,
						allowedScopes: context.client.scopes.filter((scope) =>
							agentAuth.scopes.includes(scope)
						),
						clientId: context.client.clientId,
						createdAt: now,
						name: context.client.name,
						status: 'active',
						updatedAt: now
					});
					await auditEmit?.({
						at: now,
						metadata: { agentId: context.client.clientId },
						type: 'agent_registered'
					});
				},
				onDeviceAuthorizationApproved: async (
					context: Parameters<
						NonNullable<typeof oidc.onDeviceAuthorizationApproved>
					>[0]
				) => {
					await oidc.onDeviceAuthorizationApproved?.(context);
					await delegateAgentAuthorization(
						agentAuth,
						context,
						auditEmit
					);
				}
			}
		: undefined;

	// When both blocks are configured, default the login MFA gate to the MFAStore
	// enrollment check unless the consumer supplied their own.
	const credentialsConfig = credentials
		? {
				...credentials,
				isMfaRequired:
					credentials.isMfaRequired ??
					(mfa ? createMfaGate(mfa) : undefined)
			}
		: undefined;
	const auditedCredentials =
		credentialsConfig && auditEmit
			? composeCredentialsAudit(
					credentialsConfig,
					auditEmit,
					audit?.getUserId
				)
			: credentialsConfig;
	const resolvedMfa = mfa
		? { ...mfa, getChallengeUserById: mfa.getChallengeUserById ?? getUser }
		: undefined;
	const auditedMfa =
		resolvedMfa && auditEmit
			? composeMfaAudit(resolvedMfa, auditEmit)
			: resolvedMfa;
	const primaryCallback = auditEmit
		? composeCallbackAudit(onCallbackSuccess, auditEmit)
		: onCallbackSuccess;
	const auditedOnCallbackSuccess = mfa
		? composeOAuthMfa(onCallbackSuccess, mfa, auditEmit)
		: primaryCallback;
	const auditedOnRevocationSuccess = auditEmit
		? composeRevocationAudit(onRevocationSuccess, auditEmit)
		: onRevocationSuccess;
	const auditedOnSignOut = auditEmit
		? composeSignOutAudit(onSignOut, auditEmit, audit?.getUserId)
		: onSignOut;
	const auditedScim =
		scim && auditEmit ? composeScimAudit(scim, auditEmit) : scim;
	const auditedSso =
		sso && auditEmit
			? composeSsoAudit(sso, auditEmit, audit?.getUserId)
			: sso;

	const pluginSeed = pluginDependencySeed(input);
	const logoutIssuers = readLogoutIssuers(providersConfiguration);
	const coreRoutes = new Elysia({
		name: '@absolutejs/auth/core-routes',
		seed: pluginSeed
	}).use([
		sessionCleanup<UserType>({
			authSessionStore,
			cleanupIntervalMs,
			health,
			maxSessions,
			onSessionCleanup
		}),
		signout({
			authSessionStore,
			onSignOut: auditedOnSignOut,
			signoutRoute
		}),
		logoutIssuers.length > 0
			? backchannelLogout<UserType>({
					authSessionStore,
					backchannelLogoutRoute,
					emit: auditEmit,
					getUserId: audit?.getUserId,
					issuers: logoutIssuers
				})
			: new Elysia(),
		revoke({
			authSessionStore,
			clientProviders,
			onRevocationError,
			onRevocationSuccess: auditedOnRevocationSuccess,
			revokeRoute
		}),
		userStatus<UserType>({ authSessionStore, onStatus, statusRoute }),
		refresh({
			authSessionStore,
			clientProviders,
			onRefreshError,
			onRefreshSuccess,
			refreshRoute,
			sessionDurationMs
		}),
		authorize({
			authorizeRoute,
			bindLinkingToSession,
			clientProviders,
			cookieSecure: resolvedCookieSecure,
			onAuthorizeError,
			onAuthorizeSuccess,
			signInRelay
		}),
		callback<UserType>({
			authSessionStore,
			bindLinkingToSession,
			callbackRoute,
			clientProviders,
			cookieSecure: resolvedCookieSecure,
			health,
			onCallbackError,
			onCallbackSuccess: auditedOnCallbackSuccess,
			onLinkConnector,
			onLinkIdentity,
			onLinkIdentityConflict,
			resolveAuthIntent,
			signInRelay
		}),
		profile<UserType>({
			authSessionStore,
			clientProviders,
			onProfileError,
			onProfileSuccess,
			profileRoute
		})
	]);

	const identityFeatureRoutes = new Elysia().use([
		auditedCredentials
			? credentialRoutes<UserType>({
					...auditedCredentials,
					authSessionStore,
					cookieSecure: resolvedCookieSecure,
					lockoutGuard
				})
			: new Elysia(),
		auditedMfa
			? mfaRoutes<UserType>({
					...auditedMfa,
					authSessionStore,
					cookieSecure: resolvedCookieSecure,
					verificationProvider
				})
			: new Elysia(),
		passwordless
			? passwordlessRoutes<UserType>({
					...passwordless,
					authSessionStore,
					cookieSecure: resolvedCookieSecure,
					emit: auditEmit,
					lockoutStore: lockout?.lockoutStore,
					mfa: resolvedMfa
				})
			: new Elysia(),
		sessions
			? sessionRoutes<UserType>({ ...sessions, authSessionStore })
			: new Elysia(),

		auditedSso
			? oidcSsoRoutes<UserType>({
					...auditedSso,
					authSessionStore,
					cookieSecure: resolvedCookieSecure
				})
			: new Elysia(),
		auditedSso && auditedSso.samlAdapter
			? samlSsoRoutes<UserType>({
					...auditedSso,
					authSessionStore,
					cookieSecure: resolvedCookieSecure,
					samlAdapter: auditedSso.samlAdapter
				})
			: new Elysia()
	]);

	const organizationFeatureRoutes = new Elysia().use([
		sso && sso.getOrganizationByEmailDomain
			? ssoDiscoveryRoute({
					getOrganizationByEmailDomain:
						sso.getOrganizationByEmailDomain,
					ssoConnectionStore: sso.ssoConnectionStore,
					ssoRoute: sso.ssoRoute
				})
			: new Elysia(),
		auditedScim ? scimRoutes(auditedScim) : new Elysia(),
		apikeys ? apiKeysRoutes(apikeys) : new Elysia(),
		oidcConfig
			? oidcProviderRoutes<UserType>({
					...oidcConfig,
					authSessionStore,
					emit: auditEmit
				})
			: new Elysia(),
		organizations
			? organizationRoutes<UserType>({
					...organizations,
					authSessionStore,
					emit: auditEmit
				})
			: new Elysia(),
		roles
			? roleRoutes<UserType>({
					...roles,
					authSessionStore,
					emit: auditEmit
				})
			: new Elysia()
	]);

	const pushApplication = new Elysia();
	if (pushConfig && oidcConfig)
		pushApplication.use(
			pushRoutes<UserType>({
				accessTokens: {
					oidc: oidcConfig,
					getUser: async (subject) => (await getUser(subject)) ?? null
				},
				authSessionStore,
				config: pushConfig
			})
		);
	const extendedFeatureRoutes = new Elysia().use([
		pushApplication,
		portal ? portalRoutes({ ...portal, emit: auditEmit }) : new Elysia(),
		webauthn
			? webauthnRoutes<UserType>({
					...webauthn,
					authSessionStore,
					cookieSecure: resolvedCookieSecure,
					emit: auditEmit
				})
			: new Elysia(),
		compliance
			? complianceRoutes<UserType>({
					...compliance,
					authSessionStore,
					emit: auditEmit
				})
			: new Elysia(),
		createConfiguredAuthHtmxRoutes({ authSessionStore, config: htmx }),
		agentAuthRoutes(resolvedAgentAuth)
	]);

	// Kept apart from the other groups so each stays within TypeScript's union limits.
	const signInMethodRoutes: AnyElysia = identities
		? identityRoutes<UserType>({
				...identities,
				authSessionStore,
				emit: auditEmit
			})
		: new Elysia();

	const featureRoutes = new Elysia({
		name: '@absolutejs/auth/feature-routes',
		seed: pluginSeed
	}).use([
		identityFeatureRoutes,
		organizationFeatureRoutes,
		extendedFeatureRoutes
	]);
	// Mounted without widening `featureRoutes`' type, which is already at the limit of
	// what TypeScript can represent; the routes are live either way.
	const mountable: AnyElysia = featureRoutes;
	mountable.use(signInMethodRoutes);
	// Studio's AI test accounts: never mounted in production or without the
	// key Studio gives the dev process.
	if (studioTestSession)
		mountable.use(
			studioTestSessionRoutes<UserType>({
				...studioTestSession,
				authSessionStore,
				cookieSecure: resolvedCookieSecure
			})
		);

	const authContext = createAuthContext<UserType>({
		accessTokens: oidcConfig
			? {
					oidc: oidcConfig,
					getUser: async (subject) => (await getUser(subject)) ?? null
				}
			: undefined,
		agentAuth: resolvedAgentAuth,
		authorization,
		authSessionStore,
		emit: auditEmit,
		seedSource: configuration
	});

	const clientIpHeader = audit?.clientIpHeader;
	if (clientIpHeader !== undefined)
		[coreRoutes, featureRoutes].forEach((routes: AnyElysia) =>
			routes.wrap(
				(handle) => (request) =>
					withClientIp(request, clientIpHeader, () => handle(request))
			)
		);

	return { authContext, coreRoutes, featureRoutes };
};

export const auth = async <UserType>(configuration: AuthConfig<UserType>) => {
	const { authContext, coreRoutes, featureRoutes } =
		await buildAuthApplications(configuration);
	const application = new Elysia({
		name: '@absolutejs/auth',
		seed: pluginDependencySeed(configuration)
	});

	application.use(coreRoutes);
	application.use(featureRoutes);

	return application.use(authContext);
};

export * from './nativePush';
export type { SignInRelay } from './signInRelay';

export const createAuthApplications = async <UserType>(
	configuration: AuthConfig<UserType>
) => buildAuthApplications(configuration);

export * from './actions';
export { consumeSocketTicket, issueSocketTicket } from './oidc/socketTickets';
export {
	ABSOLUTE_NATIVE_AUTH_CLIENTS_ENV,
	parseAbsoluteNativeAuthClients,
	withAbsoluteNativeAuthClients,
	type AbsoluteNativeAuthClient
} from './oidc/nativeClients';
export type AuthApplications<UserType> = Awaited<
	ReturnType<typeof createAuthApplications<UserType>>
>;
export { createAuthContext } from './authContext';
export type { AuthInstance } from './authContext';
export * from './types';
export * from './principal';
export * from './syncNamespace';
export * from './typebox';
export * from './vault/config';
export * from './vault/types';
export { createInMemoryVaultStore } from './vault/inMemoryVaultStore';
export {
	createNeonVaultStore,
	createPostgresVaultStore,
	vaultEntriesTable
} from './vault/postgresVaultStore';
export {
	createFederatedTokenStore,
	getOrRefreshFederatedTokens
} from './federation/tokenStore';
export type {
	FederatedTokenRefresher,
	FederatedTokenSet,
	FederatedTokenStore
} from './federation/tokenStore';
export {
	decodeSessionUserRecord,
	type AuthSessionStore,
	type SessionUserDecoder
} from './session/types';
export { isAuthIntent, isUserSessionId, isValidUser } from './typeGuards';
export { readSessionCookie } from './session/cookieReader';
export { AuthIdentityConflictError } from './errors';
export { sessionStore } from './session/state';
export { createInMemoryAuthSessionStore } from './session/inMemoryStore';
export {
	createNeonAuthSessionStore,
	createPostgresAuthSessionStore
} from './session/neonStore';
export { providersFromEnv, type ProviderSelection } from './providersFromEnv';
export {
	createRedisAuthSessionStore,
	type RedisSessionClient
} from './session/redisStore';
export {
	createLinkedProviderCredentialResolver,
	type CreateLinkedProviderCredentialResolverOptions,
	type LinkedProviderRefreshResult
} from './linkedProviders/resolver';
export { createOAuthLinkedProviderCredentialResolver } from './linkedProviders/oauthResolver';
export {
	createOAuthAccountLinkedProviderCredentialResolver,
	type OAuthLinkedProviderAccount,
	type OAuthLinkedProviderAccountStore
} from './linkedProviders/oauthAccountResolver';
export {
	createLinkedProviderBindingStore,
	createLinkedProviderGrantStore,
	createNeonLinkedProviderStores,
	createNeonOAuthLinkedProviderCredentialResolver,
	linkedProviderBindingsTable,
	linkedProviderGrantsTable,
	type LinkedProviderBindingRow,
	type LinkedProviderGrantRow
} from './linkedProviders/neonStores';
export { createInMemoryLinkedProviderStores } from './linkedProviders/inMemoryStores';
export { protectRoutePlugin } from './routes/protectRoute';
export { requireAuthPlugin } from './routes/requireAuth';
export {
	createAbsoluteAuthSyncBridge,
	type AbsoluteAuthSyncBridge,
	type AbsoluteAuthSyncContext
} from './syncBridge';
export { sessionRoutes } from './routes/sessions';
export { describeUserAgent } from './session/device';
export * from './identities';
export { stepUpPlugin } from './routes/stepUp';
export * from './session/sessionsConfig';
export * from './session/impersonation';
export {
	createAnonymousSession,
	isAnonymousSession
} from './session/anonymous';
export {
	addToSessionRing,
	listRingSessions,
	readSessionRing,
	removeFromSessionRing,
	switchActiveSession
} from './session/multiSession';
export {
	listUserSessions,
	refreshUserSessions,
	revokeUserSessions
} from './session/userSessions';
export type { UserSession } from './session/userSessions';
export { sessionCleanup } from './session/cleanup';
export { createAuthHtmxRoutes } from './htmx/routes';
export { resolveAuthHtmxRenderers } from './htmx/renderers';
export type {
	AuthHtmxConfig,
	AuthHtmxConnectorTarget,
	AuthHtmxProviderData,
	AuthHtmxProviderInfo,
	AuthHtmxRenderOverrides,
	AuthHtmxRenderersConfig,
	AuthHtmxUser,
	AuthIdentityPayload,
	LinkedProviderPayload
} from './htmx/types';
export * from './utils';
export * from './redirect';
export * from './csrf';
export {
	buildClientProviders,
	resolveClientProviderEntry,
	resolveProviderClientConfiguration
} from './providers/clients';
export type {
	OAuth2TokenResponse,
	OAuth2Client,
	OAuth2ClientForConfig,
	CustomProviderCredentials,
	ProviderConfig,
	ProviderOption,
	PKCEProvider,
	OIDCProvider,
	RefreshableProvider,
	RevocableProvider,
	ScopeRequiredProvider,
	ProvidersMap,
	ProviderConfiguration,
	CredentialsFor
} from 'citra';

export {
	providers,
	providerOptions,
	createCustomOAuth2Client,
	defineProvider,
	refreshableProviderOptions,
	revocableProviderOptions,
	oidcProviderOptions,
	pkceProviderOptions,
	scopeRequiredProviderOptions,
	decodeJWT,
	extractPropFromIdentity,
	isValidProviderOption,
	isRefreshableOAuth2Client,
	isRefreshableProviderOption,
	isOIDCProviderOption,
	isPKCEProviderOption,
	isRevocableProviderOption,
	isRevocableOAuth2Client
} from 'citra';

export * from './crypto';
export * from './tenancy';
export * from './credentials/config';
export * from './credentials/passwordPolicy';
export * from './credentials/backgroundOps';
export * from './credentials/emailValidation';
export {
	importUser,
	importUsers,
	rehashCredentialPassword
} from './credentials/import';
export type {
	ImportUserResult,
	ImportUsersOptions,
	ImportableUser
} from './credentials/import';
export {
	isLegacyHash,
	verifyAuth0Pbkdf2,
	verifyCognitoSha256
} from './credentials/legacyHashers';
export type { RecoveryDelivery, RecoveryOperation } from './recoveryDelivery';
export * from './credentials/types';
export { credentialRoutes } from './credentials/routes';
export { credentialsEmailVerification } from './credentials/emailVerification';
export { credentialsLogin } from './credentials/login';
export { credentialsPasswordReset } from './credentials/passwordReset';
export { credentialsRegister } from './credentials/register';
export { createInMemoryCredentialStore } from './credentials/inMemoryCredentialStore';
export {
	createNeonCredentialStore,
	createPostgresCredentialStore,
	credentialResetTokensTable,
	credentialsTable,
	credentialVerificationTokensTable
} from './credentials/postgresCredentialStore';
export { createNeonDatabase } from './stores/postgres';
export type { AnyPgDatabase } from './stores/postgres';
export { createTenantDatabase, TENANT_SETTING } from './tenants/database';
export {
	checkTenantIsolation,
	type TenantIsolationReport
} from './tenants/isolation';
export type { SharedBlockName } from './tenants/migrations';

export * from './mfa/config';
export * from './mfa/types';
export * from './verification/types';
export { consumeBackupCode, generateBackupCodes } from './mfa/backupCodes';
export { createMfaGate } from './mfa/gate';
export { mfaChallenge, type MfaChallengeOptions } from './mfa/challenge';
export { mfaRoutes } from './mfa/routes';
export {
	mfaManagementRoutes,
	type MfaPublicFactor,
	type MfaStatus
} from './mfa/management';
export { rotateMfaEncryptionKey } from './mfa/rotation';
export type { MfaKeyRotationResult } from './mfa/rotation';
export { mfaTotpRoutes } from './mfa/totp';
export { isE164Phone, maskPhone, mfaSmsRoutes } from './mfa/sms';
export { decryptTotpSecret, encryptTotpSecret } from './mfa/secret';
export { createInMemoryMfaStore } from './mfa/inMemoryMfaStore';
export {
	createNeonMfaStore,
	createPostgresMfaStore,
	mfaCodeAttemptsTable,
	mfaEnrollmentsTable
} from './mfa/postgresMfaStore';

export * from './audit/config';
export * from './audit/types';
export {
	createTamperEvidentSink,
	hashAuditEvent,
	verifyAuditChain
} from './audit/integrity';
export type { AuditChainResult, AuditIntegrity } from './audit/integrity';
export { createSiemLogStream, sendSiemBatch } from './audit/siem';
export type {
	SiemDelivery,
	SiemDeliveryOptions,
	SiemEndpoint,
	SiemEvent,
	SiemFetch,
	SiemFormat
} from './audit/siem';
export * from './abuse/captcha';
export * from './abuse/config';
export * from './authorization/config';
export { protectPermissionPlugin } from './authorization/protectPermission';
export * from './compliance/config';
export { complianceRoutes } from './compliance/routes';
export type {
	StudioTestRole,
	StudioTestSignIn,
	StudioTestSessionConfig
} from './studioTestSession/config';
export {
	studioTestEmail,
	studioTestSessionKey,
	studioTestSessionRoutes
} from './studioTestSession/routes';
export {
	STUDIO_TEST_SESSION_KEY_ENV,
	STUDIO_TEST_SIGNATURE_HEADER,
	createStudioTestRequest,
	signStudioTestRequest
} from './studioTestSession/signature';
export { createAuditRedactor } from './compliance/redaction';
export { createSecretCipher } from './compliance/cipher';
export type { SecretCipher } from './compliance/cipher';
export * from './lockout/config';
export * from './lockout/types';
export { createInMemoryLockoutStore } from './lockout/inMemoryLockoutStore';
export {
	createNeonLockoutStore,
	createPostgresLockoutStore,
	lockoutsTable
} from './lockout/postgresLockoutStore';
export { createRedisLockoutStore } from './lockout/redisLockoutStore';
export type { RedisLike } from './stores/redis';
export { exportAuditCsv } from './audit/export';
export { createInMemoryAuditSink } from './audit/inMemoryAuditStore';
export {
	auditEventsTable,
	createNeonAuditSink,
	createPostgresAuditSink
} from './audit/postgresAuditStore';
export * from './sso/types';
export * from './sso/config';
export * from './scim/types';
export * from './scim/config';
export { ScimConflictError } from './scim/conflict';
export * from './scim/extensions';
export { scimRoutes } from './scim/routes';
export * from './vc/sdJwt';
export {
	buildIssuerMetadata,
	createCredentialOffer,
	DEFAULT_VCI_ROUTE,
	exchangePreAuthorizedCode,
	issueCredential,
	PRE_AUTHORIZED_CODE_GRANT
} from './oidc/vci';
export type {
	CredentialConfiguration,
	CredentialIssueInput,
	CredentialIssueResult,
	CredentialNonceRecord,
	CredentialNonceStore,
	CredentialOffer,
	CredentialOfferStore,
	PreAuthExchangeResult,
	VciConfig
} from './oidc/vci';
export {
	createInMemoryCredentialNonceStore,
	createInMemoryCredentialOfferStore
} from './oidc/inMemoryVciStores';
export { vciRoutes } from './oidc/vciRoutes';
export * from './vc/statusList';
export { statusListRoutes, DEFAULT_STATUS_ROUTE } from './vc/statusListRoutes';
export {
	buildHolderKeyBindingJwt,
	createPresentationRequest,
	parsePresentationToken,
	verifyPresentationResponse
} from './vc/openid4vp';
export type {
	CreatePresentationRequestInput,
	PresentationRequest,
	PresentationRequestStore,
	PresentationResponseInput,
	PresentationVerifyError,
	PresentationVerifyResult,
	VerifiedPresentation,
	Vp4Config
} from './vc/openid4vp';
export { createInMemoryPresentationRequestStore } from './vc/inMemoryVpStores';
export { vpRoutes, DEFAULT_VP_ROUTE } from './vc/vpRoutes';
export {
	createNeonCredentialNonceStore,
	createNeonCredentialOfferStore,
	createNeonPresentationRequestStore,
	createPostgresCredentialNonceStore,
	createPostgresCredentialOfferStore,
	createPostgresPresentationRequestStore,
	vcCredentialNoncesTable,
	vcCredentialOffersTable,
	vcPresentationRequestsTable
} from './vc/postgresVcStores';
export { createInMemoryScimTokenStore } from './scim/inMemoryScimTokenStore';
export {
	createNeonScimTokenStore,
	createPostgresScimTokenStore,
	scimTokensTable
} from './scim/postgresScimTokenStore';
export * from './apikeys/config';
export * from './apikeys/types';
export { apiKeysRoutes } from './apikeys/routes';
export * from './agents/config';
export * from './agents/types';
export * from './agents/registration';
export * from './agents/registrationClient';
export * from './agents/idJag';
export * from './agents/oauthGuide';
export { agentAuthPlugin, agentAuthChallenge } from './agents/routes';
export { resolveAgentPrincipal, agentHasScopes } from './agents/principal';
export { createOidcAgentCredentialVerifier } from './agents/oidcAdapter';
export {
	createInMemoryAgentDelegationStore,
	createInMemoryAgentIdentityRegistrationStore,
	createInMemoryAgentRegistrationStore
} from './agents/inMemoryStores';
export {
	agentDelegationsTable,
	agentDelegationsBunSqlTable,
	agentIdentityRegistrationsTable,
	agentIdentityRegistrationsBunSqlTable,
	agentRegistrationsTable,
	agentRegistrationsBunSqlTable,
	createBunSqlDrizzleAgentDelegationStore,
	createBunSqlDrizzleAgentIdentityRegistrationStore,
	createBunSqlDrizzleAgentRegistrationStore,
	createNeonAgentDelegationStore,
	createNeonAgentIdentityRegistrationStore,
	createNeonAgentRegistrationStore,
	createDrizzleAgentDelegationStore,
	createPostgresAgentDelegationStore,
	createPostgresAgentIdentityRegistrationStore,
	createPostgresAgentRegistrationStore
} from './agents/postgresStores';
export {
	createInMemoryAccessTokenStore,
	createInMemoryApiClientStore,
	createInMemoryApiKeyStore
} from './apikeys/inMemoryStores';
export {
	accessTokensTable,
	apiClientsTable,
	apiKeysTable,
	createNeonAccessTokenStore,
	createNeonApiClientStore,
	createNeonApiKeyStore,
	createPostgresAccessTokenStore,
	createPostgresApiClientStore,
	createPostgresApiKeyStore
} from './apikeys/postgresStores';
export * from './oidc/config';
export * from './oidc/clientIdMetadata';
export * from './oidc/egressGuard';
export * from './oidc/types';
export { oidcProviderRoutes } from './oidc/routes';
export {
	generateSigningKey,
	jwkThumbprint,
	signJwt,
	signingVerificationKeys,
	toPublicJwk,
	verifyJwt,
	verifyJwtWithKeys
} from './oidc/keys';
export type { SigningKey, SigningKeyIdentity } from './oidc/keys';
export {
	extractDpopNonceClaim,
	mintDpopNonce,
	verifyDpopNonce,
	verifyDpopProof
} from './oidc/dpop';
export type { DpopJti, DpopResult } from './oidc/dpop';
export {
	CLIENT_ASSERTION_TYPE,
	verifyClientAssertion,
	verifyJwtSignedByClient
} from './oidc/clientAuth';
export { parseSignedRequestObject } from './oidc/jar';
export type { JarParseResult } from './oidc/jar';
export {
	computeCertThumbprint,
	extractRfc9440ClientCert,
	resolveClientCert,
	verifyCertificateBoundToken
} from './oidc/mtls';
export {
	createInMemoryAuthorizationCodeStore,
	createInMemoryBackchannelAuthStore,
	createInMemoryClientAssertionJtiStore,
	createInMemoryClientRegistrationTokenStore,
	createInMemoryDeviceAuthorizationStore,
	createInMemoryInitialAccessTokenStore,
	createInMemoryLogoutDeliveryStore,
	createInMemoryOAuthClientStore,
	createInMemoryOidcRefreshTokenStore,
	createInMemoryPushedAuthorizationRequestStore,
	createInMemorySocketTicketStore
} from './oidc/inMemoryStores';
export {
	consumePushedRequest,
	pushAuthorizationRequest,
	DEFAULT_PAR_TTL_MS,
	REQUEST_URI_PREFIX
} from './oidc/par';
export {
	fetchUserInfo,
	readUserInfoBearer,
	userInfoChallengeHeader
} from './oidc/userinfo';
export type { UserInfoResult } from './oidc/userinfo';
export {
	fanOutBackchannelLogout,
	mintLogoutToken,
	resolvePostLogoutRedirect,
	verifyIdTokenHint
} from './oidc/logout';
export {
	createNeonAuthorizationCodeStore,
	createNeonBackchannelAuthStore,
	createNeonClientAssertionJtiStore,
	createNeonClientRegistrationTokenStore,
	createNeonDeviceAuthorizationStore,
	createNeonInitialAccessTokenStore,
	createNeonLogoutDeliveryStore,
	createNeonOAuthClientStore,
	createNeonOidcRefreshTokenStore,
	createNeonPushedAuthorizationRequestStore,
	createNeonSocketTicketStore,
	createPostgresAuthorizationCodeStore,
	createPostgresBackchannelAuthStore,
	createPostgresClientAssertionJtiStore,
	createPostgresClientRegistrationTokenStore,
	createPostgresDeviceAuthorizationStore,
	createPostgresInitialAccessTokenStore,
	createPostgresLogoutDeliveryStore,
	createPostgresOAuthClientStore,
	createPostgresOidcRefreshTokenStore,
	createPostgresPushedAuthorizationRequestStore,
	createPostgresSocketTicketStore,
	oauthClientAssertionJtisTable,
	oauthClientRegistrationTokensTable,
	oauthClientsTable,
	oauthCodesTable,
	oauthBackchannelAuthRequestsTable,
	oauthDeviceAuthorizationsTable,
	oauthInitialAccessTokensTable,
	oauthLogoutDeliveriesTable,
	oauthPushedAuthorizationRequestsTable,
	oauthRefreshTokensTable,
	oauthSocketTicketsTable
} from './oidc/postgresStores';
export {
	deleteRegisteredClient,
	getRegisteredClient,
	registerClient,
	updateRegisteredClient,
	type ClientRegistrationDecision,
	type ClientRegistrationMetadata,
	type OnClientRegistration,
	type RegisterClientResult
} from './oidc/registration';
export * from './adaptive/config';
export * from './adaptive/fingerprint';
export * from './adaptive/types';
export {
	createInMemoryKnownDeviceStore,
	createInMemoryLoginHistoryStore
} from './adaptive/inMemoryStores';
export {
	createNeonKnownDeviceStore,
	createNeonLoginHistoryStore,
	createPostgresKnownDeviceStore,
	createPostgresLoginHistoryStore,
	knownDevicesTable,
	loginHistoryTable
} from './adaptive/postgresStores';
export * from './fga/config';
export * from './fga/schema';
export * from './fga/types';
export { createInMemoryWarrantStore, warrantKey } from './fga/inMemoryStores';
export {
	createRedisFgaCache,
	type RedisFgaCacheClient
} from './fga/redisCheckCache';
export { initTracing, withSpan, type TracingConfig } from './telemetry/tracing';
export {
	blockMigrations,
	runMigrations,
	type BlockMigrations,
	type BlockName,
	type Migration
} from './migrations';
export type {
	MigrationClient,
	MigrationQueryResult,
	MigrationRunResult,
	RunMigrationsOptions
} from './migrations/runner';
export {
	createNeonWarrantStore,
	createPostgresWarrantStore,
	warrantsTable
} from './fga/postgresStores';
export { ssoDiscoveryRoute } from './sso/discoveryRoute';
export { oidcSsoRoutes } from './sso/oidcRoutes';
export { samlIdpRoutes } from './sso/samlIdpRoutes';
export { samlSsoRoutes } from './sso/samlRoutes';
export { createInMemorySamlServiceProviderStore } from './sso/inMemorySamlServiceProviderStore';
export { createInMemorySsoConnectionStore } from './sso/inMemorySsoConnectionStore';
export {
	createInMemorySamlAssertionStore,
	createPostgresSamlAssertionStore,
	samlAssertionsTable,
	type SamlAssertionStore
} from './sso/samlAssertionStore';
export {
	createNeonSamlServiceProviderStore,
	createPostgresSamlServiceProviderStore,
	samlServiceProvidersTable
} from './sso/postgresSamlServiceProviderStore';
export {
	createNeonSsoConnectionStore,
	createPostgresSsoConnectionStore,
	ssoConnectionsTable
} from './sso/postgresSsoConnectionStore';
export * from './webauthn/adapter';
export * from './webauthn/config';
export * from './webauthn/types';
export { webauthnRoutes, type PasskeySummary } from './webauthn/routes';
export { defaultPasskeyName } from './webauthn/passkeyNames';
export { createInMemoryWebAuthnCredentialStore } from './webauthn/inMemoryWebAuthnCredentialStore';
export {
	createNeonWebAuthnCredentialStore,
	createPostgresWebAuthnCredentialStore,
	webauthnCredentialsTable
} from './webauthn/postgresWebAuthnCredentialStore';
export * from './organizations/config';
export * from './organizations/types';
export {
	acceptInvitation,
	createOrganization,
	inviteToOrganization,
	listUserOrganizations
} from './organizations/operations';
export { organizationRoutes } from './organizations/routes';
export { createInMemoryOrganizationStore } from './organizations/inMemoryOrganizationStore';
export {
	createNeonOrganizationStore,
	createPostgresOrganizationStore,
	organizationInvitationsTable,
	organizationMembershipsTable,
	organizationsTable
} from './organizations/postgresOrganizationStore';
export * from './roles/config';
export * from './roles/types';
export {
	createMembershipPermissionResolver,
	resolvePermissions
} from './roles/resolver';
export { setMemberRoles } from './roles/operations';
export { roleRoutes } from './roles/routes';
export { createInMemoryRoleStore } from './roles/inMemoryRoleStore';
export {
	createNeonRoleStore,
	createPostgresRoleStore,
	rolesTable
} from './roles/postgresRoleStore';
export * from './passwordless/config';
export * from './passwordless/types';
export { passwordlessRoutes } from './passwordless/routes';
export {
	DEFAULT_PASSWORDLESS_LIMITS,
	type PasswordlessLimits,
	type PasswordlessRateWindow
} from './passwordless/sendLimit';
export {
	DEV_INBOX_ENV,
	type DevInboxMessage,
	devInboxFile
} from './passwordless/devInbox';
export { createInMemoryPasswordlessTokenStore } from './passwordless/inMemoryPasswordlessTokenStore';
export {
	createNeonPasswordlessTokenStore,
	createPostgresPasswordlessTokenStore,
	passwordlessTokensTable
} from './passwordless/postgresPasswordlessTokenStore';
export * from './webhooks/config';
export * from './webhooks/types';
export { createWebhookDispatcher } from './webhooks/dispatcher';
export { createInMemoryWebhookDeliveryStore } from './webhooks/inMemoryStore';
export {
	createNeonWebhookDeliveryStore,
	createPostgresWebhookDeliveryStore,
	webhookDeliveriesTable
} from './webhooks/postgresStore';
export { signWebhook, verifyWebhookSignature } from './webhooks/sign';
export * from './portal/config';
export * from './portal/types';
export { createSetupSession, resolveSetupSession } from './portal/operations';
export { portalRoutes } from './portal/routes';
export { createInMemorySetupSessionStore } from './portal/inMemorySetupSessionStore';
export {
	createNeonSetupSessionStore,
	createPostgresSetupSessionStore,
	setupSessionsTable
} from './portal/postgresSetupSessionStore';

export { createCredentialsApi } from './credentials/api';

export { createSignoutApi } from './routes/signout';

export { createEncryptedLinkedProviderGrantStore } from './linkedProviders/encryptedStore';
export {
	resolveGoHighLevelConnectorAuthorization,
	resolveOAuthAuthorization
} from './utils';

export { createCoordinatedOAuthLinkedProviderCredentialResolver } from './linkedProviders/coordinatedResolver';

export {
	createInMemoryWebAuthnChallengeStore,
	createPostgresWebAuthnChallengeStore,
	webauthnChallengesTable,
	type WebAuthnChallengeStore,
	type WebAuthnChallenge
} from './webauthn/challengeStore';

export { mfaSmsChallengesTable } from './mfa/scopedSmsStore';

export {
	prepareAccountPassword,
	insertAccountCredential,
	authenticateAccountPassword,
	changeAccountPassword
} from './credentials/accounts';
export { createAccountSession } from './session/promote';
export {
	getStatusFromSource,
	loadSessionFromSource,
	loadUnregisteredSessionFromSource
} from './session/access';
export {
	authSessionsTable,
	authUnregisteredSessionsTable,
	type PostgresSessionStoreOptions
} from './session/neonStore';

export * from './reauthentication';

export { normalizeEmailAddress } from './emailAddress';
export * from './linkedProviders/accounts';
export {
	reviewLinkedAccount,
	createScopedLinkedResolver
} from '@absolutejs/linked-providers';
