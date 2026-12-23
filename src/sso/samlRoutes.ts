import { readUserAgent, resolveCookieSecure } from '../utils';
import { MILLISECONDS_IN_A_MINUTE } from '../constants';
import { Elysia, t } from 'elysia';
import { createSessionCompatibilityLayer } from '../session/access';
import { clearSession, promoteToSession } from '../session/promote';
import { sessionStore } from '../session/state';
import type { AuthSessionStore } from '../session/types';
import { isNonEmptyString } from '../typeGuards';
import { userSessionIdTypebox } from '../typebox';
import type { RouteString, SessionRecord, UserSessionId } from '../types';
import { toSafeLocalPath } from '../redirect';
import {
	DEFAULT_SSO_ROUTE,
	DEFAULT_SSO_SESSION_TTL_MS,
	type SamlAdapter,
	type SamlProfile,
	type SsoIdentity,
	type SSOConfig
} from './config';
import { createInMemorySamlAssertionStore } from './samlAssertionStore';
import type { SamlConnection } from './types';

const REQUEST_COOKIE_MAX_AGE_SECONDS = 600;
const MAX_PENDING_REQUESTS = 5;
const REQUEST_SEPARATOR = '.';
// Marks a request we sent because the IdP answered without one. If the answer to it still
// names no request, asking again would loop.
const RESTARTED_PREFIX = '_r';
const REQUEST_PREFIX = '_s';
// Keeps a used assertion on record past its expiry, in case instance clocks differ.
const ASSERTION_CLOCK_MARGIN_MS = 5 * MILLISECONDS_IN_A_MINUTE;

class SamlSignInRefused extends Error {}

type RequestCookie = {
	set: (options: {
		httpOnly: boolean;
		maxAge: number;
		path: string;
		sameSite?: 'none';
		secure: boolean;
		value: string;
	}) => void;
	value?: string;
};

const pendingRequests = (cookie: RequestCookie) =>
	cookie.value?.split(REQUEST_SEPARATOR).filter(isNonEmptyString) ?? [];

type SamlRoutesProps<UserType> = SSOConfig<UserType> & {
	authSessionStore?: AuthSessionStore<UserType>;
	cookieSecure?: boolean;
	samlAdapter: SamlAdapter;
};

// RelayState is round-tripped through the IdP and not signed, so it is only ever used as a
// local post-login redirect path (never an absolute URL — guards against open redirects).
// toSafeLocalPath rejects absolute, protocol-relative, and backslash-prefixed values.
const refererPath = (referer: string | undefined) => {
	if (referer === undefined) return '/';

	try {
		return toSafeLocalPath(new URL(referer).pathname);
	} catch {
		return toSafeLocalPath(referer);
	}
};

// Run an adapter call, returning either its value or the thrown error — keeps the SLO route
// flat (no nested try/catch) so the validation branches stay within the max-depth budget.
const settle = async <Value>(work: Value | Promise<Value>) => {
	try {
		return { value: await work };
	} catch (error) {
		return { error };
	}
};

export const samlSsoRoutes = <UserType>({
	authSessionStore,
	cookieSecure,
	getSsoUser,
	onSsoCallbackError,
	onSsoCallbackSuccess,
	samlAdapter,
	samlAssertionStore = createInMemorySamlAssertionStore(),
	sessionDurationMs = DEFAULT_SSO_SESSION_TTL_MS,
	ssoConnectionStore,
	ssoRoute = DEFAULT_SSO_ROUTE
}: SamlRoutesProps<UserType>) => {
	const authorizeRoute: RouteString = `${ssoRoute}/saml/:organizationId/authorize`;
	const acsRoute: RouteString = `${ssoRoute}/saml/:organizationId/acs`;
	const metadataRoute: RouteString = `${ssoRoute}/saml/:organizationId/metadata`;
	const logoutRoute: RouteString = `${ssoRoute}/saml/:organizationId/logout`;
	const sloRoute: RouteString = `${ssoRoute}/saml/:organizationId/slo`;

	const acsUrlFor = (requestUrl: string, organizationId: string) =>
		`${new URL(requestUrl).origin}${ssoRoute}/saml/${organizationId}/acs`;
	const sloUrlFor = (requestUrl: string, organizationId: string) =>
		`${new URL(requestUrl).origin}${ssoRoute}/saml/${organizationId}/slo`;

	const requestCookieSecure = resolveCookieSecure(cookieSecure);
	const savePending = (cookie: RequestCookie, requests: string[]) => {
		cookie.set({
			httpOnly: true,
			maxAge: requests.length === 0 ? 0 : REQUEST_COOKIE_MAX_AGE_SECONDS,
			path: `${ssoRoute}/saml`,
			// The IdP answers with a cross-site POST, which only carries a SameSite=None
			// cookie, and browsers accept that only when it is Secure. Over plain HTTP in
			// development it is left unset, which browsers allow for a new cookie.
			...(requestCookieSecure ? { sameSite: 'none' } : {}),
			secure: requestCookieSecure,
			value: requests.join(REQUEST_SEPARATOR)
		});
	};

	// Send the browser to the IdP, remembering in that browser which request it carries. The
	// answer has to come back through the same browser.
	const startSignIn = async (input: {
		connection: SamlConnection;
		cookie: RequestCookie;
		organizationId: string;
		prefix: string;
		relayState: string;
		requestUrl: string;
	}) => {
		const requestId = `${input.prefix}${crypto.randomUUID().replaceAll('-', '')}`;
		const url = await samlAdapter.createAuthorizationUrl({
			acsUrl: acsUrlFor(input.requestUrl, input.organizationId),
			connection: input.connection,
			relayState: input.relayState,
			requestId
		});
		savePending(
			input.cookie,
			[...pendingRequests(input.cookie), requestId].slice(
				-MAX_PENDING_REQUESTS
			)
		);

		return url;
	};

	// Refuses an answer to a request this browser did not make, and an assertion already used.
	const acceptAssertion = async (
		cookie: RequestCookie,
		connection: SamlConnection,
		profile: SamlProfile
	) => {
		const pending = pendingRequests(cookie);
		if (
			profile.inResponseTo === undefined ||
			!pending.includes(profile.inResponseTo)
		)
			throw new SamlSignInRefused(
				'SAML response does not answer a request from this browser'
			);
		savePending(
			cookie,
			pending.filter((requestId) => requestId !== profile.inResponseTo)
		);
		const fresh = await samlAssertionStore.consumeAssertion({
			expiresAt: profile.assertionExpiresAt + ASSERTION_CLOCK_MARGIN_MS,
			key: new Bun.CryptoHasher('sha256')
				.update(
					JSON.stringify([
						connection.connectionId,
						profile.assertionId
					])
				)
				.digest('hex'),
			now: Date.now()
		});
		if (!fresh)
			throw new SamlSignInRefused('SAML assertion was already used');
	};

	// Read the SP-initiated SLO context stored on the session at the ACS, before it is cleared.
	const readSamlLogout = async (
		userSessionId: UserSessionId | undefined,
		inMemorySession: SessionRecord<UserType>
	) => {
		if (userSessionId === undefined) return undefined;
		const compatibilityLayer = await createSessionCompatibilityLayer({
			authSessionStore,
			userSessionId
		});
		const target = authSessionStore
			? compatibilityLayer.session
			: inMemorySession;

		return target[userSessionId]?.samlLogout;
	};

	return (
		new Elysia()
			.use(sessionStore<UserType>())
			.get(
				authorizeRoute,
				{
					cookie: t.Cookie({
						saml_requests: t.Optional(t.String())
					}),
					params: t.Object({ organizationId: t.String() })
				},
				async ({
					cookie: { saml_requests },
					headers,
					params: { organizationId },
					redirect,
					request,
					status
				}) => {
					const connection =
						await ssoConnectionStore.getConnectionByOrganization(
							organizationId,
							'saml'
						);
					if (
						connection === undefined ||
						connection.type !== 'saml'
					) {
						return status(
							'Not Found',
							'No SAML connection is configured for this organization'
						);
					}

					const url = await startSignIn({
						connection,
						cookie: saml_requests,
						organizationId,
						prefix: REQUEST_PREFIX,
						relayState: refererPath(headers['referer']),
						requestUrl: request.url
					});

					return redirect(url);
				}
			)
			.post(
				acsRoute,
				{
					body: t.Object({
						RelayState: t.Optional(t.String()),
						SAMLResponse: t.String()
					}),
					cookie: t.Cookie({
						saml_requests: t.Optional(t.String()),
						user_session_id: t.Optional(userSessionIdTypebox)
					}),
					params: t.Object({ organizationId: t.String() })
				},
				async ({
					body,
					cookie: { saml_requests, user_session_id },
					params: { organizationId },
					redirect,
					request,
					status,
					store: { session }
				}) => {
					const connection =
						await ssoConnectionStore.getConnectionByOrganization(
							organizationId,
							'saml'
						);
					if (
						connection === undefined ||
						connection.type !== 'saml'
					) {
						return status(
							'Not Found',
							'No SAML connection is configured for this organization'
						);
					}

					try {
						const profile = await samlAdapter.validateAssertion({
							acsUrl: acsUrlFor(request.url, organizationId),
							connection,
							relayState: body.RelayState,
							samlResponse: body.SAMLResponse
						});
						// The person clicked our app inside their IdP. An answer to nothing
						// can be planted in someone else's browser, so set it aside and ask
						// the IdP ourselves: they are signed in there, so it answers at once.
						if (
							profile.inResponseTo === undefined &&
							!pendingRequests(saml_requests).some((requestId) =>
								requestId.startsWith(RESTARTED_PREFIX)
							)
						)
							return redirect(
								await startSignIn({
									connection,
									cookie: saml_requests,
									organizationId,
									prefix: RESTARTED_PREFIX,
									relayState: toSafeLocalPath(
										body.RelayState
									),
									requestUrl: request.url
								})
							);
						await acceptAssertion(
							saml_requests,
							connection,
							profile
						);
						const identity: SsoIdentity = {
							attributes: profile.attributes,
							connection,
							email: profile.email,
							organizationId,
							protocol: 'saml',
							sessionIndex: profile.sessionIndex,
							sub: profile.nameId
						};

						const user = await getSsoUser(identity);
						const userSessionId = await promoteToSession({
							authSessionStore,
							cookie: user_session_id,
							cookieSecure,
							inMemorySession: session,
							samlLogout: {
								connectionId: connection.connectionId,
								nameId: profile.nameId,
								sessionIndex: profile.sessionIndex
							},
							sessionDurationMs,
							signInMethod: 'sso',
							user,
							userAgent: readUserAgent(request)
						});
						await onSsoCallbackSuccess?.({
							identity,
							user,
							userSessionId
						});

						return redirect(toSafeLocalPath(body.RelayState));
					} catch (error) {
						await onSsoCallbackError?.({ error, organizationId });
						if (error instanceof SamlSignInRefused)
							return status(
								'Forbidden',
								'This SAML sign-in has expired or was already used. Start again from the sign-in page.'
							);

						return status(
							'Internal Server Error',
							'SAML sign-in failed'
						);
					}
				}
			)
			.get(
				metadataRoute,
				{ params: t.Object({ organizationId: t.String() }) },
				async ({ params: { organizationId }, request, status }) => {
					const connection =
						await ssoConnectionStore.getConnectionByOrganization(
							organizationId,
							'saml'
						);
					if (
						connection === undefined ||
						connection.type !== 'saml'
					) {
						return status(
							'Not Found',
							'No SAML connection is configured for this organization'
						);
					}

					const metadata =
						await samlAdapter.getServiceProviderMetadata({
							acsUrl: acsUrlFor(request.url, organizationId),
							connection,
							sloUrl: sloUrlFor(request.url, organizationId)
						});

					return new Response(metadata, {
						headers: { 'content-type': 'application/xml' }
					});
				}
			)
			// SP-initiated Single Logout: capture the SLO context, clear the local session, then
			// send a *signed* LogoutRequest (NameID + SessionIndex) to the IdP so it ends its own
			// session and redirects the browser back to `/slo` with a LogoutResponse. Falls back to
			// a plain redirect when the adapter or connection can't do signed SLO.
			.get(
				logoutRoute,
				{
					cookie: t.Cookie({
						user_session_id: t.Optional(userSessionIdTypebox)
					}),
					params: t.Object({ organizationId: t.String() })
				},
				async ({
					cookie: { user_session_id },
					params: { organizationId },
					redirect,
					request,
					store: { session }
				}) => {
					const connection =
						await ssoConnectionStore.getConnectionByOrganization(
							organizationId,
							'saml'
						);
					const idpSloUrl =
						connection?.type === 'saml'
							? connection.config.idpSloUrl
							: undefined;
					const logoutContext = await readSamlLogout(
						user_session_id.value,
						session
					);
					await clearSession({
						authSessionStore,
						cookie: user_session_id,
						inMemorySession: session
					});

					const buildLogoutRequest =
						samlAdapter.createLogoutRequestUrl;
					if (
						connection?.type === 'saml' &&
						idpSloUrl !== undefined &&
						buildLogoutRequest !== undefined &&
						logoutContext !== undefined &&
						logoutContext.connectionId === connection.connectionId
					) {
						const url = await buildLogoutRequest({
							connection,
							nameId: logoutContext.nameId,
							relayState: '/',
							sessionIndex: logoutContext.sessionIndex,
							sloUrl: sloUrlFor(request.url, organizationId)
						});

						return redirect(url);
					}

					return redirect(idpSloUrl ?? '/');
				}
			)
			// The SLO endpoint: handles the IdP's LogoutResponse (completing an SP-initiated
			// logout) and IdP-initiated LogoutRequests (front-channel, via the user's browser).
			.get(
				sloRoute,
				{
					cookie: t.Cookie({
						user_session_id: t.Optional(userSessionIdTypebox)
					}),
					params: t.Object({ organizationId: t.String() }),
					query: t.Object({
						RelayState: t.Optional(t.String()),
						SAMLRequest: t.Optional(t.String()),
						SAMLResponse: t.Optional(t.String()),
						SigAlg: t.Optional(t.String()),
						Signature: t.Optional(t.String())
					})
				},
				async ({
					cookie: { user_session_id },
					params: { organizationId },
					query: {
						RelayState,
						SAMLRequest,
						SAMLResponse,
						SigAlg,
						Signature
					},
					redirect,
					request,
					status,
					store: { session }
				}) => {
					const connection =
						await ssoConnectionStore.getConnectionByOrganization(
							organizationId,
							'saml'
						);
					if (
						connection === undefined ||
						connection.type !== 'saml'
					) {
						return status(
							'Not Found',
							'No SAML connection is configured for this organization'
						);
					}
					const sloUrl = sloUrlFor(request.url, organizationId);
					// The raw, still-encoded query string is what the IdP signed for the
					// HTTP-Redirect binding; the adapter needs it (plus Signature / SigAlg)
					// to verify the signature over the exact octet string.
					const signedQueryString = new URL(
						request.url
					).search.replace(/^\?/, '');

					if (isNonEmptyString(SAMLResponse)) {
						const responseSettled = await settle(
							samlAdapter.validateLogoutResponse?.({
								connection,
								relayState: RelayState,
								samlResponse: SAMLResponse,
								signature: Signature,
								signatureAlgorithm: SigAlg,
								signedQueryString,
								sloUrl
							}) ?? Promise.resolve()
						);
						if (!('error' in responseSettled)) {
							return redirect(toSafeLocalPath(RelayState));
						}
						await onSsoCallbackError?.({
							error: responseSettled.error,
							organizationId
						});

						return status(
							'Internal Server Error',
							'SAML logout failed'
						);
					}

					if (!isNonEmptyString(SAMLRequest)) {
						return status(
							'Bad Request',
							'Missing SAMLRequest or SAMLResponse'
						);
					}
					const validateRequest = samlAdapter.validateLogoutRequest;
					if (validateRequest === undefined) {
						return status(
							'Not Implemented',
							'SAML Single Logout is not configured'
						);
					}

					const requestSettled = await settle(
						validateRequest({
							connection,
							relayState: RelayState,
							samlRequest: SAMLRequest,
							signature: Signature,
							signatureAlgorithm: SigAlg,
							signedQueryString,
							sloUrl
						})
					);
					if ('error' in requestSettled) {
						await onSsoCallbackError?.({
							error: requestSettled.error,
							organizationId
						});

						return status(
							'Bad Request',
							'Invalid SAML LogoutRequest'
						);
					}

					await clearSession({
						authSessionStore,
						cookie: user_session_id,
						inMemorySession: session
					});

					const info = requestSettled.value;
					const buildLogoutResponse =
						samlAdapter.createLogoutResponseUrl;
					if (buildLogoutResponse !== undefined) {
						const url = await buildLogoutResponse({
							connection,
							inResponseTo: info.requestId,
							nameId: info.nameId,
							relayState: info.relayState ?? RelayState,
							sloUrl
						});

						return redirect(url);
					}

					return redirect(
						toSafeLocalPath(info.relayState ?? RelayState)
					);
				}
			)
	);
};
