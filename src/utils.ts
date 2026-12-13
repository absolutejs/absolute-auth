import {
	decodeJWT,
	extractPropFromIdentity,
	isProfileOAuth2Client,
	isValidProviderOption,
	normalizeProviderIdentity,
	OAuth2Client,
	OAuth2TokenResponse,
	ProviderConfig,
	ProviderOption,
	providers
} from 'citra';
import { Cookie } from 'elysia';
import { MILLISECONDS_IN_A_DAY, MILLISECONDS_IN_AN_HOUR } from './constants';
import { AuthHtmxConfig } from './htmx/types';
import { isNonEmptyString, isStatusResponse } from './typeGuards';
import {
	AuthConfig,
	AuthSettings,
	InsantiateUserSessionProps,
	OAuth2ConfigurationOptions,
	ResolvedOAuthAuthorization,
	parseJsonObject,
	SessionRecord,
	UnregisteredSessionRecord,
	UserSessionId
} from './types';

const MILLISECONDS_IN_A_SECOND = 1000;

const readOptionalString = (value: object, property: string) => {
	const candidate: unknown = Reflect.get(value, property);

	return typeof candidate === 'string' ? candidate : undefined;
};

const USER_AGENT_LENGTH = 512;

export const defineAuthConfig = <UserType>(
	configuration: AuthConfig<UserType>
) => configuration;
export const defineAuthHtmxConfig = (htmxConfig: AuthHtmxConfig) => htmxConfig;
export const defineAuthSettings = (settings: AuthSettings) => settings;
export const defineProvidersConfiguration = (
	providersConfiguration: OAuth2ConfigurationOptions
) => providersConfiguration;
export const getStatus = async <UserType>(
	session: SessionRecord<UserType>,
	user_session_id: Cookie<UserSessionId | undefined>
) => {
	if (user_session_id === undefined) {
		return {
			error: {
				code: 'Bad Request',
				message: 'Cookies are missing'
			} as const,
			user: null
		};
	}

	const userSession = validateSession({ session, user_session_id });
	const user = userSession?.user ?? null;

	return {
		error: null,
		user
	};
};
export const instantiateUserSession = async <UserType>({
	authProvider,
	providerConfiguration,
	cookieSecure,
	session,
	user_session_id,
	unregisteredSession,
	tokenResponse,
	providerInstance,
	getUser,
	onNewUser,
	resolvedAuthorization,
	sessionDurationMs = MILLISECONDS_IN_A_DAY,
	unregisteredSessionDurationMs = MILLISECONDS_IN_AN_HOUR,
	request,
	signInMethod,
	persistentCookie
}: InsantiateUserSessionProps<UserType>) => {
	const authorization =
		resolvedAuthorization ??
		(await resolveOAuthAuthorization({
			authProvider,
			providerConfiguration,
			providerInstance,
			tokenResponse
		}));
	const {
		accessToken,
		oauthSubject: resolvedOAuthSubject,
		refreshToken,
		userIdentity
	} = authorization;
	const providerMeta =
		providerConfiguration ??
		(isValidProviderOption(authProvider)
			? providers[authProvider]
			: undefined);
	const extractedSubject = providerMeta
		? extractPropFromIdentity(
				userIdentity,
				providerMeta.subject,
				providerMeta.subjectType
			)
		: Reflect.get(userIdentity, 'sub');
	const oauthSubject =
		resolvedOAuthSubject ??
		(typeof extractedSubject === 'string' ||
		typeof extractedSubject === 'number'
			? extractedSubject
			: undefined);

	const userSession = validateSession({ session, user_session_id });
	const userSessionId = getUserSessionId({
		cookieSecure,
		maxAgeSeconds: persistentCookie
			? Math.floor(sessionDurationMs / MILLISECONDS_IN_A_SECOND)
			: undefined,
		session,
		unregisteredSession,
		user_session_id
	});

	let user = userSession?.user ?? (await getUser(userIdentity));
	const response = user ?? (await onNewUser(userIdentity));

	const isRedirectOrStatus =
		response instanceof Response || isStatusResponse(response);

	if (!isRedirectOrStatus) {
		user = response;

		session[userSessionId] = {
			accessToken,
			authenticatedAt: Date.now(),
			expiresAt: Date.now() + sessionDurationMs,
			oauthSubject,
			refreshToken,
			signInMethod: signInMethod ?? authProvider,
			user,
			userAgent: readUserAgent(request)
		};

		return void 0;
	}

	const existingUnregistered = unregisteredSession[userSessionId];

	if (existingUnregistered) {
		existingUnregistered.accessToken = accessToken;
		existingUnregistered.expiresAt =
			Date.now() + unregisteredSessionDurationMs;
		existingUnregistered.oauthSubject = oauthSubject;
		existingUnregistered.refreshToken = refreshToken;
		existingUnregistered.userIdentity = userIdentity;

		return response;
	}

	unregisteredSession[userSessionId] = {
		accessToken,
		expiresAt: Date.now() + unregisteredSessionDurationMs,
		oauthSubject,
		refreshToken,
		userIdentity
	};

	return response;
};
export const readUserAgent = (request?: Request) =>
	request?.headers.get('user-agent')?.slice(0, USER_AGENT_LENGTH) ||
	undefined;
// Cookie Secure flag resolution. An explicit `cookieSecure` on AuthConfig
// overrides; otherwise we look at NODE_ENV.
// Secure by default. Only the explicit local-dev / test environments opt out
// (so http://localhost round-trips and issue #6 stays fixed); every other case
// — including a production deploy that forgot to set NODE_ENV — gets Secure
// cookies, closing the "session id sent over plaintext HTTP" gap. Consumers can
// still force it either way via `cookieSecure`.
export const resolveCookieSecure = (override?: boolean) =>
	override ??
	(process.env.NODE_ENV !== 'development' && process.env.NODE_ENV !== 'test');
// Agency installations identify a company, while individual installations identify
// a location. This resolves an installation for an already authenticated owner.
export const resolveGoHighLevelConnectorAuthorization = async ({
	providerInstance,
	tokenResponse
}: Pick<
	Parameters<typeof resolveOAuthAuthorization>[0],
	'providerInstance' | 'tokenResponse'
>) => {
	const userType: unknown = Reflect.get(tokenResponse, 'userType');
	if (
		userType !== undefined &&
		userType !== 'Company' &&
		userType !== 'Location'
	) {
		throw new Error('Unknown GoHighLevel installation type');
	}
	const subjectKey = userType === 'Company' ? 'companyId' : 'locationId';
	const subject: unknown = Reflect.get(tokenResponse, subjectKey);
	if (typeof subject !== 'string' || !subject.trim()) {
		throw new Error(`GoHighLevel installation is missing ${subjectKey}`);
	}
	const authorization = await resolveOAuthAuthorization({
		authProvider: 'gohighlevel',
		providerConfiguration: {
			...providers.gohighlevel,
			subject: [subjectKey],
			subjectBySource: { tokenResponse: [subjectKey] }
		},
		providerInstance,
		tokenResponse
	});

	return { ...authorization, userIdentity: { [subjectKey]: subject } };
};
export const resolveOAuthAuthorization = async ({
	authProvider,
	providerConfiguration,
	providerInstance,
	tokenResponse,
	now = Date.now()
}: {
	authProvider: string;
	providerConfiguration?: ProviderConfig;
	providerInstance: OAuth2Client<ProviderOption>;
	tokenResponse: OAuth2TokenResponse;
	now?: number;
}): Promise<ResolvedOAuthAuthorization> => {
	// Custom providers aren't in the citra registry — their config must be
	// supplied by the caller (the callback context carries it).
	const meta =
		providerConfiguration ??
		(isValidProviderOption(authProvider)
			? providers[authProvider]
			: undefined);
	if (!meta) {
		throw new Error(
			`No provider configuration for "${authProvider}" — pass providerConfiguration (custom provider) or resolvedAuthorization`
		);
	}
	let userIdentity;
	let accessToken = tokenResponse.access_token;
	let refreshToken = tokenResponse.refresh_token;
	const withingsBody: unknown = Reflect.get(tokenResponse, 'body');
	const withingsAccessToken =
		authProvider === 'withings' &&
		withingsBody !== null &&
		typeof withingsBody === 'object'
			? readOptionalString(withingsBody, 'access_token')
			: undefined;
	if (!accessToken && withingsAccessToken !== undefined) {
		accessToken = withingsAccessToken;
	}
	if (typeof accessToken !== 'string' || accessToken.length === 0) {
		throw new Error(
			'OAuth authorization response contains no access_token'
		);
	}

	if (tokenResponse.id_token) {
		userIdentity = normalizeProviderIdentity({
			identity: decodeJWT(tokenResponse.id_token),
			providerConfiguration: meta,
			source: 'idToken'
		});
	} else if (meta.subjectBySource?.tokenResponse) {
		// Providers whose connected identity is returned as top-level fields in
		// the token-exchange response (e.g. GoHighLevel's locationId) rather than
		// via a profile endpoint. Read the subject straight from the token
		// response and skip the profile call.
		userIdentity = normalizeProviderIdentity({
			identity: tokenResponse,
			providerConfiguration: meta,
			source: 'tokenResponse'
		});
	} else if (authProvider === 'withings') {
		if (withingsBody === null || typeof withingsBody !== 'object') {
			throw new Error('Withings OAuth response contains no body');
		}
		userIdentity = { userid: Reflect.get(withingsBody, 'userid') };
		accessToken =
			readOptionalString(withingsBody, 'access_token') ?? accessToken;
		refreshToken =
			readOptionalString(withingsBody, 'refresh_token') ?? refreshToken;
	} else {
		if (!isProfileOAuth2Client(providerInstance)) {
			throw new Error(
				`Provider "${authProvider}" returned no identity and has no profile endpoint`
			);
		}
		userIdentity = normalizeProviderIdentity({
			identity: await providerInstance.fetchUserProfile(accessToken),
			providerConfiguration: meta,
			source: 'profile'
		});
	}

	const tokenType: unknown = Reflect.get(tokenResponse, 'token_type');
	const oauthSubject = extractPropFromIdentity(
		userIdentity,
		meta.subject,
		meta.subjectType
	);
	if (typeof oauthSubject !== 'string' && typeof oauthSubject !== 'number') {
		throw new Error(
			`Provider "${authProvider}" returned an invalid OAuth subject`
		);
	}

	return {
		accessToken,
		expiresAt: resolveOAuthTokenExpiresAt(tokenResponse, now),
		oauthSubject,
		refreshToken,
		tokenType: typeof tokenType === 'string' ? tokenType : undefined,
		userIdentity: parseJsonObject(userIdentity)
	};
};
const parseExpiresInSeconds = (expiresIn: unknown) => {
	if (typeof expiresIn === 'number') {
		return expiresIn;
	}

	if (typeof expiresIn === 'string' && expiresIn.trim().length > 0) {
		return Number(expiresIn);
	}

	return Number.NaN;
};

export const resolveOAuthTokenExpiresAt = (
	tokenResponse: OAuth2TokenResponse,
	now = Date.now()
) => {
	const expiresIn: unknown = Reflect.get(tokenResponse, 'expires_in');
	const expiresInSeconds = parseExpiresInSeconds(expiresIn);

	if (!Number.isFinite(expiresInSeconds) || expiresInSeconds <= 0) {
		return undefined;
	}

	return now + expiresInSeconds * MILLISECONDS_IN_A_SECOND;
};

type ValidateSessionProps<
	SessionType extends Record<string, unknown> & { expiresAt: number }
> = {
	user_session_id: Cookie<UserSessionId | undefined>;
	session: Record<UserSessionId, SessionType>;
};

export const validateSession = <
	SessionType extends Record<string, unknown> & { expiresAt: number }
>({
	user_session_id,
	session
}: ValidateSessionProps<SessionType>) => {
	const userSessionId = user_session_id.value;
	if (!userSessionId) {
		return undefined;
	}

	const userSession = session[userSessionId];
	if (!userSession) {
		return undefined;
	}

	const isExpired = userSession.expiresAt < Date.now();
	if (isExpired) {
		delete session[userSessionId];
		// Remove expired server state only. A delayed read must not clear a
		// newer login cookie that another request has already issued.

		return undefined;
	}

	return userSession;
};

type GetUserSessionIdProps<UserType> = {
	cookieSecure?: boolean;
	// Keeps the cookie across browser restarts for this long; omit for a
	// browser-session cookie.
	maxAgeSeconds?: number;
	user_session_id: Cookie<UserSessionId | undefined>;
	session?: SessionRecord<UserType>;
	unregisteredSession?: UnregisteredSessionRecord;
};

const clearExistingSession = <UserType>(
	existingId: UserSessionId,
	session?: SessionRecord<UserType>,
	unregisteredSession?: UnregisteredSessionRecord
) => {
	if (session) delete session[existingId];
	if (unregisteredSession) delete unregisteredSession[existingId];
};

export const getUserSessionId = <UserType>({
	cookieSecure,
	maxAgeSeconds,
	user_session_id,
	session,
	unregisteredSession
}: GetUserSessionIdProps<UserType>) => {
	const existingId = user_session_id?.value;

	if (isNonEmptyString(existingId)) {
		clearExistingSession(existingId, session, unregisteredSession);
	}

	const userSessionId = crypto.randomUUID();

	user_session_id.set({
		httpOnly: true,
		...(maxAgeSeconds === undefined ? {} : { maxAge: maxAgeSeconds }),
		sameSite: 'lax',
		secure: resolveCookieSecure(cookieSecure),
		value: userSessionId
	});

	return userSessionId;
};
