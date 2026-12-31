import { Elysia, t } from 'elysia';
import type { AuditEmitter } from '../audit/config';
import { MILLISECONDS_IN_A_SECOND } from '../constants';
import { verifyJwt } from '../oidc/keys';
import { readBoundedBody } from '../oidc/egressGuard';
import { normalizeProvidersConfiguration } from '../providers/clients';
import { sessionStore } from '../session/state';
import type { AuthSessionStore } from '../session/types';
import { isUserSessionId } from '../typeGuards';
import type {
	OAuth2ConfigurationOptions,
	RouteString,
	SessionData,
	SessionRecord,
	UnregisteredSessionRecord,
	UserSessionId
} from '../types';

/* The app's side of OIDC Back-Channel Logout 1.0. The sign-in service says that someone may
 * no longer be signed in, with a token only it can sign, and their sessions here end. */

const PROVIDER = 'absolutejs';
const DEFAULT_HOST = 'absolutejs.ai';
const LOGOUT_EVENT = 'http://schemas.openid.net/event/backchannel-logout';
const HTTP_BAD_REQUEST = 400;
const MAX_TOKEN_LENGTH = 8_192;
const MAX_DOCUMENT_BYTES = 65_536;
const FETCH_TIMEOUT_MS = 5_000;
/** Keys are kept, and asked for again when a token names one we don't have. */
const KEYS_TTL_MS = 3_600_000;
const KEYS_RETRY_MS = 10_000;
/** Clocks differ a little. */
const CLOCK_SKEW_MS = 60_000;
/** For a sender that leaves out when its token ends. */
const MAX_AGE_MS = 300_000;

type Issuer = { clientId: string; issuer: string };
type Fetch = (
	url: string,
	init: { redirect: 'error'; signal: AbortSignal }
) => Promise<Response>;
type Keys = { fetchedAt: number; keys: JsonWebKey[] };

const isRecord = (value: unknown): value is Record<string, unknown> =>
	typeof value === 'object' && value !== null && !Array.isArray(value);

/** Every AbsoluteJS sign-in this app is set up with. */
export const readLogoutIssuers = (
	configuration: OAuth2ConfigurationOptions
) => {
	const { absolutejs } = normalizeProvidersConfiguration({
		absolutejs: configuration.absolutejs
	});

	return Object.values(absolutejs ?? {}).flatMap(({ credentials }) => {
		const clientId: unknown = Reflect.get(credentials, 'clientId');
		const host: unknown = Reflect.get(credentials, 'baseURL');
		if (typeof clientId !== 'string') return [];
		const issuer: Issuer = {
			clientId,
			issuer: `https://${typeof host === 'string' ? host : DEFAULT_HOST}`
		};

		return [issuer];
	});
};

const readPart = (token: string, index: number) => {
	try {
		const value: unknown = JSON.parse(
			Buffer.from(token.split('.')[index] ?? '', 'base64url').toString()
		);

		return isRecord(value) ? value : undefined;
	} catch {
		return undefined;
	}
};

const isFor = (audience: unknown, clientId: string) =>
	audience === clientId ||
	(Array.isArray(audience) && audience.includes(clientId));

const createKeys = (fetchImpl: Fetch) => {
	const known = new Map<string, Promise<Keys>>();
	const readDocument = async (url: string) => {
		const response = await fetchImpl(url, {
			redirect: 'error',
			signal: AbortSignal.timeout(FETCH_TIMEOUT_MS)
		});
		const bytes = await readBoundedBody(response, MAX_DOCUMENT_BYTES);
		const value: unknown =
			response.ok && bytes !== undefined
				? JSON.parse(new TextDecoder().decode(bytes))
				: undefined;
		if (!isRecord(value)) throw new Error(`${url} has no answer`);

		return value;
	};
	const load = async (issuer: string) => {
		const discovery = await readDocument(
			`${issuer}/.well-known/openid-configuration`
		);
		const address =
			typeof discovery.jwks_uri === 'string'
				? URL.parse(discovery.jwks_uri)
				: null;
		if (discovery.issuer !== issuer || address?.origin !== issuer)
			throw new Error(`${issuer} describes another issuer`);
		const { keys } = await readDocument(address.toString());

		return {
			fetchedAt: Date.now(),
			keys: Array.isArray(keys) ? keys.filter(isRecord) : []
		};
	};
	const ask = (issuer: string) => {
		const asked = load(issuer);
		known.set(issuer, asked);
		// A failure is not kept, so the next notice asks again.
		asked.catch(() => {
			if (known.get(issuer) === asked) known.delete(issuer);
		});

		return asked;
	};

	/** The key a token names. */
	return async (issuer: string, kid: string) => {
		const find = ({ keys }: Keys) =>
			keys.find((key) => Reflect.get(key, 'kid') === kid);
		const before = await (known.get(issuer) ?? ask(issuer));
		const age = Date.now() - before.fetchedAt;
		const key = age < KEYS_TTL_MS ? find(before) : undefined;
		// Anyone can name a key that doesn't exist, so the question is not passed on
		// every time.
		if (key !== undefined || age < KEYS_RETRY_MS) return key;

		return find(await ask(issuer));
	};
};

const isCurrent = ({ exp, iat }: Record<string, unknown>) => {
	const now = Date.now();
	if (typeof iat !== 'number') return false;
	const issuedAt = iat * MILLISECONDS_IN_A_SECOND;
	const endsAt =
		typeof exp === 'number'
			? exp * MILLISECONDS_IN_A_SECOND
			: issuedAt + MAX_AGE_MS;

	return issuedAt <= now + CLOCK_SKEW_MS && endsAt > now - CLOCK_SKEW_MS;
};

/** Who a notice is about, or nothing when it is not one we should act on. */
const createReader = (issuers: Issuer[], fetchImpl: Fetch) => {
	const findKey = createKeys(fetchImpl);

	return async (token: string) => {
		const claimed = readPart(token, 1);
		const { alg, kid } = readPart(token, 0) ?? {};
		const from = issuers.find(
			({ clientId, issuer }) =>
				claimed?.iss === issuer && isFor(claimed.aud, clientId)
		);
		if (from === undefined || alg !== 'ES256' || typeof kid !== 'string')
			return undefined;
		const key = await findKey(from.issuer, kid);
		const payload =
			key === undefined
				? undefined
				: (await verifyJwt(token, key))?.payload;
		// An ID token is signed with the same key and handed to browsers. The event is
		// what sets a notice apart, and a nonce is what an ID token may have.
		if (
			payload === undefined ||
			'nonce' in payload ||
			!isRecord(payload.events) ||
			!isRecord(payload.events[LOGOUT_EVENT]) ||
			typeof payload.sub !== 'string' ||
			!isCurrent(payload)
		)
			return undefined;

		return payload.sub;
	};
};

type Found<UserType> = { id: UserSessionId; session: SessionData<UserType> };

const cameFrom = <UserType>(
	{ oauthSubject, signInMethod }: SessionData<UserType>,
	subject: string
) =>
	oauthSubject === subject &&
	(signInMethod === undefined || signInMethod === PROVIDER);

const inMemory = <UserType>(
	session: SessionRecord<UserType>,
	unregisteredSession: UnregisteredSessionRecord
): Pick<
	AuthSessionStore<UserType>,
	| 'getSession'
	| 'getUnregisteredSession'
	| 'listSessionIds'
	| 'listUnregisteredSessionIds'
	| 'removeSession'
	| 'removeUnregisteredSession'
> => ({
	getSession: async (id) => session[id],
	getUnregisteredSession: async (id) => unregisteredSession[id],
	listSessionIds: async () => Object.keys(session).filter(isUserSessionId),
	listUnregisteredSessionIds: async () =>
		Object.keys(unregisteredSession).filter(isUserSessionId),
	removeSession: async (id) => {
		delete session[id];
	},
	removeUnregisteredSession: async (id) => {
		delete unregisteredSession[id];
	}
});

type Sessions<UserType> = ReturnType<typeof inMemory<UserType>> &
	Pick<
		AuthSessionStore<UserType>,
		'listSubjectSessions' | 'removeSubjectUnregisteredSessions'
	>;

const findSessions = async <UserType>(
	store: Sessions<UserType>,
	subject: string
) => {
	if (store.listSubjectSessions !== undefined)
		return store.listSubjectSessions(subject);
	if (store.listSessionIds === undefined)
		throw new Error(
			'The session store cannot list sessions, so nobody can be signed out by their provider'
		);
	const all = await Promise.all(
		(await store.listSessionIds()).map(async (id) => {
			const session = await store.getSession(id);
			if (session === undefined) return [];
			const found: Found<UserType> = { id, session };

			return [found];
		})
	);

	return all.flat();
};

/** Someone part way through signing up, or asked for a second step, is not let in after. */
const endUnfinished = async <UserType>(
	store: Sessions<UserType>,
	subject: string
) => {
	if (store.removeSubjectUnregisteredSessions !== undefined) {
		await store.removeSubjectUnregisteredSessions(subject);

		return;
	}
	const ids = (await store.listUnregisteredSessionIds?.()) ?? [];
	await Promise.all(
		ids.map(async (id) => {
			const unfinished = await store.getUnregisteredSession(id);
			if (unfinished?.oauthSubject === subject)
				await store.removeUnregisteredSession(id);
		})
	);
};

type BackchannelLogoutProps<UserType> = {
	authSessionStore?: AuthSessionStore<UserType>;
	backchannelLogoutRoute?: RouteString;
	emit?: AuditEmitter;
	fetchImpl?: Fetch;
	getUserId?: (user: UserType) => string;
	issuers: Issuer[];
};

export const backchannelLogout = <UserType>({
	authSessionStore,
	backchannelLogoutRoute = '/oauth2/backchannel-logout',
	emit,
	fetchImpl = (url, init) => fetch(url, init),
	getUserId,
	issuers
}: BackchannelLogoutProps<UserType>) => {
	const read = createReader(issuers, fetchImpl);

	return new Elysia().use(sessionStore<UserType>()).post(
		backchannelLogoutRoute,
		{
			body: t.Object({
				logout_token: t.String({ maxLength: MAX_TOKEN_LENGTH })
			})
		},
		async ({
			body,
			set,
			status,
			store: { session, unregisteredSession }
		}) => {
			set.headers['cache-control'] = 'no-store';
			const refuse = (error: string) =>
				status(HTTP_BAD_REQUEST, { error });
			const subject = await read(body.logout_token).catch(
				(error: unknown) => {
					console.error(
						'[auth] a sign-out notice could not be checked',
						error
					);

					return undefined;
				}
			);
			if (subject === undefined) return refuse('invalid_request');
			try {
				const store: Sessions<UserType> =
					authSessionStore ?? inMemory(session, unregisteredSession);
				await endUnfinished(store, subject);
				const ended = (await findSessions(store, subject)).filter(
					(found) => cameFrom(found.session, subject)
				);
				await Promise.all(
					ended.map(({ id }) => store.removeSession(id))
				);
				await Promise.all(
					ended.map((found) =>
						emit?.({
							at: Date.now(),
							metadata: {
								authProvider: PROVIDER,
								endedBy: 'provider'
							},
							type: 'logout',
							userId: getUserId?.(found.session.user)
						})
					)
				);

				return { signedOut: true as const };
			} catch (error) {
				console.error('[auth] a sign-out notice failed', error);

				return refuse('logout_failed');
			}
		}
	);
};
