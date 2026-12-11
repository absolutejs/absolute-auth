import { Elysia, t } from 'elysia';
import { createAccountSession } from '../session/promote';
import { sessionStore } from '../session/state';
import type { AuthSessionStore } from '../session/types';
import { userSessionIdTypebox } from '../typebox';
import { resolveCookieSecure } from '../utils';
import type { StudioTestSessionConfig } from './config';
import {
	STUDIO_TEST_KEY_MIN_LENGTH,
	STUDIO_TEST_REQUEST_TTL_MS,
	STUDIO_TEST_SESSION_KEY_ENV,
	STUDIO_TEST_SIGNATURE_HEADER,
	createNonceLedger,
	signatureMatches
} from './signature';

const DEFAULT_ROUTE = '/auth/__studio/test-session';
const DEFAULT_SESSION_MS = 30 * 60_000;
const TEST_DOMAIN = 'studio-test.invalid';

/** The one identity a role's test account has. Never a real address. */
export const studioTestEmail = (role: string) =>
	`studio-ai+${role.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '')}@${TEST_DOMAIN}`;

/** Whether this process may mount the route: never in production, and only
 *  with a key Studio gave the dev process. */
export const studioTestSessionKey = (
	env: Record<string, string | undefined> = process.env
) => {
	const key = env[STUDIO_TEST_SESSION_KEY_ENV];
	if (env.NODE_ENV === 'production') return null;
	if (!key || key.length < STUDIO_TEST_KEY_MIN_LENGTH) return null;

	return key;
};

type Props<UserType> = StudioTestSessionConfig<UserType> & {
	authSessionStore?: AuthSessionStore<UserType>;
	cookieSecure?: boolean;
	env?: Record<string, string | undefined>;
	now?: () => number;
};

export const studioTestSessionRoutes = <UserType>({
	authSessionStore,
	cookieSecure,
	env,
	now = Date.now,
	provisionTestUser,
	removeTestUsers,
	roles,
	route = DEFAULT_ROUTE,
	sessionDurationMs = DEFAULT_SESSION_MS
}: Props<UserType>) => {
	const key = studioTestSessionKey(env);
	if (!key) return new Elysia();
	const ledger = createNonceLedger();

	return new Elysia().use(sessionStore<UserType>()).post(
		route,
		{
			body: t.Object(
				{
					action: t.Union([
						t.Literal('remove'),
						t.Literal('roles'),
						t.Literal('session')
					]),
					expiresAt: t.Number(),
					nonce: t.String({ maxLength: 64, minLength: 16 }),
					role: t.Optional(t.String({ maxLength: 64 }))
				},
				{ additionalProperties: false }
			),
			cookie: t.Cookie({ user_session_id: t.Optional(userSessionIdTypebox) })
		},
		async ({ body, cookie, request, status, store }) => {
			const current = now();
			if (
				!signatureMatches(
					key,
					body,
					request.headers.get(STUDIO_TEST_SIGNATURE_HEADER)
				)
			)
				return status('Unauthorized', 'Bad signature');
			if (
				body.expiresAt < current ||
				body.expiresAt > current + STUDIO_TEST_REQUEST_TTL_MS
			)
				return status('Unauthorized', 'Request expired');
			if (!ledger.claim(body.nonce, body.expiresAt, current))
				return status('Unauthorized', 'Request already used');

			if (body.action === 'roles')
				return status('OK', {
					roles: roles.map(({ description, name }) => ({
						...(description === undefined ? {} : { description }),
						name
					}))
				});

			if (body.action === 'remove') {
				await removeTestUsers?.({
					emails: roles.map(({ name }) => studioTestEmail(name))
				});

				return status('OK', { removed: removeTestUsers !== undefined });
			}

			const role = body.role ?? roles[0]?.name;
			const definition = roles.find(({ name }) => name === role);
			if (role === undefined || definition === undefined)
				return status('Bad Request', 'Unknown role');
			const email = studioTestEmail(role);
			const name = `Studio AI (${role})`;
			const expiresAt = current + sessionDurationMs;
			if (definition.signIn) {
				await definition.signIn({
					email,
					expiresAt,
					name,
					role,
					setCookie: (cookieName, value) => {
						cookie[cookieName]?.set({
							httpOnly: true,
							maxAge: Math.floor(sessionDurationMs / 1000),
							path: '/',
							sameSite: 'lax',
							secure: resolveCookieSecure(cookieSecure),
							value
						});
					}
				});
			} else {
				const user = await provisionTestUser({ email, name, role });
				await createAccountSession({
					authSessionStore,
					cookie: cookie.user_session_id,
					cookieSecure,
					inMemorySession: store.session,
					sessionDurationMs,
					signInMethod: 'studio_test',
					user
				});
			}

			return status('OK', { email, expiresAt, role });
		}
	);
};
