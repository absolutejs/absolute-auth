// Framework-agnostic client SDK over the auth endpoints. Thin fetch wrappers with
// configurable routes, a uniform `{ data, error }` return, and same-origin cookies on by
// default — the primitive the React hooks (`./react`) and future Vue/Solid composables wrap.
// HTMX is the special case (declarative server fragments via `./htmx`); for every other UI
// framework the natural primitive is this client + your framework's reactivity.

import type {
	PublicKeyCredentialCreationOptionsJSON,
	PublicKeyCredentialRequestOptionsJSON
} from '@simplewebauthn/browser';
import { getAuthClientRuntimeTransport } from './runtimeTransport';
import type { IdentitySummary } from '../identities/routes';
import type { PasskeySummary } from '../webauthn/routes';

export type SessionSummary = {
	authenticatedAt?: number;
	current: boolean;
	device?: { browser?: string; os?: string };
	expiresAt: number;
	id: string;
	signInMethod?: string;
};
export type { IdentitySummary, PasskeySummary };

export type AuthClientError = {
	body: unknown;
	message: string;
	status: number;
};

export type AuthClientResult<T> =
	| { data: null; error: AuthClientError }
	| { data: T; error: null };

// Each entry is the URL the consumer's auth() mounted that flow at. Defaults match the
// package defaults; override to match your own custom routes.
export type AuthClientRoutes = {
	emailVerify?: string;
	emailVerifyRequest?: string;
	login?: string;
	magicLinkRequest?: string;
	magicLinkVerify?: string;
	mfaChallenge?: string;
	mfaManagement?: string;
	mfaSetup?: string;
	mfaVerifySetup?: string;
	passkeyAuthenticateOptions?: string;
	passkeyAuthenticateVerify?: string;
	passkeyList?: string;
	passkeyRegisterOptions?: string;
	passkeyRegisterVerify?: string;
	passkeyRemove?: string;
	passwordReset?: string;
	passwordResetRequest?: string;
	register?: string;
	identities?: string;
	linkIdentity?: string;
	sessions?: string;
	signout?: string;
	status?: string;
};

const DEFAULT_ROUTES: Required<AuthClientRoutes> = {
	emailVerify: '/auth/verify-email',
	emailVerifyRequest: '/auth/verify-email/request',
	identities: '/auth/identities',
	linkIdentity: '/oauth2/:provider/authorization',
	login: '/auth/login',
	magicLinkRequest: '/auth/passwordless/magic-link',
	magicLinkVerify: '/auth/passwordless/magic-link/verify',
	mfaChallenge: '/auth/mfa/totp/challenge',
	mfaManagement: '/auth/mfa',
	mfaSetup: '/auth/mfa/totp/setup',
	mfaVerifySetup: '/auth/mfa/totp/verify',
	passkeyAuthenticateOptions: '/auth/webauthn/authenticate/options',
	passkeyAuthenticateVerify: '/auth/webauthn/authenticate/verify',
	passkeyList: '/auth/webauthn/credentials',
	passkeyRegisterOptions: '/auth/webauthn/register/options',
	passkeyRegisterVerify: '/auth/webauthn/register/verify',
	passkeyRemove: '/auth/webauthn/credentials',
	passwordReset: '/auth/reset-password',
	passwordResetRequest: '/auth/reset-password/request',
	register: '/auth/register',
	sessions: '/auth/sessions',
	signout: '/oauth2/signout',
	status: '/oauth2/status'
};

export type AuthClientConfig = {
	baseUrl?: string;
	credentials?: RequestCredentials;
	fetch?: AuthClientFetch;
	routes?: AuthClientRoutes;
	transport?: AuthClientTransport;
};

export type AuthClientFetch = (
	input: RequestInfo | URL,
	init?: RequestInit
) => Promise<Response>;

export type AuthClientTransport = {
	fetch?: AuthClientFetch;
	signInEmail?: (body: { email: string; password: string }) => Promise<{
		passwordCompromised?: boolean;
		status: 'authenticated' | 'mfa_required';
	}>;
	signOut?: () => Promise<null>;
	signUpEmail?: (body: {
		email: string;
		password: string;
		[extra: string]: unknown;
	}) => Promise<
		{ status: 'authenticated' } | { status: 'verification_required' }
	>;
	status?: () => Promise<{
		impersonator?: unknown;
		user: unknown | null;
	}>;
};

const succeed = <T>(data: T): AuthClientResult<T> => ({
	data,
	error: null
});

const fail = (error: AuthClientError): AuthClientResult<never> => ({
	data: null,
	error
});

const errorFor = (response: Response, body: unknown): AuthClientError => ({
	body,
	message:
		typeof body === 'string'
			? body
			: (readMessage(body) ?? response.statusText),
	status: response.status
});

export const createAuthClient = ({
	baseUrl = '',
	credentials = 'same-origin',
	fetch: fetchImpl = fetch,
	routes,
	transport: configuredTransport
}: AuthClientConfig = {}) => {
	const transport = configuredTransport ?? getAuthClientRuntimeTransport();
	const resolvedFetch = transport?.fetch ?? fetchImpl;
	const signInEmail = transport?.signInEmail;
	const signOut = transport?.signOut;
	const signUpEmail = transport?.signUpEmail;
	const transportStatus = transport?.status;
	const resolvedRoutes: Required<AuthClientRoutes> = {
		...DEFAULT_ROUTES,
		...routes
	};

	const request = async <T>(path: string, init: RequestInit) => {
		try {
			const response = await resolvedFetch(`${baseUrl}${path}`, {
				credentials,
				...init
			});
			const text = await response.text();
			if (!response.ok) return fail(errorFor(response, safeJson(text)));

			const data: T = JSON.parse(text === '' ? 'null' : text);

			return succeed(data);
		} catch (caught) {
			const message =
				caught instanceof Error ? caught.message : 'network';

			return fail({ body: null, message, status: 0 });
		}
	};
	const runTransport = async <T>(operation: () => Promise<T>) => {
		try {
			return succeed(await operation());
		} catch (caught) {
			const message =
				caught instanceof Error ? caught.message : 'authentication';

			return fail({ body: null, message, status: 0 });
		}
	};

	const post = <T>(path: string, body?: unknown, method = 'POST') =>
		request<T>(path, {
			body: body === undefined ? undefined : JSON.stringify(body),
			headers:
				body === undefined
					? undefined
					: { 'content-type': 'application/json' },
			method
		});

	const get = <T>(path: string) => request<T>(path, { method: 'GET' });

	const del = <T>(path: string) => request<T>(path, { method: 'DELETE' });

	// The server wraps lists in an object; callers get the array.
	const unwrap = async <K extends string, T>(
		pending: Promise<AuthClientResult<Record<K, T[]>>>,
		key: K
	) => {
		const result = await pending;

		return result.error ? fail(result.error) : succeed(result.data[key]);
	};

	return {
		emailVerification: {
			request: (body: { email: string }) =>
				post<{ ok: true }>(resolvedRoutes.emailVerifyRequest, body),
			verify: (body: { token: string }) =>
				post<{ ok: true }>(resolvedRoutes.emailVerify, body)
		},
		identities: {
			// Where to send the browser to link another sign-in method while signed in.
			// The callback returns to the page the link was followed from.
			linkUrl: (provider: string) =>
				`${baseUrl}${resolvedRoutes.linkIdentity.replace(':provider', encodeURIComponent(provider))}?client=login&intent=link_identity`,
			list: () =>
				unwrap(
					get<{ identities: IdentitySummary[] }>(
						resolvedRoutes.identities
					),
					'identities'
				),
			remove: (identityId: string) =>
				del<{ removed: string }>(
					`${resolvedRoutes.identities}/${encodeURIComponent(identityId)}`
				)
		},
		mfa: {
			challenge: (body: { code: string }) =>
				post<{ status: 'authenticated' }>(
					resolvedRoutes.mfaChallenge,
					body
				),
			disable: () =>
				del<{ status: 'disabled' }>(resolvedRoutes.mfaManagement),
			replaceBackupCodes: () =>
				post<{ backupCodes: string[] }>(
					`${resolvedRoutes.mfaManagement}/backup-codes`
				),
			setup: () =>
				post<{ secret: string; uri: string }>(resolvedRoutes.mfaSetup),
			status: () =>
				get<import('../mfa/management').MfaStatus>(
					resolvedRoutes.mfaManagement
				),
			verifySetup: (body: { code: string }) =>
				post<{ backupCodes: string[] }>(
					resolvedRoutes.mfaVerifySetup,
					body
				)
		},
		passkeys: {
			authenticateOptions: () =>
				post<PublicKeyCredentialRequestOptionsJSON>(
					resolvedRoutes.passkeyAuthenticateOptions
				),
			authenticateVerify: (response: unknown) =>
				post<{ status: 'authenticated' }>(
					resolvedRoutes.passkeyAuthenticateVerify,
					response
				),
			list: () =>
				unwrap(
					get<{ credentials: PasskeySummary[] }>(
						resolvedRoutes.passkeyList
					),
					'credentials'
				),
			registerOptions: () =>
				post<PublicKeyCredentialCreationOptionsJSON>(
					resolvedRoutes.passkeyRegisterOptions
				),
			// `name` is optional; without it the server names the passkey after its
			// provider ("iCloud Keychain").
			registerVerify: (response: unknown, name?: string) =>
				post<{ credentialId: string; verified: true }>(
					resolvedRoutes.passkeyRegisterVerify,
					name && response && typeof response === 'object'
						? { ...response, name }
						: response
				),
			remove: (credentialId: string) =>
				del<{ removed: string }>(
					`${resolvedRoutes.passkeyRemove}/${encodeURIComponent(credentialId)}`
				),
			rename: (credentialId: string, name: string) =>
				post<PasskeySummary>(
					`${resolvedRoutes.passkeyList}/${encodeURIComponent(credentialId)}`,
					{ name },
					'PATCH'
				)
		},
		passwordless: {
			requestMagicLink: (body: { email: string }) =>
				post<{ ok: true }>(resolvedRoutes.magicLinkRequest, body),
			verifyMagicLink: (body: { token: string }) =>
				post<{ status: 'authenticated' | 'mfa_required' }>(
					resolvedRoutes.magicLinkVerify,
					body
				)
		},
		passwordReset: {
			confirm: (body: { password: string; token: string }) =>
				post<{ ok: true }>(resolvedRoutes.passwordReset, body),
			request: (body: { email: string }) =>
				post<{ ok: true }>(resolvedRoutes.passwordResetRequest, body)
		},
		sessions: {
			list: () =>
				unwrap(
					get<{ sessions: SessionSummary[] }>(
						resolvedRoutes.sessions
					),
					'sessions'
				),
			revoke: (sessionId: string) =>
				del<{ revoked: string }>(
					`${resolvedRoutes.sessions}/${encodeURIComponent(sessionId)}`
				)
		},
		signIn: {
			email: (body: { email: string; password: string }) =>
				signInEmail
					? runTransport(() => signInEmail(body))
					: post<{
							passwordCompromised?: boolean;
							status: 'authenticated' | 'mfa_required';
						}>(resolvedRoutes.login, body)
		},
		signUp: {
			email: (body: {
				email: string;
				password: string;
				[extra: string]: unknown;
			}) =>
				signUpEmail
					? runTransport(() => signUpEmail(body))
					: post<
							| { status: 'authenticated' }
							| { status: 'verification_required' }
						>(resolvedRoutes.register, body)
		},
		signOut: () =>
			signOut
				? runTransport(() => signOut())
				: del<null>(resolvedRoutes.signout),
		status: () =>
			transportStatus
				? runTransport(() => transportStatus())
				: get<{ impersonator?: unknown; user: unknown | null }>(
						resolvedRoutes.status
					)
	};
};

const safeJson = (text: string) => {
	try {
		return JSON.parse(text);
	} catch {
		return text;
	}
};

const readMessage = (body: unknown) => {
	if (typeof body !== 'object' || body === null) return undefined;
	const message: unknown = Reflect.get(body, 'message');

	return typeof message === 'string' ? message : undefined;
};

export type AuthClient = ReturnType<typeof createAuthClient>;
