import { createHmac, timingSafeEqual } from 'node:crypto';

/**
 * Signing in on an address the provider doesn't know.
 *
 * A provider (Google, Microsoft, GitHub...) returns only to redirect URIs
 * registered in advance, so an app's sign-in always comes back to its public
 * address. A copy of the app on another address (a preview of a change at
 * a new address each time, an alias of the live site) starts a sign-in
 * whose cookies are on its own address, and the return to the public one
 * found none: "Cookies are missing", and nobody could sign in there.
 *
 * With a relay configured, a sign-in that starts on an allowed address puts
 * that address in its `state`, with an expiry, signed with a secret every
 * copy of the app shares. The public address, finding no sign-in of its
 * own, sends a return whose state it can verify on to that address with
 * the same query; the copy there finishes as it would anywhere (its token
 * exchange names the same public redirect URI it sent, as providers
 * require). Only a state this app signed is ever forwarded, and only to an
 * address the app allows: the public address can't be used to send a
 * sign-in code anywhere else.
 */
export type SignInRelay = {
	/** Other addresses a sign-in may start on and finish at (whole origins,
	 *  `https://host`), such as previews: `(origin) => /^https:\/\/[0-9a-f-]{36}\.example\.app$/.test(origin)`. */
	allowOrigin: (origin: string) => boolean;
	/** How long a relayed sign-in may take. Default 10 minutes. */
	maxAgeMs?: number;
	/** The app's public origin, where the provider returns. */
	publicOrigin: string;
	/** A secret every copy of the app shares (32+ characters). */
	secret: string;
};

const DEFAULT_MAX_AGE_MS = 10 * 60_000;
const MIN_SECRET_LENGTH = 32;
const SEPARATOR = '.';

const base64url = (text: string) =>
	Buffer.from(text, 'utf8').toString('base64url');
const fromBase64url = (text: string) => {
	try {
		return Buffer.from(text, 'base64url').toString('utf8');
	} catch {
		return null;
	}
};

const signatureOf = (relay: SignInRelay, payload: string) =>
	createHmac('sha256', relay.secret)
		.update(`absolutejs-sign-in-relay:${payload}`)
		.digest('base64url');

const sameSignature = (left: string, right: string) => {
	const leftBytes = Buffer.from(left);
	const rightBytes = Buffer.from(right);

	return (
		leftBytes.length === rightBytes.length &&
		timingSafeEqual(leftBytes, rightBytes)
	);
};

const normalizedOrigin = (origin: string) => {
	try {
		const url = new URL(origin);

		return url.origin === origin ? origin : null;
	} catch {
		return null;
	}
};

/** Refuses a relay that couldn't be safe, at setup rather than at sign-in. */
export const assertSignInRelay = (relay: SignInRelay) => {
	if (relay.secret.length < MIN_SECRET_LENGTH)
		throw new Error(
			`signInRelay.secret must be at least ${MIN_SECRET_LENGTH} characters`
		);
	if (normalizedOrigin(relay.publicOrigin) === null)
		throw new Error(
			'signInRelay.publicOrigin must be an origin, like https://app.example.com'
		);
};
/** Where a browser request was made, as the browser saw it. */
export const browserOrigin = (request: Request) => {
	const host =
		request.headers.get('x-forwarded-host') ?? request.headers.get('host');
	if (!host) return null;
	const protocol =
		request.headers.get('x-forwarded-proto')?.split(',')[0]?.trim() ??
		new URL(request.url).protocol.replace(':', '');

	return normalizedOrigin(`${protocol}://${host}`);
};
/** Where a returning sign-in should finish: the address its state names,
 *  when this app signed it, it hasn't expired and the app still allows it;
 *  null otherwise (the return is handled here, as before). */
export const relayDestination = (
	relay: SignInRelay | undefined,
	state: string | undefined,
	now = Date.now()
) => {
	if (!relay || !state) return null;
	const parts = state.split(SEPARATOR);
	if (parts.length !== 4) return null;
	const [random, encodedOrigin, expiresAt, signature] = parts;
	if (!random || !encodedOrigin || !expiresAt || !signature) return null;
	const payload = [random, encodedOrigin, expiresAt].join(SEPARATOR);
	if (!sameSignature(signature, signatureOf(relay, payload))) return null;
	if (!/^\d+$/.test(expiresAt) || Number(expiresAt) < now) return null;
	const origin = fromBase64url(encodedOrigin);
	if (origin === null || normalizedOrigin(origin) === null) return null;
	if (origin === relay.publicOrigin || !relay.allowOrigin(origin))
		return null;

	return origin;
};
/** The state for a sign-in starting at `origin`: the random state alone at
 *  the public address or one not allowed, else signed with where to finish. */
export const relayState = (
	relay: SignInRelay | undefined,
	state: string,
	origin: string | null,
	now = Date.now()
) => {
	if (
		!relay ||
		origin === null ||
		origin === relay.publicOrigin ||
		!relay.allowOrigin(origin)
	)
		return state;
	const payload = [
		state,
		base64url(origin),
		String(now + (relay.maxAgeMs ?? DEFAULT_MAX_AGE_MS))
	].join(SEPARATOR);

	return `${payload}${SEPARATOR}${signatureOf(relay, payload)}`;
};
