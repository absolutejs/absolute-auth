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
 * With a relay, a copy whose own address (`selfOrigin`, set by whoever
 * deploys it, never read from a request) isn't the public one puts that
 * address in the `state` of a sign-in that starts there, with an expiry,
 * signed with a secret every copy of the app shares. The public address,
 * finding a state it can verify, sends the return on to that copy with the
 * same query, and the copy finishes as it would anywhere (its token
 * exchange names the same public redirect URI it sent, as providers
 * require).
 *
 * The address signed is always the signing copy's own, so a forwarded
 * code only ever reaches a copy of this app: a request can't choose it
 * (headers only decide whether the copy's own address is signed or not),
 * and the public copy, whose own address is the public one, never signs.
 * A state this app didn't sign, that has expired or been changed, or that
 * names an address `allowOrigin` refuses, is never forwarded. The
 * signature covers the public origin, so a state signed for one app never
 * verifies at another that happens to share a secret.
 *
 * Trust: every copy holding `secret` can sign. Give it only to copies whose
 * code you trust as you trust production (a preview of a fork must not get
 * it), as you would the provider's client secret those copies also hold.
 */
export type SignInRelay = {
	/** Where a sign-in may be sent (whole origins, `https://host`), checked
	 *  by every copy before forwarding: list only addresses this app's own
	 *  copies answer at. Whoever holds `secret` can sign any address, and a
	 *  preview's code holds it, so this check (run by the public copy, which
	 *  runs trusted code) is what bounds where a code can go. */
	allowOrigin: (origin: string) => boolean;
	/** How long a relayed sign-in may take. Default 10 minutes. */
	maxAgeMs?: number;
	/** The app's public origin, where the provider returns. */
	publicOrigin: string;
	/** A secret every copy of the app shares (32+ characters). */
	secret: string;
	/** This copy's own origin, from its deployment (on AbsoluteJS's platform,
	 *  `ABSOLUTE_ORIGIN`); the public origin for the public copy. Never taken
	 *  from a request. */
	selfOrigin: string;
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
		.update(`absolutejs-sign-in-relay:${relay.publicOrigin}:${payload}`)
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

const allowed = (relay: SignInRelay, origin: string) =>
	relay.allowOrigin(origin);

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
	if (normalizedOrigin(relay.selfOrigin) === null)
		throw new Error(
			'signInRelay.selfOrigin must be an origin, like https://preview.example.app'
		);
};
/** Where a browser request was made, as the request says. Only ever
 *  compared with `selfOrigin`, never signed or followed. */
export const browserOrigin = (request: Request) => {
	const url = new URL(request.url);
	const host =
		request.headers.get('x-forwarded-host') ??
		request.headers.get('host') ??
		url.host;
	const protocol =
		request.headers.get('x-forwarded-proto')?.split(',')[0]?.trim() ??
		url.protocol.replace(':', '');

	return normalizedOrigin(`${protocol}://${host}`);
};
/** Where a returning sign-in should finish instead of here: the address
 *  its state names, when this app signed it, it hasn't expired, it isn't
 *  the address this return arrived at (`arrivedAt`) or the public one, and
 *  the app still allows it; null otherwise (the return is handled here, as
 *  before). One copy can answer at several addresses (the live site at its
 *  public domain and its platform alias), so "here" is where the return
 *  came in, not the copy's own address: a header can only choose between
 *  forwarding to the signed address and finishing here, both safe. */
export const relayDestination = (
	relay: SignInRelay | undefined,
	state: string | undefined,
	arrivedAt: string | null,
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
	if (origin === relay.publicOrigin || origin === arrivedAt) return null;

	return allowed(relay, origin) ? origin : null;
};
/** The state for a sign-in: the random state alone, unless this copy isn't
 *  the public one and the sign-in started at its own address; then also
 *  that address, signed, to finish at. */
export const relayState = (
	relay: SignInRelay | undefined,
	state: string,
	startedAt: string | null,
	now = Date.now()
) => {
	if (
		!relay ||
		relay.selfOrigin === relay.publicOrigin ||
		startedAt !== relay.selfOrigin ||
		!allowed(relay, relay.selfOrigin)
	)
		return state;
	const payload = [
		state,
		base64url(relay.selfOrigin),
		String(now + (relay.maxAgeMs ?? DEFAULT_MAX_AGE_MS))
	].join(SEPARATOR);

	return `${payload}${SEPARATOR}${signatureOf(relay, payload)}`;
};
