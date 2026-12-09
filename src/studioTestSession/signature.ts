import { createHmac, randomUUID, timingSafeEqual } from 'node:crypto';

export const STUDIO_TEST_KEY_MIN_LENGTH = 32;
/** A signed request is good for this long, and only once. */
export const STUDIO_TEST_REQUEST_TTL_MS = 60_000;
export const STUDIO_TEST_SESSION_KEY_ENV = 'ABSOLUTE_STUDIO_TEST_SESSION_KEY';
export const STUDIO_TEST_SIGNATURE_HEADER = 'x-absolute-studio-signature';

export type StudioTestAction = 'remove' | 'roles' | 'session';

export type StudioTestRequest = {
	action: StudioTestAction;
	expiresAt: number;
	nonce: string;
	role?: string;
};

const canonical = ({ action, expiresAt, nonce, role }: StudioTestRequest) =>
	[action, nonce, String(expiresAt), role ?? ''].join('\n');

/** Remembers nonces until their request would have expired anyway. */
export const createNonceLedger = () => {
	const seen = new Map<string, number>();

	return {
		/** False when the nonce was already used. */
		claim: (nonce: string, expiresAt: number, now = Date.now()) => {
			for (const [entry, until] of seen) if (until < now) seen.delete(entry);
			if (seen.has(nonce)) return false;
			seen.set(nonce, expiresAt);

			return true;
		}
	};
};
/** What Studio sends: a fresh nonce, a 60-second expiry and the signature. */
export const createStudioTestRequest = (
	key: string,
	input: { action: StudioTestAction; role?: string },
	now = Date.now()
) => {
	const body: StudioTestRequest = {
		action: input.action,
		expiresAt: now + STUDIO_TEST_REQUEST_TTL_MS,
		nonce: randomUUID(),
		...(input.role === undefined ? {} : { role: input.role })
	};

	return { body, signature: signStudioTestRequest(key, body) };
};
export const signatureMatches = (
	key: string,
	request: StudioTestRequest,
	signature: string | null
) => {
	if (!signature || !/^[0-9a-f]{64}$/.test(signature)) return false;
	const expected = Buffer.from(signStudioTestRequest(key, request), 'hex');

	return timingSafeEqual(expected, Buffer.from(signature, 'hex'));
};
export const signStudioTestRequest = (key: string, request: StudioTestRequest) =>
	createHmac('sha256', key).update(canonical(request)).digest('hex');
