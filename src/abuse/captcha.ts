import {
	describeError,
	type AuthHealthMonitor,
	type CaptchaOutcome
} from '../health/monitor';
import type { AbuseContext } from './config';

// CAPTCHA verifier factories for the abuse guard's `verifyCaptcha` hook. Each returns a
// (token, context) => Promise<boolean> that POSTs to the provider's siteverify endpoint with
// your secret + the client token (and remoteip from context.ip). A missing/invalid token
// fails; a network error fails to false (the guard then applies its captchaAction).

const TURNSTILE_URL =
	'https://challenges.cloudflare.com/turnstile/v0/siteverify';
const RECAPTCHA_URL = 'https://www.google.com/recaptcha/api/siteverify';
const HCAPTCHA_URL = 'https://api.hcaptcha.com/siteverify';

const readField = (data: unknown, key: string) => {
	if (typeof data !== 'object' || data === null) return undefined;
	const value: unknown = Reflect.get(data, key);

	return value;
};

const siteverify = async (
	url: string,
	secret: string,
	token: string,
	context: AbuseContext
) => {
	const body = new URLSearchParams({ response: token, secret });
	if (context.ip !== undefined) body.set('remoteip', context.ip);
	const response = await fetch(url, { body, method: 'POST' });
	if (!response.ok)
		throw new Error(`siteverify answered HTTP ${response.status}`);
	const data: unknown = await response.json();

	return data;
};

/* Codes that say the site's own secret or key is wrong: every visitor is
 * refused until someone fixes the configuration. */
const CONFIGURATION_CODES = new Set([
	'invalid-input-secret',
	'missing-input-secret',
	'sitekey-secret-mismatch',
	'invalid-or-already-seen-response-secret'
]);

const configurationFault = (data: unknown) => {
	const codes = readField(data, 'error-codes');

	return (
		Array.isArray(codes) &&
		codes.some((code) => CONFIGURATION_CODES.has(code))
	);
};

type VerifierOptions = {
	secret: string;
	/** Records each verification for `@absolutejs/auth/health`, so a
	 *  provider outage is told apart from bots being turned away. */
	health?: AuthHealthMonitor;
};

const verifier = (
	provider: string,
	url: string,
	{ health, secret }: VerifierOptions,
	accept: (data: unknown) => boolean
) => {
	if (health) health.captchaUsed = true;

	const record = (outcome: CaptchaOutcome, error?: string) =>
		health?.record(`captcha:${provider}`, {
			kind: outcome,
			ok: outcome === 'passed' || outcome === 'rejected',
			...(error && { error })
		});
	const ask = async (token: string, context: AbuseContext) => {
		try {
			return { data: await siteverify(url, secret, token, context) };
		} catch (error) {
			return { error: describeError(error) };
		}
	};

	return async (token: string | undefined, context: AbuseContext) => {
		if (token === undefined || token === '') return false;
		const answer = await ask(token, context);
		if ('error' in answer) {
			record('error', answer.error);

			return false;
		}
		if (configurationFault(answer.data)) {
			record('configuration', `${provider} refused the site's secret`);

			return false;
		}
		const passed = accept(answer.data);
		record(passed ? 'passed' : 'rejected');

		return passed;
	};
};

// hCaptcha.
export const verifyHcaptcha = (options: VerifierOptions) =>
	verifier(
		'hcaptcha',
		HCAPTCHA_URL,
		options,
		(data) => readField(data, 'success') === true
	);

// Google reCAPTCHA. Pass `minScore` (e.g. 0.5) to also enforce the v3 score.
export const verifyRecaptcha = ({
	minScore,
	...options
}: VerifierOptions & { minScore?: number }) =>
	verifier('recaptcha', RECAPTCHA_URL, options, (data) => {
		if (readField(data, 'success') !== true) return false;
		if (minScore === undefined) return true;
		const score = readField(data, 'score');

		return typeof score === 'number' && score >= minScore;
	});

// Cloudflare Turnstile.
export const verifyTurnstile = (options: VerifierOptions) =>
	verifier(
		'turnstile',
		TURNSTILE_URL,
		options,
		(data) => readField(data, 'success') === true
	);
