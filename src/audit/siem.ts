import { MILLISECONDS_IN_A_SECOND } from '../constants';
import type { AuditEvent, AuditSink } from './types';

// SIEM log streaming — the parity piece to WorkOS "Log Streams": forward every audit event
// to one or more SIEM / log endpoints. Built-in formats for Datadog and Splunk HEC, plus a
// generic JSON POST for anything else (S3-via-proxy, an HTTP collector, …).
//
// `createSiemLogStream` is best-effort: one try per event, isolated per endpoint so a slow or
// broken sink can't block the others or the auth flow. Wire it as the audit `auditStore` (or
// via `onAuditEvent` alongside a durable store). To lose nothing, keep the events yourself and
// hand them to `sendSiemBatch`, which says whether they were accepted.

export type SiemFormat = 'datadog' | 'generic' | 'splunk';

export type SiemEndpoint = {
	format?: SiemFormat;
	headers?: Record<string, string>;
	token?: string;
	url: string;
};

/** The part of `fetch` this uses. Pass `createEgressGuardedFetch()` when someone else chose
 *  the address, so it cannot reach your own network. */
export type SiemFetch = (
	url: string,
	init: {
		body: string;
		headers: Record<string, string>;
		method: string;
		signal: AbortSignal;
	}
) => Promise<Response>;

/** An audit event, or one of your own beside them, such as a test. */
export type SiemEvent = Omit<AuditEvent, 'type'> & { type: string };

/** Whether an endpoint took the events. `status` is absent when it gave no answer. */
export type SiemDelivery =
	| { error: string; ok: false; status?: number }
	| { ok: true; status: number };

export type SiemDeliveryOptions = { fetch?: SiemFetch; timeoutMs?: number };

const SOURCE = 'absolutejs-auth';
const DEFAULT_TIMEOUT_SECONDS = 5;
const DEFAULT_TIMEOUT_MS = DEFAULT_TIMEOUT_SECONDS * MILLISECONDS_IN_A_SECOND;

const AUTHORIZATION: Record<
	SiemFormat,
	(token: string) => Record<string, string>
> = {
	datadog: (token) => ({ 'DD-API-KEY': token }),
	generic: (token) => ({ authorization: `Bearer ${token}` }),
	splunk: (token) => ({ authorization: `Splunk ${token}` })
};

const ENTRY: Record<SiemFormat, (event: SiemEvent) => object> = {
	datadog: (event) => ({
		...event,
		ddsource: SOURCE,
		message: event.type,
		service: SOURCE,
		timestamp: event.at
	}),
	generic: (event) => event,
	splunk: (event) => ({
		event,
		sourcetype: SOURCE,
		time: event.at / MILLISECONDS_IN_A_SECOND
	})
};

const batchOf = (format: SiemFormat, events: readonly SiemEvent[]) => {
	const entries = events.map((event) => JSON.stringify(ENTRY[format](event)));

	// Splunk takes several events as objects one after the other, not as an array.
	return format === 'splunk' ? entries.join('\n') : `[${entries.join(',')}]`;
};

const post = async (
	endpoint: SiemEndpoint,
	body: string,
	{ fetch: send = fetch, timeoutMs = DEFAULT_TIMEOUT_MS }: SiemDeliveryOptions
) => {
	const { format = 'generic', headers, token, url } = endpoint;
	try {
		const response = await send(url, {
			body,
			headers: {
				'content-type': 'application/json',
				...headers,
				...(token === undefined ? {} : AUTHORIZATION[format](token))
			},
			method: 'POST',
			signal: AbortSignal.timeout(timeoutMs)
		});
		// Unread, an answer would hold its connection open.
		await response.body?.cancel();
		const { status } = response;
		const delivery: SiemDelivery = response.ok
			? { ok: true, status }
			: { error: `Answered ${status}`, ok: false, status };

		return delivery;
	} catch (error) {
		const unanswered: SiemDelivery = {
			error: error instanceof Error ? error.message : String(error),
			ok: false
		};

		return unanswered;
	}
};

export const createSiemLogStream = ({
	endpoints,
	onDeliveryError,
	...options
}: SiemDeliveryOptions & {
	endpoints: SiemEndpoint[];
	/** Told about every event an endpoint refused or did not answer for. */
	onDeliveryError?: (failure: {
		endpoint: SiemEndpoint;
		error: string;
		event: AuditEvent;
		status?: number;
	}) => void;
}): AuditSink => ({
	append: async (event) => {
		await Promise.all(
			endpoints.map(async (endpoint) => {
				const { format = 'generic' } = endpoint;
				const delivery = await post(
					endpoint,
					JSON.stringify(ENTRY[format](event)),
					options
				);
				if (delivery.ok) return;
				const { error, status } = delivery;
				onDeliveryError?.({ endpoint, error, event, status });
			})
		);
	}
});
/** Send events in one request. Never throws: the answer says whether they were accepted, so
 *  the caller can keep them and try again. Every event keeps its `id`, which lets a receiver
 *  drop one it already has. Datadog takes at most 1,000 at a time. */
export const sendSiemBatch = (
	endpoint: SiemEndpoint,
	events: readonly SiemEvent[],
	options: SiemDeliveryOptions = {}
) => post(endpoint, batchOf(endpoint.format ?? 'generic', events), options);
