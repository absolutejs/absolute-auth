import { lookup as dnsLookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { checkServerIdentity, type PeerCertificate } from 'node:tls';

// Outbound fetches to URLs a client chose (Client ID Metadata Documents, client
// jwks_uri) must never reach this server's own network. The guard resolves the
// host once, refuses any non-public address, then connects to that exact
// address while verifying TLS against the original hostname, so a DNS answer
// cannot change between the check and the connection.

export type EgressLookup = (
	hostname: string
) => Promise<{ address: string; family: number }[]>;

export type EgressFetch = (
	input: string | URL,
	init?: RequestInit
) => Promise<Response>;

const IPV4_OCTETS = 4;
const IPV6_HEXTETS = 8;
const OCTET_MAX = 255;
const HEXTET_MAX = 0xffff;
const BITS_PER_OCTET = 8;
const BITS_PER_HEXTET = 16;
const MAPPED_IPV4_HEXTET = 5;
const MAPPED_IPV4_MARKER = 0xffff;

// [network as a 32-bit number, prefix length]
const BLOCKED_IPV4: readonly (readonly [number, number])[] = [
	[0x00000000, 8], // "this" network
	[0x0a000000, 8], // private
	[0x64400000, 10], // carrier-grade NAT
	[0x7f000000, 8], // loopback
	[0xa9fe0000, 16], // link-local, including cloud metadata
	[0xac100000, 12], // private
	[0xc0000000, 24], // IETF protocol assignments
	[0xc0000200, 24], // documentation
	[0xc0586300, 24], // 6to4 relay anycast
	[0xc0a80000, 16], // private
	[0xc6120000, 15], // benchmarking
	[0xc6336400, 24], // documentation
	[0xcb007100, 24], // documentation
	[0xe0000000, 4], // multicast
	[0xf0000000, 4] // reserved and broadcast
];

const parseIpv4 = (address: string) => {
	const parts = address.split('.');
	if (parts.length !== IPV4_OCTETS) return undefined;
	let value = 0;
	for (const part of parts) {
		if (!/^\d{1,3}$/.test(part)) return undefined;
		const octet = Number(part);
		if (octet > OCTET_MAX) return undefined;
		value = value * (OCTET_MAX + 1) + octet;
	}

	return value;
};

const ipv4InBlock = (value: number, network: number, prefix: number) => {
	const size = 2 ** (IPV4_OCTETS * BITS_PER_OCTET - prefix);

	return Math.floor(value / size) === Math.floor(network / size);
};

const isPublicIpv4 = (address: string) => {
	const value = parseIpv4(address);
	if (value === undefined) return false;

	return !BLOCKED_IPV4.some(([network, prefix]) =>
		ipv4InBlock(value, network, prefix)
	);
};

const expandIpv6 = (address: string) => {
	const zoneless = address.split('%')[0] ?? '';
	const lastColon = zoneless.lastIndexOf(':');
	const tail = zoneless.slice(lastColon + 1);
	const embeddedIpv4 = tail.includes('.') ? parseIpv4(tail) : undefined;
	if (tail.includes('.') && embeddedIpv4 === undefined) return undefined;
	const head =
		embeddedIpv4 === undefined
			? zoneless
			: `${zoneless.slice(0, lastColon + 1)}${Math.floor(embeddedIpv4 / (HEXTET_MAX + 1)).toString(BITS_PER_HEXTET)}:${(embeddedIpv4 % (HEXTET_MAX + 1)).toString(BITS_PER_HEXTET)}`;
	const halves = head.split('::');
	if (halves.length > 2) return undefined;
	const left = halves[0] ? halves[0].split(':') : [];
	const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
	const missing = IPV6_HEXTETS - left.length - right.length;
	if (halves.length === 1 ? missing !== 0 : missing < 1) return undefined;
	const hextets = [
		...left,
		...Array.from({ length: halves.length === 2 ? missing : 0 }, () => '0'),
		...right
	].map((part) =>
		/^[0-9a-f]{1,4}$/i.test(part) ? parseInt(part, BITS_PER_HEXTET) : NaN
	);

	return hextets.some(Number.isNaN) ? undefined : hextets;
};

const isPublicIpv6 = (address: string) => {
	const hextets = expandIpv6(address);
	if (hextets === undefined) return false;
	const [first = 0, second = 0] = hextets;
	const mapped =
		hextets.slice(0, MAPPED_IPV4_HEXTET).every((part) => part === 0) &&
		hextets[MAPPED_IPV4_HEXTET] === MAPPED_IPV4_MARKER;
	if (mapped) {
		const high = hextets[MAPPED_IPV4_HEXTET + 1] ?? 0;
		const low = hextets[MAPPED_IPV4_HEXTET + 2] ?? 0;

		return isPublicIpv4(
			[
				high >> BITS_PER_OCTET,
				high & OCTET_MAX,
				low >> BITS_PER_OCTET,
				low & OCTET_MAX
			].join('.')
		);
	}
	// Only global unicast (2000::/3) is reachable on the public internet; NAT64,
	// unique-local, link-local, multicast and loopback all fall outside it.
	if (first < 0x2000 || first > 0x3fff) return false;
	if (first === 0x2001 && second === 0x0db8) return false; // documentation
	if (first === 0x2001 && second < 0x0200) return false; // Teredo, benchmarking, ORCHID
	if (first === 0x2002) return false; // 6to4 wraps an arbitrary IPv4 address

	return true;
};

/** True only for addresses routable on the public internet. */
export const isPublicIpAddress = (address: string) => {
	const version = isIP(address);
	if (version === IPV4_OCTETS) return isPublicIpv4(address);
	if (version === 6) return isPublicIpv6(address);

	return false;
};

const defaultLookup: EgressLookup = (hostname) =>
	dnsLookup(hostname, { all: true, verbatim: true });

/** A fetch that only reaches public HTTPS hosts, pins the connection to the
 *  address it checked, refuses redirects and enforces a timeout. */
export const createEgressGuardedFetch =
	({
		lookup = defaultLookup,
		timeoutMs = 5000
	}: { lookup?: EgressLookup; timeoutMs?: number } = {}) =>
	async (input: string | URL, init?: RequestInit) => {
		const url = new URL(input);
		if (url.protocol !== 'https:' || url.username || url.password)
			throw new Error('egress guard: only plain https URLs are allowed');
		const hostname = url.hostname.replace(/^\[|\]$/g, '');
		const literal = isIP(hostname) !== 0;
		const addresses = literal
			? [{ address: hostname, family: isIP(hostname) }]
			: await lookup(hostname);
		const [target] = addresses;
		if (
			target === undefined ||
			!addresses.every(({ address }) => isPublicIpAddress(address))
		)
			throw new Error(
				'egress guard: host does not resolve to a public address'
			);
		const pinned = new URL(url);
		pinned.hostname =
			target.family === 6 ? `[${target.address}]` : target.address;
		const headers = new Headers(init?.headers);
		headers.set('host', url.host);

		return fetch(pinned, {
			...init,
			headers,
			redirect: 'error',
			signal: init?.signal ?? AbortSignal.timeout(timeoutMs),
			tls: literal
				? undefined
				: {
						serverName: hostname,
						checkServerIdentity: (
							_host: string,
							cert: PeerCertificate
						) => checkServerIdentity(hostname, cert)
					}
		});
	};

// Errors the stream once more than `maxBytes` have passed through, which also
// cancels the upstream body instead of buffering the rest of it.
const byteLimit = (maxBytes: number) => {
	let total = 0;

	return new TransformStream<Uint8Array, Uint8Array>({
		transform: (chunk, controller) => {
			total += chunk.byteLength;
			if (total > maxBytes)
				controller.error(new Error('egress guard: body too large'));
			else controller.enqueue(chunk);
		}
	});
};

/** Read at most `maxBytes` of a body; undefined when it is larger. */
export const readBoundedBody = async (response: Response, maxBytes: number) => {
	const declared = Number(response.headers.get('content-length') ?? '0');
	if (declared > maxBytes) {
		await response.body?.cancel();

		return undefined;
	}
	if (response.body === null) return new Uint8Array();
	const limited = response.body.pipeThrough(byteLimit(maxBytes));

	return new Response(limited)
		.arrayBuffer()
		.then((buffer) => new Uint8Array(buffer))
		.catch(() => undefined);
};
