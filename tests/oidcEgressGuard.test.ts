import { afterAll, describe, expect, test } from 'bun:test';
import { verifyClientAssertion } from '../src/oidc/clientAuth';
import {
	createEgressGuardedFetch,
	isPublicIpAddress,
	readBoundedBody
} from '../src/oidc/egressGuard';
import { generateSigningKey, signJwt } from '../src/oidc/keys';

describe('isPublicIpAddress', () => {
	test('accepts public unicast addresses', () => {
		for (const address of [
			'8.8.8.8',
			'1.1.1.1',
			'93.184.216.34',
			'2606:4700:4700::1111',
			'2a00:1450:4001:80b::200e',
			'::ffff:8.8.8.8'
		])
			expect(isPublicIpAddress(address)).toBe(true);
	});

	test('refuses private, loopback, link-local, reserved and wrapped addresses', () => {
		for (const address of [
			'0.0.0.0',
			'10.0.0.1',
			'100.64.0.1',
			'127.0.0.1',
			'169.254.169.254',
			'172.16.0.1',
			'172.31.255.255',
			'192.0.0.8',
			'192.0.2.1',
			'192.168.1.1',
			'198.18.0.1',
			'198.51.100.1',
			'203.0.113.1',
			'224.0.0.1',
			'255.255.255.255',
			'::',
			'::1',
			'::ffff:127.0.0.1',
			'::ffff:7f00:1',
			'::ffff:169.254.169.254',
			'64:ff9b::a9fe:a9fe',
			'fc00::1',
			'fd12:3456::1',
			'fe80::1',
			'fe80::1%eth0',
			'ff02::1',
			'2001:db8::1',
			'2001::1',
			'2002:7f00:1::1',
			'not-an-ip',
			'999.1.1.1'
		])
			expect(isPublicIpAddress(address)).toBe(false);
	});
});

describe('createEgressGuardedFetch', () => {
	const unreachable = async () => {
		throw new Error('lookup must not run');
	};

	test('refuses non-https URLs and embedded credentials', async () => {
		const guarded = createEgressGuardedFetch({ lookup: unreachable });
		await expect(guarded('http://example.com/x')).rejects.toThrow();
		await expect(
			guarded('https://user:pw@example.com/x')
		).rejects.toThrow();
	});

	test('refuses private literals and hosts with any private address', async () => {
		await expect(
			createEgressGuardedFetch({ lookup: unreachable })(
				'https://169.254.169.254/latest/meta-data'
			)
		).rejects.toThrow('public address');
		await expect(
			createEgressGuardedFetch({ lookup: unreachable })('https://[::1]/x')
		).rejects.toThrow('public address');
		const rebinding = createEgressGuardedFetch({
			lookup: async () => [
				{ address: '93.184.216.34', family: 4 },
				{ address: '10.0.0.5', family: 4 }
			]
		});
		await expect(rebinding('https://mixed.example/x')).rejects.toThrow(
			'public address'
		);
		const empty = createEgressGuardedFetch({ lookup: async () => [] });
		await expect(empty('https://nothing.example/x')).rejects.toThrow(
			'public address'
		);
	});
});

describe('readBoundedBody', () => {
	const streamOf = (chunks: number[]) =>
		new Response(
			new ReadableStream({
				start(controller) {
					for (const size of chunks)
						controller.enqueue(new Uint8Array(size));
					controller.close();
				}
			})
		);

	test('returns bodies within the limit', async () => {
		expect(
			(await readBoundedBody(streamOf([10, 20]), 30))?.byteLength
		).toBe(30);
	});

	test('stops reading an undeclared body past the limit', async () => {
		expect(await readBoundedBody(streamOf([20, 20]), 30)).toBeUndefined();
	});

	test('rejects a declared length past the limit without reading', async () => {
		expect(
			await readBoundedBody(
				new Response('x', { headers: { 'content-length': '100' } }),
				30
			)
		).toBeUndefined();
	});
});

describe('client jwks_uri', () => {
	let hits = 0;
	const server = Bun.serve({
		port: 0,
		fetch: () => {
			hits += 1;

			return Response.json({ keys: [] });
		}
	});
	afterAll(() => server.stop(true));

	test('is never fetched from a loopback host', async () => {
		const clientId = 'internal-jwks-client';
		const key = await generateSigningKey();
		const assertion = await signJwt(
			{
				aud: 'https://idp.example/oauth2/token',
				exp: Math.floor(Date.now() / 1000) + 60,
				iat: Math.floor(Date.now() / 1000),
				iss: clientId,
				jti: crypto.randomUUID(),
				sub: clientId
			},
			key
		);
		const internalUris = [
			`http://127.0.0.1:${server.port}/jwks`,
			`https://127.0.0.1:${server.port}/jwks`,
			`https://localhost:${server.port}/jwks`
		];
		const verified = await Promise.all(
			internalUris.map((jwksUri) =>
				verifyClientAssertion({
					assertion,
					expectedAudience: 'https://idp.example/oauth2/token',
					resolveClient: async () => ({
						clientId,
						grantTypes: ['client_credentials'],
						jwksUri,
						name: 'Internal',
						redirectUris: [],
						scopes: []
					})
				})
			)
		);
		expect(verified.filter((client) => client !== undefined)).toEqual([]);
		expect(hits).toBe(0);
	});
});
