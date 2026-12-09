import { describe, expect, test } from 'bun:test';
import {
	createClientIdMetadataResolver,
	isClientIdMetadataUrl,
	validateClientIdMetadataDocument
} from '../src/oidc/clientIdMetadata';

const clientId = 'https://agent.example/oauth-client.json';
const document = {
	client_id: clientId,
	client_name: 'Example Agent',
	redirect_uris: ['https://agent.example/callback'],
	scope: 'agent.read agent.write',
	token_endpoint_auth_method: 'none' as const
};

describe('OAuth Client ID Metadata Documents', () => {
	test('requires exact URL identity and secure redirect URIs', () => {
		expect(validateClientIdMetadataDocument(document, clientId)).toEqual(
			[]
		);
		expect(
			validateClientIdMetadataDocument(
				{
					...document,
					client_id: 'https://impostor.example/client.json'
				},
				clientId
			)
		).toContain('client_id does not match the metadata document URL');
	});

	test('resolves and caches a bounded no-redirect document', async () => {
		let calls = 0;
		const resolve = createClientIdMetadataResolver({
			fetch: async (_input, init) => {
				calls += 1;
				expect(init?.redirect).toBe('error');

				return new Response(JSON.stringify(document));
			}
		});
		expect((await resolve(clientId))?.clientId).toBe(clientId);
		expect((await resolve(clientId))?.scopes).toEqual([
			'agent.read',
			'agent.write'
		]);
		expect(calls).toBe(1);
	});

	test('rejects oversized metadata', async () => {
		const resolve = createClientIdMetadataResolver({
			fetch: async () =>
				new Response(JSON.stringify(document), {
					headers: { 'content-length': '6000' }
				})
		});
		expect(await resolve(clientId)).toBeUndefined();
	});
});

describe('Client ID Metadata Document hardening', () => {
	test('only resolves canonical https client_id URLs with a path', async () => {
		let calls = 0;
		const resolve = createClientIdMetadataResolver({
			fetch: async () => {
				calls += 1;

				return new Response(JSON.stringify(document));
			}
		});
		const ids = [
			'http://agent.example/oauth-client.json',
			'https://agent.example',
			'https://agent.example/',
			'https://agent.example/a/../oauth-client.json',
			'https://agent.example/./oauth-client.json',
			'https://agent.example/oauth-client.json#x',
			'https://agent.example/oauth-client.json#',
			'https://user:pw@agent.example/oauth-client.json',
			'https://AGENT.example/oauth-client.json',
			'not a url'
		];
		const results = await Promise.all(ids.map((id) => resolve(id)));
		expect(results.filter((client) => client !== undefined)).toEqual([]);
		expect(calls).toBe(0);
		expect(isClientIdMetadataUrl(clientId)).toBe(true);
	});

	test('treats fetch failures and non-JSON as an unknown client', async () => {
		const throwing = createClientIdMetadataResolver({
			fetch: async () => {
				throw new Error('connect ECONNREFUSED');
			}
		});
		expect(await throwing(clientId)).toBeUndefined();
		const garbage = createClientIdMetadataResolver({
			fetch: async () => new Response('<html>')
		});
		expect(await garbage(clientId)).toBeUndefined();
	});

	test('rejects an oversized body that declares no length', async () => {
		const padded = JSON.stringify({
			...document,
			client_name: 'x'.repeat(6000)
		});
		const resolve = createClientIdMetadataResolver({
			fetch: async () =>
				new Response(
					new ReadableStream({
						start(controller) {
							controller.enqueue(
								new TextEncoder().encode(padded)
							);
							controller.close();
						}
					})
				)
		});
		expect(await resolve(clientId)).toBeUndefined();
	});

	test('bounds the cache by evicting the oldest entry', async () => {
		const fetched: string[] = [];
		const resolve = createClientIdMetadataResolver({
			maxCacheEntries: 2,
			fetch: async (input) => {
				const id = String(input);
				fetched.push(id);

				return new Response(
					JSON.stringify({ ...document, client_id: id })
				);
			}
		});
		const first = 'https://agent.example/a.json';
		const second = 'https://agent.example/b.json';
		const third = 'https://agent.example/c.json';
		await resolve(first);
		await resolve(second);
		await resolve(third);
		await resolve(third);
		await resolve(first);
		expect(fetched).toEqual([first, second, third, first]);
	});

	test('refuses private hosts by default, without a supplied fetch', async () => {
		const resolve = createClientIdMetadataResolver();
		expect(
			await resolve(
				'https://169.254.169.254/latest/meta-data/client.json'
			)
		).toBeUndefined();
		expect(await resolve('https://127.0.0.1/client.json')).toBeUndefined();
	});
});
