import { describe, expect, test } from 'bun:test';
import { PGlite } from '@electric-sql/pglite';
import { drizzle } from 'drizzle-orm/pglite';
import { createInMemorySsoConnectionStore } from '../src/sso/inMemorySsoConnectionStore';
import { createPostgresSsoConnectionStore } from '../src/sso/postgresSsoConnectionStore';
import type { OidcConnection, SamlConnection } from '../src/sso/types';

const oidcConnection = (
	overrides: Partial<OidcConnection> = {}
): OidcConnection => ({
	config: {
		clientId: 'client-1',
		clientSecret: 'secret-1',
		issuer: 'https://idp.example.com',
		redirectUri: 'https://app.example.com/sso/oidc/org-1/callback',
		scopes: ['openid', 'email', 'profile']
	},
	connectionId: 'conn-oidc-1',
	createdAt: 1000,
	enabled: true,
	organizationId: 'org-1',
	type: 'oidc',
	updatedAt: 1000,
	...overrides
});

const samlConnection = (
	overrides: Partial<SamlConnection> = {}
): SamlConnection => ({
	config: {
		idpEntityId: 'urn:idp',
		idpSsoUrl: 'https://idp.example.com/sso',
		idpX509Cert: 'CERT'
	},
	connectionId: 'conn-saml-1',
	createdAt: 2000,
	enabled: true,
	organizationId: 'org-1',
	type: 'saml',
	updatedAt: 2000,
	...overrides
});

describe('in-memory SSO connection store', () => {
	test('saves and retrieves a connection by id', async () => {
		const store = createInMemorySsoConnectionStore();

		await store.saveConnection(oidcConnection());
		const found = await store.getConnection('conn-oidc-1');

		expect(found?.type).toBe('oidc');
		expect(found?.config).toEqual({
			clientId: 'client-1',
			clientSecret: 'secret-1',
			issuer: 'https://idp.example.com',
			redirectUri: 'https://app.example.com/sso/oidc/org-1/callback',
			scopes: ['openid', 'email', 'profile']
		});
	});

	test('resolves the enabled connection for an organization, narrowed by type', async () => {
		const store = createInMemorySsoConnectionStore();

		await store.saveConnection(oidcConnection());
		await store.saveConnection(samlConnection());

		const anyConnection = await store.getConnectionByOrganization('org-1');
		const samlOnly = await store.getConnectionByOrganization(
			'org-1',
			'saml'
		);

		expect(anyConnection).toBeDefined();
		expect(samlOnly?.connectionId).toBe('conn-saml-1');
	});

	test('does not resolve a disabled connection for sign-in', async () => {
		const store = createInMemorySsoConnectionStore();

		await store.saveConnection(oidcConnection({ enabled: false }));

		expect(
			await store.getConnectionByOrganization('org-1', 'oidc')
		).toBeUndefined();
		// ...but it is still listed for admin management.
		expect(await store.listConnectionsByOrganization('org-1')).toHaveLength(
			1
		);
	});

	test('lists an organization newest-first', async () => {
		const store = createInMemorySsoConnectionStore();

		await store.saveConnection(oidcConnection({ updatedAt: 1000 }));
		await store.saveConnection(samlConnection({ updatedAt: 3000 }));

		const listed = await store.listConnectionsByOrganization('org-1');

		expect(listed.map((connection) => connection.connectionId)).toEqual([
			'conn-saml-1',
			'conn-oidc-1'
		]);
	});

	test('clones scopes so external mutation does not leak in', async () => {
		const store = createInMemorySsoConnectionStore();
		const connection = oidcConnection();

		await store.saveConnection(connection);
		connection.config.scopes.push('offline_access');
		const found = await store.getConnection('conn-oidc-1');

		expect(found?.config).toBeDefined();
		expect(found?.type === 'oidc' ? found.config.scopes : []).toEqual([
			'openid',
			'email',
			'profile'
		]);
	});

	test('deletes a connection', async () => {
		const store = createInMemorySsoConnectionStore();

		await store.saveConnection(oidcConnection());
		await store.deleteConnection('conn-oidc-1');

		expect(await store.getConnection('conn-oidc-1')).toBeUndefined();
	});
});

describe('listing SAML connections for certificate checks', () => {
	test('in memory: enabled SAML connections across organizations only', async () => {
		const store = createInMemorySsoConnectionStore();
		await store.saveConnection(oidcConnection());
		await store.saveConnection(samlConnection());
		await store.saveConnection(
			samlConnection({
				connectionId: 'conn-saml-2',
				organizationId: 'org-2'
			})
		);
		await store.saveConnection(
			samlConnection({ connectionId: 'conn-saml-off', enabled: false })
		);

		const listed = (await store.listSamlConnections?.()) ?? [];

		expect(
			listed.map((connection) => connection.connectionId).sort()
		).toEqual(['conn-saml-1', 'conn-saml-2']);
	});

	test('postgres: the same, read straight from the table', async () => {
		const client = new PGlite();
		try {
			await client.exec(`CREATE TABLE auth_sso_connections (
				config jsonb NOT NULL,
				connection_id varchar(255) PRIMARY KEY,
				created_at_ms bigint NOT NULL,
				enabled boolean NOT NULL DEFAULT true,
				organization_id varchar(255) NOT NULL,
				type varchar(16) NOT NULL,
				updated_at_ms bigint NOT NULL
			)`);
			const store = createPostgresSsoConnectionStore(drizzle({ client }));
			await store.saveConnection(oidcConnection());
			await store.saveConnection(samlConnection());
			await store.saveConnection(
				samlConnection({
					connectionId: 'conn-saml-off',
					enabled: false
				})
			);

			const listed = (await store.listSamlConnections?.()) ?? [];

			expect(listed).toEqual([samlConnection()]);
		} finally {
			await client.close();
		}
	});
});
