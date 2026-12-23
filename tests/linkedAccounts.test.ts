import { expect, test } from 'bun:test';
import { SQL } from 'bun';
import { neonConfig } from '@neondatabase/serverless';
import { generateEncryptionKey } from '../src/crypto';
import { createSecretCipher } from '../src/compliance/cipher';
import {
	createNeonLinkedAccountStore,
	createPostgresLinkedAccountStore,
	LINKED_ACCOUNT_SQL,
	createScopedLinkedResolver,
	reviewLinkedAccount
} from '../src/linkedProviders';
import type {
	LinkedAccountQuery,
	LinkedAccountScope,
	LinkedAccountReview
} from '@absolutejs/linked-providers';
const scope: LinkedAccountScope = {
	bindingId: 'httpStore',
	connectorProvider: 'gmail',
	externalAccountId: 'postgres',
	grantId: 'g',
	ownerRef: 'u',
	purpose: 'background_sync',
	requiredScopes: ['read'],
	tenant: 't'
};
const decision: LinkedAccountReview = {
	actor: 'operator',
	bindings: [
		{
			availableScopes: ['read'],
			connectorProvider: 'gmail',
			createdAt: 1,
			externalAccountId: 'postgres',
			externalAccountType: 'mailbox',
			grantId: 'g',
			id: 'httpStore',
			status: 'active',
			updatedAt: 1
		}
	],
	evidence: 'case-1',
	expected: 0,
	grant: {
		accessTokenCiphertext: 'private-token',
		authProviderKey: 'google',
		createdAt: 1,
		expiresAt: 1,
		grantedScopes: ['read'],
		id: 'g',
		ownerRef: 'u',
		providerFamily: 'google',
		providerSubject: 'postgres',
		status: 'active',
		updatedAt: 1
	},
	key: scope,
	operation: 'adopt'
};
const wire = (value: unknown) => {
	if (typeof value === 'boolean') return value ? 't' : 'f';

	return String(value);
};
const allow = async () => true;
test('old call shapes fail closed', async () => {
	const { createLinkedProviderCredentialResolver } = await import(
		'../src/linkedProviders'
	);
	expect(() =>
		Reflect.apply(createLinkedProviderCredentialResolver, undefined, [{}])
	).toThrow();
});
test.skipIf(!process.env.LINKED_TEST_DATABASE)(
	'offline adoption races and Neon HTTP recovery against PostgreSQL',
	async () => {
		const url = process.env.LINKED_TEST_DATABASE;
		if (!url) throw Error('Missing test URL');
		const db = new SQL(url);
		const old = neonConfig.fetchFunction;
		try {
			await db.unsafe(LINKED_ACCOUNT_SQL).simple();
			const query: LinkedAccountQuery = async (statement, values) =>
				db.unsafe(statement, values);
			neonConfig.fetchFunction = async (
				_url: string,
				init: RequestInit
			) => {
				const { query: statement, params } = JSON.parse(
					String(init.body)
				);
				const rows = await query(statement, params);
				const fields = statement.includes('absolute_linked_commit')
					? [{ dataTypeID: 16, name: 'accepted' }]
					: [
							{ dataTypeID: 20, name: 'revision' },
							{ dataTypeID: 25, name: 'payload' }
						];

				return Response.json({
					fields,
					rows: rows.map((row) =>
						fields.map(({ name }) => wire(row[name]))
					)
				});
			};
			const cipher = createSecretCipher(generateEncryptionKey());
			const postgres = createPostgresLinkedAccountStore({
					cipher,
					query
				}),
				httpStore = createNeonLinkedAccountStore({
					cipher,
					databaseUrl:
						'postgres://offline:fixture@db.example.test/local'
				});
			await expect(
				reviewLinkedAccount(postgres, decision, async () => false)
			).rejects.toThrow();
			expect(await httpStore.read(scope)).toBeNull();
			const adopted = await Promise.allSettled(
				[postgres, httpStore].map((store) =>
					reviewLinkedAccount(store, decision, allow)
				)
			);
			expect(
				adopted.filter((r) => r.status === 'fulfilled')
			).toHaveLength(1);
			expect((await httpStore.read(scope))?.revision).toBe(1);
			expect(
				await postgres.read({ ...scope, tenant: 'other' })
			).toBeNull();
			let calls = 0;
			const resolvers = [postgres, httpStore].map((store) =>
				createScopedLinkedResolver({
					authorize: allow,
					maxLeaseMs: 10000,
					scope,
					store,
					refresh: async (grant) => {
						calls++;
						await Bun.sleep(20);

						return { ...grant, expiresAt: Date.now() + 60000 };
					}
				})
			);
			const work = await Promise.all(
				resolvers.map(async (r) => ({
					c: await r.resolveCredential(scope),
					r
				}))
			);
			const outcomes = await Promise.allSettled(
				work.map(({ r, c }) => {
					if (!c) throw Error('Missing account');

					return r.getAccessToken(c);
				})
			);
			expect(
				outcomes.filter((r) => r.status === 'fulfilled')
			).toHaveLength(1);
			expect(calls).toBe(1);
			expect((await postgres.read(scope))?.revision).toBe(3);
			await reviewLinkedAccount(
				httpStore,
				{ ...decision, expected: 3, operation: 'revoke' },
				allow
			);
			expect((await postgres.read(scope))?.grant.status).toBe('revoked');
			expect(
				JSON.stringify(
					await db`select * from public.absolute_linked_account`
				)
			).not.toContain('private-token');
			expect(
				await db`select * from public.absolute_linked_audit`
			).toHaveLength(4);
		} finally {
			neonConfig.fetchFunction = old;
			await db.close();
		}
	}
);
