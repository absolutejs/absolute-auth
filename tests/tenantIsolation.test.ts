import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { PGlite } from '@electric-sql/pglite';
import { eq, sql } from 'drizzle-orm';
import { drizzle } from 'drizzle-orm/pglite';
import { getTableConfig, pgTable, text } from 'drizzle-orm/pg-core';
import {
	createPostgresCredentialStore,
	credentialsTable
} from '../src/credentials/postgresCredentialStore';
import { blockMigrations, runMigrations } from '../src/migrations';
import { createPostgresAuthSessionStore } from '../src/session/neonStore';
import { createTenantDatabase, TENANT_SETTING } from '../src/tenants/database';
import { checkTenantIsolation } from '../src/tenants/isolation';
import { sharedBlockTables } from '../src/tenants/migrations';
import { tablesToSharedSql } from '../src/tenants/schema';

const tables = Object.values(sharedBlockTables).flat();
const names = tables.map((table) => getTableConfig(table).name);

const migrationClient = (client: PGlite) => ({
	query: async (query: string, values: readonly unknown[] = []) => {
		if (values.length > 0) return client.query(query, [...values]);
		const results = await client.exec(query);

		return { rows: results.at(-1)?.rows ?? [] };
	}
});
const migrate = (
	client: PGlite,
	options: Partial<Parameters<typeof runMigrations>[0]>
) =>
	runMigrations({
		client: migrationClient(client),
		log: () => undefined,
		...options
	});

describe('a shared database', () => {
	const client = new PGlite();
	const db = drizzle({ client });
	const credential = (passwordHash: string) => ({
		createdAt: 1,
		email: 'same@example.com',
		emailVerified: true,
		passwordHash,
		status: 'active' as const,
		updatedAt: 1
	});

	beforeAll(async () => {
		await migrate(client, { tenancy: 'shared' });
		await client.exec(
			'create role app nologin; grant usage on schema public to app; grant select, insert, update, delete on all tables in schema public to app; set role app;'
		);
		await Promise.all(
			['a', 'b'].map((tenant) =>
				createPostgresCredentialStore(
					createTenantDatabase(db, tenant)
				).saveCredential(credential(tenant))
			)
		);
	}, 60_000);
	afterAll(() => client.close());

	test('every table leads its keys with the tenant and enforces the policy', async () => {
		const { rows: keys } = await client.query<{
			first: string;
			name: string;
		}>(
			`select c.relname as name, a.attname as first from pg_index i join pg_class c on c.oid = i.indrelid join pg_attribute a on a.attrelid = c.oid and a.attnum = i.indkey[0] where (i.indisunique or i.indisprimary) and c.relname like 'auth\\_%' and c.relname <> 'auth_migrations'`
		);
		expect(keys.filter(({ first }) => first !== 'tenant_id')).toEqual([]);
		expect([...new Set(keys.map(({ name }) => name))].sort()).toEqual(
			[...names].sort()
		);
		expect(await checkTenantIsolation(db)).toEqual({
			isolated: true,
			problems: []
		});
	});

	test('Postgres alone keeps tenants apart when a query forgets to', async () => {
		const read = (tenant: string) =>
			db.transaction(async (transaction) => {
				await transaction.execute(
					sql`select set_config(${TENANT_SETTING}, ${tenant}, true)`
				);
				const rows = await transaction.select().from(credentialsTable);
				await transaction
					.update(credentialsTable)
					.set({ updated_at_ms: 2 });

				return rows.map((row) => row.password_hash);
			});
		expect(await read('a')).toEqual(['a']);
		expect(await read('b')).toEqual(['b']);
		expect(await read('c')).toEqual([]);
		// No tenant set, and the setting left empty by an earlier transaction.
		expect(await db.select().from(credentialsTable)).toEqual([]);
		await expect(
			client.exec(
				`begin; select set_config('${TENANT_SETTING}', 'a', true); insert into auth_roles (tenant_id, slug, organization_id, permissions, created_at_ms, updated_at_ms) values ('b', 'x', '', '{}', 1, 1); commit;`
			)
		).rejects.toThrow('row-level security');
		await client.exec('rollback');
		await expect(
			createPostgresCredentialStore(db).saveCredential({
				...credential('x'),
				email: 'nobody@example.com'
			})
		).rejects.toThrow();
	});

	test('a transaction keeps its tenant, and rolls back as one', async () => {
		const mine = createTenantDatabase(db, 'a');
		await expect(
			mine.transaction(async (transaction) => {
				await transaction
					.update(credentialsTable)
					.set({ password_hash: 'changed' });
				const rows = await transaction.select().from(credentialsTable);
				expect(rows.map((row) => row.password_hash)).toEqual([
					'changed'
				]);
				throw new Error('undo');
			})
		).rejects.toThrow('undo');
		const all = await Promise.all(
			['a', 'b'].map((tenant) =>
				createPostgresCredentialStore(
					createTenantDatabase(db, tenant)
				).getCredentialByEmail('same@example.com')
			)
		);
		expect(all.map((row) => row?.passwordHash)).toEqual(['a', 'b']);
	});

	test('anything it cannot limit is refused', () => {
		const mine = createTenantDatabase(db, 'a');
		const other = pgTable('other', { id: text('id') });
		const same = eq(credentialsTable.email, credentialsTable.email);
		const refused: (() => unknown)[] = [
			() => mine.execute(sql`select 1`),
			() => mine.$client,
			() => mine.query,
			() => mine.$count(credentialsTable),
			() => mine.refreshMaterializedView,
			() => mine.select().from(sql`auth_credentials`),
			() => mine.select().from(credentialsTable).fullJoin(other, same),
			() => mine.select().from(credentialsTable).rightJoin(other, same),
			() =>
				mine
					.select()
					.from(credentialsTable)
					.union(db.select().from(credentialsTable)),
			() => mine.update(credentialsTable).set({ email: 'x' }).from(other),
			() =>
				mine
					.insert(credentialsTable)
					.select(db.select().from(credentialsTable)),
			() => mine.$with('x').as(db.select().from(credentialsTable)),
			() => mine.select().from(credentialsTable).prepare('x')
		];
		for (const attempt of refused)
			expect(attempt).toThrow('A tenant database cannot run');
		for (const id of ['', 'a b', "a'", 'a'.repeat(65)])
			expect(() => createTenantDatabase(db, id)).toThrow('tenant id');
	});

	test('one sweep by a maintenance role clears every tenant', async () => {
		const sessions = (tenant?: string) =>
			createPostgresAuthSessionStore(
				tenant === undefined ? db : createTenantDatabase(db, tenant),
				(user) => user
			);
		const id = '11111111-1111-4111-8111-111111111111';
		await Promise.all(
			['a', 'b'].map((tenant) =>
				sessions(tenant).setSession(id, { expiresAt: 1, user: {} })
			)
		);
		// The role that serves sign-ins sees no rows without a tenant.
		expect(await sessions().deleteExpired?.()).toBe(0);
		await client.exec('reset role');
		expect(await sessions().deleteExpired?.()).toBe(2);
		const { rows } = await client.query<{ indexdef: string }>(
			`select indexdef from pg_indexes where indexname = 'auth_sessions_expires_at_idx'`
		);
		expect(rows[0]?.indexdef).toContain('(expires_at_ms)');
		expect((await checkTenantIsolation(db)).problems).toEqual([
			'The role postgres ignores row-level security'
		]);
		await client.exec(
			'alter table auth_roles no force row level security; set role app'
		);
		expect((await checkTenantIsolation(db)).problems).toEqual([
			'auth_roles is not kept to one tenant'
		]);
	});
});

test('every single-tenant table has a shared form, except linked providers', () => {
	const single = Object.entries(blockMigrations)
		.filter(([block]) => block !== 'linkedProviders')
		.flatMap(([, { migrations }]) =>
			migrations.flatMap((migration) =>
				[
					...migration.sql.matchAll(
						/CREATE TABLE IF NOT EXISTS "([^"]+)"/gu
					)
				].map((match) => match[1])
			)
		);
	expect([...names].sort()).toEqual([...new Set(single)].sort());
});

test('single and shared tables never mix in one database', async () => {
	const client = new PGlite();
	await migrate(client, { blocks: ['roles'] });
	await expect(
		migrate(client, { blocks: ['roles'], tenancy: 'shared' })
	).rejects.toThrow('separate database');
	await expect(
		migrate(new PGlite(), {
			blocks: ['linkedProviders'],
			tenancy: 'shared'
		})
	).rejects.toThrow('cannot be shared');
	await client.close();
}, 60_000);

// A released database already ran `0001_init`, so a change to a table must also reach
// it: add a migration to `sharedBlockMigrations`, then update this snapshot.
test('the shared tables match what 0001_init released', () => {
	expect(tablesToSharedSql(tables)).toMatchSnapshot();
});
