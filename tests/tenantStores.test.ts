import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { PGlite } from '@electric-sql/pglite';
import { sql } from 'drizzle-orm';
import { drizzle } from 'drizzle-orm/pglite';
import { credentialsTable } from '../src/credentials/postgresCredentialStore';
import { rolesTable } from '../src/roles/postgresRoleStore';
import { runMigrations } from '../src/migrations';
import { createTenantDatabase } from '../src/tenants/database';
import { sharedBlockTables } from '../src/tenants/migrations';
import { getTableConfig } from 'drizzle-orm/pg-core';
import { type Call, storeScripts } from './tenantStoreScripts';

const SETUP_MS = 60_000;

const tables = Object.values(sharedBlockTables)
	.flat()
	.map((table) => getTableConfig(table).name);

const migrationClient = (client: PGlite) => ({
	query: async (text: string, values: readonly unknown[] = []) => {
		if (values.length > 0) return client.query(text, [...values]);
		const results = await client.exec(text);

		return { rows: results.at(-1)?.rows ?? [] };
	}
});

const open = async (tenancy: 'shared' | 'single') => {
	const client = new PGlite();
	await runMigrations({
		client: migrationClient(client),
		tenancy,
		log: () => undefined
	});

	return { client, db: drizzle({ client }) };
};

/** One after another: a later step reads what an earlier one wrote. */
const inOrder = <Item, Result>(
	items: Item[],
	step: (item: Item) => Promise<Result>
) =>
	items.reduce(async (previous, item) => {
		const results = await previous;
		results.push(await step(item));

		return results;
	}, Promise.resolve<Result[]>([]));

const run = async (pending: object, calls: Call[]) => {
	const store: object = await pending;

	return inOrder(calls, async ([method, ...args]) => {
		const member = Reflect.get(store, method);
		if (typeof member !== 'function')
			throw new Error(`No method ${method}`);
		const answer: unknown = await member.apply(store, args);

		return [method, method === 'getSmsChallengeStore' ? 'store' : answer];
	});
};

/** Clock readings a store takes itself differ between runs, and most lists promise no
 *  order. Everything else must match. */
const settle = (value: unknown): unknown => {
	if (Array.isArray(value))
		return value
			.map(settle)
			.sort((left, right) =>
				JSON.stringify(left) < JSON.stringify(right) ? -1 : 1
			);
	if (typeof value !== 'object' || value === null) return value;

	return Object.fromEntries(
		Object.entries(value).map(([key, entry]) => [
			key,
			typeof entry === 'number' && /At$|retryAfterMs/u.test(key)
				? 'time'
				: settle(entry)
		])
	);
};

/** Keeps the calls in order, so an answer is only compared with its own call. */
const settleAnswers = (answers: unknown[]) => answers.map(settle);

/** Every row a tenant has, read past the policies, in one query. */
const rowsOf = async (client: PGlite, tenant: string) => {
	await client.exec('reset role');
	const { rows } = await client.query(
		tables
			.map(
				(name) =>
					`select '${name}' as name, (select json_agg(t order by t::text) from "${name}" t where tenant_id = $1) as rows`
			)
			.join(' union all '),
		[tenant]
	);

	return rows;
};

type Layer = 'both layers' | 'the wrapper alone' | 'an unprivileged owner';

const prepare = (layer: Layer, name: string) => {
	if (layer === 'the wrapper alone')
		return `alter table "${name}" disable row level security;`;
	if (layer === 'an unprivileged owner')
		return `alter table "${name}" owner to app;`;

	return '';
};

const openShared = async (layer: Layer) => {
	const shared = await open('shared');
	const enter = async () => {
		if (layer !== 'the wrapper alone')
			await shared.client.exec('set role app');
	};
	await shared.client.exec(
		`create role app nologin; grant select, insert, update, delete on all tables in schema public to app; ${tables.map((name) => prepare(layer, name)).join(' ')}`
	);
	// The other tenant's rows are there first, under the same keys.
	await enter();
	const other = createTenantDatabase(shared.db, 'other');
	await inOrder(Object.values(storeScripts), ({ create, seed }) =>
		run(create(other), seed('OTHER'))
	);

	return { ...shared, enter };
};

const describeLayer = (layer: Layer) =>
	describe(`tenant stores with ${layer}`, () => {
		let shared: Awaited<ReturnType<typeof openShared>>;
		let single: Awaited<ReturnType<typeof open>>;
		beforeAll(async () => {
			[shared, single] = await Promise.all([
				openShared(layer),
				open('single')
			]);
		}, SETUP_MS);
		afterAll(async () => {
			await Promise.all([shared.client.close(), single.client.close()]);
		});

		test.each(Object.entries(storeScripts))(
			'%s behaves as if it were alone',
			async (_name, { create, seed, use }) => {
				const before = await rowsOf(shared.client, 'other');
				await shared.enter();
				const calls = [...seed('MINE'), ...use('MINE')];
				const answers = await run(
					create(createTenantDatabase(shared.db, 'mine')),
					calls
				);
				const alone = await run(create(single.db), calls);
				expect(settleAnswers(answers)).toEqual(settleAnswers(alone));
				expect(JSON.stringify(answers)).not.toContain('OTHER');
				expect(await rowsOf(shared.client, 'other')).toEqual(before);
			},
			SETUP_MS
		);
	});

describeLayer('both layers');
describeLayer('the wrapper alone');
describeLayer('an unprivileged owner');

test(
	'a raw condition cannot reach past the tenant',
	async () => {
		const { client, db } = await openShared('the wrapper alone');
		const mine = createTenantDatabase(db, 'mine');
		const anything = sql`1 = 2 or 1 = 1`;
		expect(await mine.select().from(rolesTable).where(anything)).toEqual(
			[]
		);
		expect(
			await mine
				.select()
				.from(credentialsTable)
				.innerJoin(rolesTable, anything)
		).toEqual([]);
		await mine.delete(rolesTable).where(anything);
		await mine.update(rolesTable).set({ slug: 'mine' }).where(anything);
		const { rows } = await client.query<{ slug: string }>(
			'select slug from auth_roles order by slug'
		);
		expect(rows.map(({ slug }) => slug)).toEqual(['r1', 'r2']);
		await client.close();
	},
	SETUP_MS
);

test(
	'the scripts call every method of every store',
	async () => {
		const { client, db } = await open('single');
		const missed = await inOrder(
			Object.entries(storeScripts),
			async ([name, { create, seed, use }]) => {
				const called = new Set(
					[...seed('x'), ...use('x')].map(([method]) => method)
				);
				const store = await create(db);

				return Object.keys(store)
					.filter((method) => !called.has(method))
					.map((method) => `${name}.${method}`);
			}
		);
		expect(missed.flat()).toEqual([]);
		await client.close();
	},
	SETUP_MS
);
