import { is, SQL } from 'drizzle-orm';
import {
	getTableConfig,
	type PgColumn,
	type PgTable
} from 'drizzle-orm/pg-core';
import { columnDefinition } from '../migrations/generate';
import { TENANT_ID_LENGTH, TENANT_SETTING } from './database';

// The shared-tenant form of the package's tables, derived from the same definitions the
// stores use: `tenant_id` leads every primary key and unique index, and row-level
// security hides every other tenant's rows from the role that signs people in.

const TENANT = 'tenant_id';
const CURRENT_TENANT = `current_setting('${TENANT_SETTING}', true)`;

const quote = (name: string) => `"${name}"`;
const list = (names: string[]) => names.map(quote).join(', ');

const namesOf = (columns: readonly unknown[], where: string) =>
	columns.map((column) => {
		const name: unknown =
			typeof column === 'object' && column !== null && !is(column, SQL)
				? Reflect.get(column, 'name')
				: undefined;
		if (typeof name !== 'string')
			throw new Error(`${where} indexes an expression, not a column`);

		return name;
	});

/** A sweep looks for expired rows across every tenant, so its index has no tenant. */
const isSweepIndex = ([first]: string[]) =>
	first !== undefined && first.startsWith('expires_at');

const indexSql = (table: string, name: string, columns: string[]) =>
	`CREATE INDEX IF NOT EXISTS ${quote(name)} ON ${quote(table)} (${list(isSweepIndex(columns) ? columns : [TENANT, ...columns])});`;

const primaryKeyOf = (table: PgTable) => {
	const { columns, name, primaryKeys } = getTableConfig(table);
	const single = columns.filter((column) => column.primary);
	const key = single.length > 0 ? single : (primaryKeys[0]?.columns ?? []);
	if (key.length === 0) throw new Error(`${name} has no primary key`);

	return key.map((column) => column.name);
};

const tenantColumnSql = `${quote(TENANT)} varchar(${TENANT_ID_LENGTH}) NOT NULL DEFAULT ${CURRENT_TENANT} CHECK (${quote(TENANT)} <> '')`;

const sharedColumnSql = (column: PgColumn) =>
	columnDefinition(column, { keys: false });

const createTableSql = (table: PgTable) => {
	const config = getTableConfig(table);
	const uniques = [
		...config.columns
			.filter((column) => column.isUnique)
			.map((column) => [column.name]),
		...config.uniqueConstraints.map((constraint) =>
			namesOf(constraint.columns, config.name)
		)
	];
	const lines = [
		tenantColumnSql,
		...config.columns.map(sharedColumnSql),
		`PRIMARY KEY (${list([TENANT, ...primaryKeyOf(table)])})`,
		...uniques.map((columns) => `UNIQUE (${list([TENANT, ...columns])})`)
	];

	return `CREATE TABLE IF NOT EXISTS ${quote(config.name)} (\n${lines.map((line) => `\t${line}`).join(',\n')}\n);`;
};

const tableIndexesSql = (table: PgTable) => {
	const { indexes, name } = getTableConfig(table);

	return indexes.map(({ config }) => {
		if (config.name === undefined || config.where !== undefined)
			throw new Error(`${name} has an index this cannot share`);
		const columns = namesOf(config.columns, name);
		if (!config.unique) return indexSql(name, config.name, columns);

		return `CREATE UNIQUE INDEX IF NOT EXISTS ${quote(config.name)} ON ${quote(name)} (${list([TENANT, ...columns])});`;
	});
};

// FORCE applies the policy to the tables' owner too. Only a superuser or a role with
// BYPASSRLS sees every tenant.
const isolationSql = (table: PgTable) => {
	const name = quote(getTableConfig(table).name);

	return [
		`ALTER TABLE ${name} ENABLE ROW LEVEL SECURITY;`,
		`ALTER TABLE ${name} FORCE ROW LEVEL SECURITY;`,
		`DROP POLICY IF EXISTS "tenant_isolation" ON ${name};`,
		`CREATE POLICY "tenant_isolation" ON ${name} USING (${quote(TENANT)} = ${CURRENT_TENANT}) WITH CHECK (${quote(TENANT)} = ${CURRENT_TENANT});`
	];
};

export type SharedIndex = { columns: string[]; name: string; table: string };

export const tablesToSharedSql = (
	tables: PgTable[],
	extraIndexes: SharedIndex[] = []
) =>
	[
		...tables.flatMap((table) => [
			createTableSql(table),
			...tableIndexesSql(table),
			...isolationSql(table)
		]),
		...extraIndexes.map(({ columns, name, table }) =>
			indexSql(table, name, columns)
		)
	].join('\n');
