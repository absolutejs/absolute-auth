import { sql } from 'drizzle-orm';
import type { AnyPgDatabase } from '../stores/postgres';

export type TenantIsolationReport = {
	/** Row-level security applies to this connection, on every table. */
	isolated: boolean;
	problems: string[];
};

const field = (value: unknown, name: string) =>
	typeof value === 'object' && value !== null
		? Reflect.get(value, name)
		: undefined;

const namesIn = (result: unknown) => {
	// Some drivers return the rows, others an object that holds them.
	const rows = Array.isArray(result) ? result : field(result, 'rows');
	if (!Array.isArray(rows))
		throw new Error('The database driver returned no rows to check');

	return rows.map((row: unknown) => String(field(row, 'name')));
};

/** Check at startup, on the connection that serves sign-ins, that Postgres itself keeps
 *  tenants apart. A superuser, a BYPASSRLS role or an unprotected table turns that off
 *  without any query failing. */
export const checkTenantIsolation = async <DB extends AnyPgDatabase>(
	db: DB
): Promise<TenantIsolationReport> => {
	const roles = namesIn(
		await db.execute(
			sql`select rolname as name from pg_roles where rolname = current_user and (rolsuper or rolbypassrls)`
		)
	);
	const open = namesIn(
		await db.execute(
			sql`select c.relname as name from pg_class c where c.relnamespace = current_schema()::regnamespace and c.relkind in ('r', 'p') and c.relname like 'auth\\_%' and c.relname <> 'auth_migrations' and not (c.relrowsecurity and c.relforcerowsecurity and exists (select 1 from pg_policy p where p.polrelid = c.oid)) order by 1`
		)
	);
	const protectedTables = namesIn(
		await db.execute(
			sql`select c.relname as name from pg_class c where c.relnamespace = current_schema()::regnamespace and c.relforcerowsecurity and c.relname like 'auth\\_%'`
		)
	);
	const problems = [
		...roles.map((role) => `The role ${role} ignores row-level security`),
		...open.map((table) => `${table} is not kept to one tenant`),
		...(protectedTables.length === 0
			? ['There are no shared-tenant tables here']
			: [])
	];

	return { isolated: problems.length === 0, problems };
};
