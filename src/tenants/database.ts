import { and, is, sql, Subquery, type SQL } from 'drizzle-orm';
import { PgTable, pgTable, varchar } from 'drizzle-orm/pg-core';
import type { AnyPgDatabase } from '../stores/postgres';

// Binds a Drizzle database to one tenant, so the package's Postgres stores can share
// tables with other tenants without knowing it. Two independent layers keep tenants
// apart, and either one is enough on its own:
//
//   1. This wrapper adds the tenant to every condition, join and conflict target.
//   2. Row-level security (see `./schema`) reads the tenant this wrapper sets for each
//      transaction, and also fills in `tenant_id` on insert.
//
// It is an allowlist. A query shape it does not know throws instead of running without
// the tenant condition.

export const TENANT_ID_LENGTH = 64;
/** The transaction-local Postgres setting the row-level security policies read. */
export const TENANT_SETTING = 'absolutejs.tenant_id';

const TENANT_ID = /^[A-Za-z0-9_-]{1,64}$/u;

type Args = unknown[];
type Step = { args: Args; method: string };

type Scope = {
	/** Already inside a transaction that has the tenant set. */
	bound: boolean;
	db: object;
	tenantId: string;
};

type Chain = {
	/** Conditions that must hold whatever `where` the store asks for. */
	conditions: SQL[];
	/** The real builder, for its columns and for embedding in another query. Most queries
	 *  only run, so it is built when something asks for it. */
	query: () => object;
	steps: Step[];
};

/** Conflict targets are rendered by name only, so one column serves every table. */
const { tenant_id: tenantColumn } = pgTable('tenant', {
	tenant_id: varchar('tenant_id', { length: TENANT_ID_LENGTH })
});

const isObject = (value: unknown): value is object =>
	typeof value === 'object' && value !== null;

const isCallable = (
	value: unknown
): value is (...parameters: Args) => unknown => typeof value === 'function';

/** Every query this module built, so another one can only embed a limited one. */
const limited = new WeakSet<object>();

const refuse = (what: string) =>
	new Error(
		`A tenant database cannot run ${what}: it has no way to keep it to one tenant`
	);

const call = (target: object, { args, method }: Step) => {
	const member: unknown = Reflect.get(target, method);
	if (!isCallable(member)) throw refuse(`"${method}"`);
	const result: unknown = Reflect.apply(member, target, args);
	if (!isObject(result)) throw refuse(`"${method}"`);

	return result;
};

const asTable = (value: unknown, method: string) => {
	if (!isObject(value) || !is(value, PgTable))
		throw refuse(`"${method}" on something that is not a table`);

	return value;
};

const asCondition = (value: unknown, method: string) => {
	if (value === undefined) return undefined;
	if (!isObject(value) || !isCallable(Reflect.get(value, 'getSQL')))
		throw refuse(`"${method}" with a condition it cannot read`);

	// Drizzle joins conditions without brackets, so a raw `a or b` would otherwise
	// reach past the tenant.
	return sql`(${value})`;
};

const asLimitedQuery = (value: unknown, method: string) => {
	if (!isObject(value) || !limited.has(value))
		throw refuse(`"${method}" on a query from outside it`);

	return value;
};

const conflictTargets = (target: unknown) => {
	if (target === undefined) throw refuse('an upsert without a target');

	return [tenantColumn, ...(Array.isArray(target) ? target : [target])];
};

const withTenantTarget = (config: unknown) => {
	if (!isObject(config)) throw refuse('an upsert without a target');

	return {
		...config,
		target: conflictTargets(Reflect.get(config, 'target'))
	};
};

/** Safe to repeat as they are: none of them can widen which rows are touched. */
const NEUTRAL_METHODS = new Set([
	'for',
	'groupBy',
	'having',
	'limit',
	'offset',
	'orderBy',
	'returning'
]);
/** What Drizzle calls on a query to embed it in another one. */
const EMBEDDING_METHODS = new Set([
	'getSelectedFields',
	'getSQL',
	'shouldOmitSQLParens',
	'toSQL'
]);
const READ_METHODS = new Set(['select', 'selectDistinct']);
const ROOT_METHODS = new Set([
	...READ_METHODS,
	'$with',
	'delete',
	'insert',
	'transaction',
	'update',
	'with'
]);

/** The steps `advance` knows. It decides which of them fit the query they are on. */
const BUILDERS = new Set([
	...NEUTRAL_METHODS,
	'from',
	'innerJoin',
	'leftJoin',
	'onConflictDoNothing',
	'onConflictDoUpdate',
	'select',
	'set',
	'values',
	'where'
]);

const setTenant = (tenantId: string) =>
	sql`select set_config(${TENANT_SETTING}, ${tenantId}, true)`;

const runTransaction = async <Result>(
	{ db, tenantId }: Scope,
	run: (transaction: object) => Promise<Result>
) => {
	const begin: unknown = Reflect.get(db, 'transaction');
	if (!isCallable(begin))
		throw refuse('queries on a driver without transactions');
	let result: { value: Result } | undefined;
	await Reflect.apply(begin, db, [
		async (transaction: object) => {
			await call(transaction, {
				args: [setTenant(tenantId)],
				method: 'execute'
			});
			result = { value: await run(transaction) };
		}
	]);
	if (result === undefined)
		throw new Error('The tenant transaction ended without running');

	return result.value;
};

const replay = (target: object, steps: Step[]) => steps.reduce(call, target);

const runChain = (scope: Scope, { steps }: Chain) => {
	// Awaiting the last builder is what sends the query.
	const run = async (executor: object) => {
		const rows: unknown = await replay(executor, steps);

		return rows;
	};

	return scope.bound ? run(scope.db) : runTransaction(scope, run);
};

const once = (build: () => object) => {
	let built: object | undefined;

	return () => (built ??= build());
};

const extend = (chain: Chain, method: string, args: Args) => {
	const step: Step = { args, method };
	const extended: Chain = {
		conditions: chain.conditions,
		query: once(() => call(chain.query(), step)),
		steps: [...chain.steps, step]
	};

	return extended;
};

const createChains = (scope: Scope) => {
	const belongs = (table: PgTable) =>
		sql`${table}.${sql.identifier(tenantColumn.name)} = ${scope.tenantId}`;

	const constrain = (chain: Chain, condition: SQL) => {
		const conditions = [...chain.conditions, condition];

		return extend({ ...chain, conditions }, 'where', [and(...conditions)]);
	};

	const startRead = (chain: Chain, [source]: Args) => {
		const next = extend(chain, 'from', [source]);
		// A common table expression or subquery was limited when it was built.
		if (isObject(source) && is(source, Subquery)) return next;

		return constrain(next, belongs(asTable(source, 'from')));
	};

	const join = (chain: Chain, method: string, [source, matches]: Args) => {
		const table = asTable(source, method);
		const condition = asCondition(matches, method);
		if (condition === undefined) throw refuse(`"${method}" without "on"`);

		return extend(chain, method, [table, and(belongs(table), condition)]);
	};

	const where = (chain: Chain, [condition]: Args) =>
		extend(chain, 'where', [
			and(...chain.conditions, asCondition(condition, 'where'))
		]);

	const advance = (chain: Chain, root: Step, method: string, args: Args) => {
		if (READ_METHODS.has(root.method)) {
			if (method === 'from') return startRead(chain, args);
			if (method === 'innerJoin' || method === 'leftJoin')
				return join(chain, method, args);
		}
		if (method === 'where' && root.method !== 'insert')
			return where(chain, args);
		if (method === 'set' && root.method === 'update')
			return constrain(
				extend(chain, method, args),
				belongs(asTable(root.args[0], 'update'))
			);
		if (root.method === 'insert') {
			if (method === 'values') return extend(chain, method, args);
			if (method === 'select')
				return extend(chain, method, [asLimitedQuery(args[0], method)]);
			if (method === 'onConflictDoUpdate')
				return extend(chain, method, [withTenantTarget(args[0])]);
			if (method === 'onConflictDoNothing')
				return extend(
					chain,
					method,
					args[0] === undefined ? [] : [withTenantTarget(args[0])]
				);
		}
		if (NEUTRAL_METHODS.has(method)) return extend(chain, method, args);

		throw refuse(`"${method}" after "${root.method}"`);
	};

	const present: (chain: Chain, root: Step) => object = (chain, root) => {
		const presented = new Proxy<object>(Object.create(null), {
			get: (_, property) => {
				if (typeof property === 'string' && BUILDERS.has(property))
					return (...args: Args) =>
						present(advance(chain, root, property, args), root);
				if (property === 'then')
					return (
						onFulfilled?: (value: unknown) => unknown,
						onRejected?: (reason: unknown) => unknown
					) => runChain(scope, chain).then(onFulfilled, onRejected);
				if (property === 'catch')
					return (onRejected?: (reason: unknown) => unknown) =>
						runChain(scope, chain).catch(onRejected);
				if (property === 'finally')
					return (onFinally?: () => void) =>
						runChain(scope, chain).finally(onFinally);
				if (property === 'execute') return () => runChain(scope, chain);
				const query = chain.query();
				const member: unknown = Reflect.get(query, property, query);
				if (typeof property === 'symbol' || !isCallable(member))
					return member;
				if (property === 'constructor') return member;
				if (EMBEDDING_METHODS.has(property)) return member.bind(query);

				throw refuse(`"${property}" after "${root.method}"`);
			},
			getPrototypeOf: () => Reflect.getPrototypeOf(chain.query()),
			// Drizzle asks a query what it can do before embedding it.
			has: (_, property) => Reflect.has(chain.query(), property)
		});
		limited.add(presented);

		return presented;
	};

	const start = (prefix: Step[], source: object, root: Step) => {
		const chain: Chain = {
			conditions: [],
			query: once(() => call(source, root)),
			steps: [...prefix, root]
		};
		if (root.method !== 'delete') return present(chain, root);

		return present(
			constrain(chain, belongs(asTable(root.args[0], 'delete'))),
			root
		);
	};

	return start;
};

const nameExpression = (expression: object) => ({
	as: (query: unknown) =>
		call(expression, {
			args: [asLimitedQuery(query, '$with')],
			method: 'as'
		})
});

const bind = <DB extends object>(db: DB, tenantId: string, bound: boolean) => {
	const start = createChains({ bound, db, tenantId });

	const withExpressions = (args: Args) => {
		const step: Step = { args, method: 'with' };
		const source = call(db, step);

		return new Proxy(source, {
			get: (_, property) => {
				if (
					typeof property !== 'string' ||
					!ROOT_METHODS.has(property) ||
					property === 'transaction' ||
					property.includes('with')
				)
					throw refuse(`"${String(property)}" after "with"`);

				return (...parameters: Args) =>
					start([step], source, {
						args: parameters,
						method: property
					});
			}
		});
	};

	const tenantDatabase: DB = new Proxy(db, {
		get: (target, property) => {
			// Lets `is()` recognize the database, and keeps it from looking like a
			// promise. Neither can run a query.
			if (property === 'constructor')
				return Reflect.get(target, property);
			if (typeof property === 'symbol' || property === 'then')
				return undefined;
			if (!ROOT_METHODS.has(property)) throw refuse(`"${property}"`);
			if (property === 'with')
				return (...args: Args) => withExpressions(args);
			if (property === '$with')
				return (...args: Args) =>
					nameExpression(call(target, { args, method: '$with' }));
			if (property === 'transaction')
				return (run: (transaction: object) => Promise<unknown>) =>
					runTransaction({ bound, db, tenantId }, (transaction) =>
						run(bind(transaction, tenantId, true))
					);

			return (...args: Args) =>
				start([], target, { args, method: property });
		}
	});

	return tenantDatabase;
};

/** Limit a Drizzle database to one tenant. Pass the result to any
 *  `createPostgres…Store`; every query it makes stays inside that tenant.
 *
 *  Needs the shared-tenant tables (`runMigrations({ tenancy: 'shared' })`) and a driver
 *  with interactive transactions, so not Neon's HTTP driver. */
export const createTenantDatabase = <DB extends AnyPgDatabase>(
	db: DB,
	tenantId: string
) => {
	if (!TENANT_ID.test(tenantId))
		throw new Error(
			'A tenant id is 1 to 64 letters, digits, dashes or underscores'
		);

	return bind(db, tenantId, false);
};
