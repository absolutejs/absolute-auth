/* A database whose writes, inside a dry run, never land. Wrap the app's
 * shared Drizzle `db` once; everything that uses the wrapper joins the dry
 * run's transaction while one is in scope and is untouched otherwise. The
 * transaction is opened by parking inside `db.transaction()` (Drizzle's own
 * connection and transaction handling), and is always ended by throwing, so
 * nothing ever commits.
 *
 * Give the wrapper to application code only. Anything that must survive the
 * dry run (the audit above all) keeps the unwrapped database. */
import { AsyncLocalStorage } from 'node:async_hooks';

/* Drizzle's shape: `transaction(run)` hands `run` a transaction object with
 * the same query methods as the database. */
type TransactionalDatabase<Transaction> = {
	transaction: (
		run: (transaction: Transaction) => Promise<unknown>
	) => Promise<unknown>;
};

/** A dry run held a connection longer than this: roll it back anyway. */
export const DRY_RUN_MAX_MS = 120_000;

class DryRunRollback extends Error {}

export const createDryRunDatabase = <
	Transaction extends object,
	Database extends TransactionalDatabase<Transaction>
>(
	database: Database,
	{ maxMs = DRY_RUN_MAX_MS }: { maxMs?: number } = {}
) => {
	const active = new AsyncLocalStorage<{
		transaction: Transaction;
	}>();
	const db = new Proxy(database, {
		get(target, property) {
			const current = active.getStore()?.transaction ?? target;
			const value = Reflect.get(current, property, current);

			return typeof value === 'function' ? value.bind(current) : value;
		}
	});

	/** Runs `work` against one transaction and rolls it back once `work` has
	 *  settled (or after `maxMs`). Returns what `work` returned. */
	const dryRun = async <Result>(work: () => Promise<Result>) => {
		const opened = Promise.withResolvers<Transaction>();
		const finished = Promise.withResolvers<void>();
		const safety = setTimeout(finished.resolve, maxMs);
		const settled = database
			.transaction(async (transaction: Transaction) => {
				opened.resolve(transaction);
				await finished.promise;
				throw new DryRunRollback();
			})
			.then(
				() => undefined,
				(error: unknown) => {
					if (error instanceof DryRunRollback) return undefined;
					// Opening failed: the work below must not run outside it.
					opened.reject(error);

					return undefined;
				}
			)
			.finally(() => clearTimeout(safety));
		const transaction = await opened.promise;
		try {
			return await active.run({ transaction }, work);
		} finally {
			finished.resolve();
			await settled;
		}
	};

	/** Whether the caller is inside a dry run. */
	const inDryRun = () => active.getStore() !== undefined;

	return { db, dryRun, inDryRun };
};
