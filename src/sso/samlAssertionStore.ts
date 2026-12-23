import { lte } from 'drizzle-orm';
import { bigint, index, pgTable, text } from 'drizzle-orm/pg-core';
import type { AnyPgDatabase } from '../stores/postgres';

// Remembers which SAML assertions have signed someone in, so a captured one cannot be
// used again while it is still valid. Every instance that serves the ACS route must share
// the store: with the in-memory one, a second instance has not seen the assertion.
export type SamlAssertionStore = {
	// Records `key` until `expiresAt`. True the first time, false when it was already used.
	// Must be atomic: two requests carrying the same assertion can arrive together.
	consumeAssertion: (input: {
		expiresAt: number;
		key: string;
		now: number;
	}) => Promise<boolean>;
};

export const samlAssertionsTable = pgTable(
	'auth_saml_assertions',
	{
		expires_at_ms: bigint('expires_at_ms', { mode: 'number' }).notNull(),
		key: text('key').primaryKey()
	},
	(table) => [
		index('auth_saml_assertions_expires_at_idx').on(table.expires_at_ms)
	]
);

export const createInMemorySamlAssertionStore = (): SamlAssertionStore => {
	const used = new Map<string, number>();

	return {
		consumeAssertion: async ({ expiresAt, key, now }) => {
			for (const [id, expiry] of used) if (expiry <= now) used.delete(id);
			if (used.has(key)) return false;
			used.set(key, expiresAt);

			return true;
		}
	};
};

export const createPostgresSamlAssertionStore = <DB extends AnyPgDatabase>(
	db: DB
): SamlAssertionStore => ({
	consumeAssertion: async ({ expiresAt, key, now }) => {
		await db
			.delete(samlAssertionsTable)
			.where(lte(samlAssertionsTable.expires_at_ms, now));
		const inserted = await db
			.insert(samlAssertionsTable)
			.values({ expires_at_ms: expiresAt, key })
			.onConflictDoNothing()
			.returning({ key: samlAssertionsTable.key });

		return inserted.length === 1;
	}
});
