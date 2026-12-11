import { expect, test } from 'bun:test';
import { PGlite } from '@electric-sql/pglite';
import { drizzle } from 'drizzle-orm/pglite';
import { pgTable, text, timestamp } from 'drizzle-orm/pg-core';
import { sql } from 'drizzle-orm';
import {
	agentRegistrationsTable,
	createPostgresAgentRegistrationStore
} from '../src/agents/postgresStores';
import { tablesToInitSql } from '../src/migrations/generate';
import { runMigrations } from '../src/migrations';

/**
 * drizzle-orm 1.0.0-rc.5 made `StringChunk.value` a string (it was a string
 * array). The DDL generator read it as an array and rendered `DEFAULT ` with
 * nothing after it, so every `defaultNow()` column produced invalid SQL.
 */
test('renders SQL-template defaults in generated DDL', () => {
	const ddl = tablesToInitSql([
		pgTable('probe', {
			created_at: timestamp('created_at').notNull().defaultNow(),
			id: text('id').default(sql`gen_random_uuid()::text`)
		})
	]);

	expect(ddl).toContain('"created_at" timestamp NOT NULL DEFAULT now()');
	expect(ddl).toContain('"id" text DEFAULT gen_random_uuid()::text');
});

/**
 * Since drizzle-orm 1.0.0-rc.5 postgres.js serializes parameters the server
 * describes as jsonb with its own JSON serializer, so a pre-stringified value
 * bound to a jsonb parameter was stored as a JSON string. The portable agent
 * JSONB type sends text and casts it on the server instead.
 */
test('binds portable agent JSONB values as text cast to jsonb', () => {
	const db = drizzle({ client: new PGlite() });
	const query = db
		.insert(agentRegistrationsTable)
		.values({
			agent_id: 'agent',
			allowed_scopes: ['read'],
			created_at_ms: 1,
			metadata: { tier: 1 },
			name: 'Agent',
			status: 'active',
			updated_at_ms: 1
		})
		.toSQL();

	expect(query.sql).toContain('$2::text::jsonb');
	expect(query.params).toContain('["read"]');
	expect(query.params).toContain('{"tier":1}');
});

test('stores portable agent JSONB values as JSON, not strings', async () => {
	const client = new PGlite();
	await runMigrations({
		blocks: ['agents'],
		client: {
			query: async (statement, values) => ({
				rows: values
					? (await client.query(statement, [...values])).rows
					: (await client.exec(statement)).flatMap(
							(result) => result.rows
						)
			})
		},
		log: () => undefined
	});
	const db = drizzle({ client });
	const store = createPostgresAgentRegistrationStore(db);
	await store.saveRegistration({
		agentId: 'agent',
		allowedScopes: ['read'],
		createdAt: 1,
		metadata: { tier: 1 },
		name: 'Agent',
		status: 'active',
		updatedAt: 1
	});
	const { rows } = await client.query<{ metadata: string; scopes: string }>(
		`SELECT jsonb_typeof(allowed_scopes) AS scopes,
			jsonb_typeof(metadata) AS metadata
		FROM auth_agent_registrations WHERE agent_id = 'agent'`
	);

	expect(rows).toEqual([{ metadata: 'object', scopes: 'array' }]);
	expect(await store.findByAgentId('agent')).toMatchObject({
		allowedScopes: ['read'],
		metadata: { tier: 1 }
	});
	await client.close();
});
