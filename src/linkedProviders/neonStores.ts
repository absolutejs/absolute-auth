import type {
	LinkedAccountOptions,
	LinkedProviderBinding,
	LinkedProviderBindingStore,
	LinkedProviderGrant,
	LinkedProviderGrantStore,
	JsonObject
} from '@absolutejs/linked-providers';
import { neon } from '@neondatabase/serverless';
import { desc, eq, sql as drizzleSql } from 'drizzle-orm';
import { drizzle } from 'drizzle-orm/neon-http';
import { jsonb, pgTable, text, timestamp, varchar } from 'drizzle-orm/pg-core';
import type { AnyPgDatabase } from '../stores/postgres';
import type { OAuth2ConfigurationOptions } from '../types';
import { createCoordinatedOAuthLinkedProviderCredentialResolver } from './coordinatedResolver';
import { createNeonLinkedAccountStore } from './accounts';
import type { SecretCipher } from '../compliance/cipher';

import {
	watchLinkedProviderBindingStore,
	watchLinkedProviderGrantStore
} from '@absolutejs/linked-providers/health';

/*
 * Every timestamp here carries its zone.
 *
 * These are instants -- `Date.now()` on the way in, `getTime()` on the way
 * out -- and a `timestamp without time zone` cannot hold one. The driver
 * writes a Date as its UTC wall clock and reads a naive value back as local,
 * so a process outside UTC gets everything back shifted by its own offset.
 * On a token expiry that is not a display bug: the grant reads as good for
 * hours after it died, so nothing refreshes and every call is refused in the
 * meantime.
 */
export const linkedProviderBindingsTable = pgTable('linked_provider_bindings', {
	available_scopes: jsonb('available_scopes')
		.$type<string[]>()
		.notNull()
		.default([]),
	capabilities: jsonb('capabilities').$type<string[]>().default([]),
	connector_provider: varchar('connector_provider', { length: 64 }).notNull(),
	created_at: timestamp('created_at', { withTimezone: true })
		.notNull()
		.defaultNow(),
	email: varchar('email', { length: 320 }),
	external_account_id: varchar('external_account_id', {
		length: 255
	}).notNull(),
	external_account_type: varchar('external_account_type', {
		length: 64
	}).notNull(),
	grant_id: varchar('grant_id', { length: 255 }).notNull(),
	id: varchar('id', { length: 255 }).primaryKey(),
	label: varchar('label', { length: 255 }),
	metadata: jsonb('metadata').$type<JsonObject>().default({}),
	status: varchar('status', { length: 64 })
		.$type<LinkedProviderBinding['status']>()
		.notNull(),
	updated_at: timestamp('updated_at', { withTimezone: true })
		.notNull()
		.defaultNow(),
	username: varchar('username', { length: 255 })
});
export const linkedProviderGrantsTable = pgTable('linked_provider_grants', {
	access_token_ciphertext: text('access_token_ciphertext'),
	auth_provider_key: varchar('auth_provider_key', { length: 64 }).notNull(),
	created_at: timestamp('created_at', { withTimezone: true })
		.notNull()
		.defaultNow(),
	expires_at: timestamp('expires_at', { withTimezone: true }),
	granted_scopes: jsonb('granted_scopes')
		.$type<string[]>()
		.notNull()
		.default([]),
	id: varchar('id', { length: 255 }).primaryKey(),
	last_refresh_error: text('last_refresh_error'),
	last_refreshed_at: timestamp('last_refreshed_at', { withTimezone: true }),
	metadata: jsonb('metadata').$type<JsonObject>().default({}),
	owner_ref: varchar('owner_ref', { length: 255 }).notNull(),
	provider_family: varchar('provider_family', { length: 64 }).notNull(),
	provider_subject: varchar('provider_subject', { length: 255 }).notNull(),
	refresh_token_ciphertext: text('refresh_token_ciphertext'),
	status: varchar('status', { length: 64 })
		.$type<LinkedProviderGrant['status']>()
		.notNull(),
	token_type: varchar('token_type', { length: 64 }),
	updated_at: timestamp('updated_at', { withTimezone: true })
		.notNull()
		.defaultNow()
});
export type LinkedProviderGrantRow =
	typeof linkedProviderGrantsTable.$inferSelect;
export type LinkedProviderBindingRow =
	typeof linkedProviderBindingsTable.$inferSelect;

const toTimestamp = (value: number | undefined) =>
	value === undefined ? null : new Date(value);

const fromTimestamp = (value: Date | null) =>
	value === null ? undefined : value.getTime();

const toGrant = (row: LinkedProviderGrantRow): LinkedProviderGrant => ({
	accessTokenCiphertext: row.access_token_ciphertext ?? undefined,
	authProviderKey: row.auth_provider_key,
	createdAt: row.created_at.getTime(),
	expiresAt: fromTimestamp(row.expires_at),
	grantedScopes: row.granted_scopes ?? [],
	id: row.id,
	lastRefreshedAt: fromTimestamp(row.last_refreshed_at),
	lastRefreshError: row.last_refresh_error ?? undefined,
	metadata: row.metadata ?? undefined,
	ownerRef: row.owner_ref,
	providerFamily: row.provider_family,
	providerSubject: row.provider_subject,
	refreshTokenCiphertext: row.refresh_token_ciphertext ?? undefined,
	status: row.status,
	tokenType: row.token_type ?? undefined,
	updatedAt: row.updated_at.getTime()
});

const toBinding = (row: LinkedProviderBindingRow): LinkedProviderBinding => ({
	availableScopes: row.available_scopes ?? [],
	capabilities: row.capabilities ?? undefined,
	connectorProvider: row.connector_provider,
	createdAt: row.created_at.getTime(),
	email: row.email ?? undefined,
	externalAccountId: row.external_account_id,
	externalAccountType: row.external_account_type,
	grantId: row.grant_id,
	id: row.id,
	label: row.label ?? undefined,
	metadata: row.metadata ?? undefined,
	status: row.status,
	updatedAt: row.updated_at.getTime(),
	username: row.username ?? undefined
});

/**
 * These two take a database rather than a connection string, so an application
 * that already has one uses it instead of opening a second. Nothing in either
 * is specific to Neon -- the Neon helpers below are the convenience that opens
 * a connection for a caller who has none.
 */
const bindingStoreFor = <DB extends AnyPgDatabase>(
	db: DB
): LinkedProviderBindingStore => ({
	getBinding: async (id) => {
		const [row] = await db
			.select()
			.from(linkedProviderBindingsTable)
			.where(eq(linkedProviderBindingsTable.id, id))
			.limit(1);

		return row ? toBinding(row) : undefined;
	},
	listBindingsByGrant: async (grantId) => {
		const rows = await db
			.select()
			.from(linkedProviderBindingsTable)
			.where(eq(linkedProviderBindingsTable.grant_id, grantId))
			.orderBy(desc(linkedProviderBindingsTable.updated_at));

		return rows.map(toBinding);
	},
	listBindingsByOwner: async (ownerRef) => {
		const rows = await db
			.select({ binding: linkedProviderBindingsTable })
			.from(linkedProviderBindingsTable)
			.innerJoin(
				linkedProviderGrantsTable,
				eq(
					linkedProviderBindingsTable.grant_id,
					linkedProviderGrantsTable.id
				)
			)
			.where(eq(linkedProviderGrantsTable.owner_ref, ownerRef))
			.orderBy(desc(linkedProviderBindingsTable.updated_at));

		return rows.map(({ binding }) => toBinding(binding));
	},
	removeBinding: async (id) => {
		await db
			.delete(linkedProviderBindingsTable)
			.where(eq(linkedProviderBindingsTable.id, id));
	},
	saveBinding: async (binding) => {
		await db
			.insert(linkedProviderBindingsTable)
			.values({
				available_scopes: binding.availableScopes,
				capabilities: binding.capabilities ?? [],
				connector_provider: binding.connectorProvider,
				created_at: new Date(binding.createdAt),
				email: binding.email ?? null,
				external_account_id: binding.externalAccountId,
				external_account_type: binding.externalAccountType,
				grant_id: binding.grantId,
				id: binding.id,
				label: binding.label ?? null,
				metadata: binding.metadata ?? {},
				status: binding.status,
				updated_at: new Date(binding.updatedAt),
				username: binding.username ?? null
			})
			.onConflictDoUpdate({
				set: {
					available_scopes: binding.availableScopes,
					capabilities: binding.capabilities ?? [],
					connector_provider: binding.connectorProvider,
					email: binding.email ?? null,
					external_account_id: binding.externalAccountId,
					external_account_type: binding.externalAccountType,
					grant_id: binding.grantId,
					label: binding.label ?? null,
					metadata: binding.metadata ?? {},
					status: binding.status,
					updated_at: new Date(binding.updatedAt),
					username: binding.username ?? null
				},
				target: linkedProviderBindingsTable.id
			});
	}
});
const grantStoreFor = <DB extends AnyPgDatabase>(
	db: DB
): LinkedProviderGrantStore => ({
	getGrant: async (id) => {
		const [row] = await db
			.select()
			.from(linkedProviderGrantsTable)
			.where(eq(linkedProviderGrantsTable.id, id))
			.limit(1);

		return row ? toGrant(row) : undefined;
	},
	listGrantsByOwner: async (ownerRef) => {
		const rows = await db
			.select()
			.from(linkedProviderGrantsTable)
			.where(eq(linkedProviderGrantsTable.owner_ref, ownerRef))
			.orderBy(desc(linkedProviderGrantsTable.updated_at));

		return rows.map(toGrant);
	},
	removeGrant: async (id) => {
		// With an interactive transaction, use the same lock order as renewal.
		await db
			.select({ id: linkedProviderGrantsTable.id })
			.from(linkedProviderGrantsTable)
			.where(eq(linkedProviderGrantsTable.id, id))
			.for('update');
		await db
			.delete(linkedProviderBindingsTable)
			.where(eq(linkedProviderBindingsTable.grant_id, id));
		await db
			.delete(linkedProviderGrantsTable)
			.where(eq(linkedProviderGrantsTable.id, id));
	},
	saveGrant: async (grant) => {
		await db
			.insert(linkedProviderGrantsTable)
			.values({
				access_token_ciphertext: grant.accessTokenCiphertext ?? null,
				auth_provider_key: grant.authProviderKey,
				created_at: new Date(grant.createdAt),
				expires_at: toTimestamp(grant.expiresAt),
				granted_scopes: grant.grantedScopes,
				id: grant.id,
				last_refresh_error: grant.lastRefreshError ?? null,
				last_refreshed_at: toTimestamp(grant.lastRefreshedAt),
				metadata: grant.metadata ?? {},
				owner_ref: grant.ownerRef,
				provider_family: grant.providerFamily,
				provider_subject: grant.providerSubject,
				refresh_token_ciphertext: grant.refreshTokenCiphertext ?? null,
				status: grant.status,
				token_type: grant.tokenType ?? null,
				updated_at: new Date(grant.updatedAt)
			})
			.onConflictDoUpdate({
				set: {
					access_token_ciphertext:
						grant.accessTokenCiphertext ?? null,
					auth_provider_key: grant.authProviderKey,
					expires_at: toTimestamp(grant.expiresAt),
					granted_scopes: grant.grantedScopes,
					last_refresh_error: grant.lastRefreshError ?? null,
					last_refreshed_at: toTimestamp(grant.lastRefreshedAt),
					metadata: grant.metadata ?? {},
					owner_ref: grant.ownerRef,
					provider_family: grant.providerFamily,
					provider_subject: grant.providerSubject,
					refresh_token_ciphertext: drizzleSql`coalesce(excluded.refresh_token_ciphertext, ${linkedProviderGrantsTable.refresh_token_ciphertext})`,
					status: grant.status,
					token_type: grant.tokenType ?? null,
					updated_at: new Date(grant.updatedAt)
				},
				target: linkedProviderGrantsTable.id
			});
	}
});
// Every store call is recorded, so database outages reach health (linked_providers_store).
export const createLinkedProviderBindingStore = <DB extends AnyPgDatabase>(
	db: DB
) => watchLinkedProviderBindingStore(bindingStoreFor(db));
export const createLinkedProviderGrantStore = <DB extends AnyPgDatabase>(
	db: DB
) => watchLinkedProviderGrantStore(grantStoreFor(db));
export const createNeonLinkedProviderStores = (databaseUrl: string) => {
	const sql = neon(databaseUrl);
	const db = drizzle({ client: sql });

	return {
		bindingStore: createLinkedProviderBindingStore(db),
		db,
		grantStore: createLinkedProviderGrantStore(db)
	};
};

export type CreateNeonOAuthLinkedProviderCredentialResolverOptions = Omit<
	LinkedAccountOptions,
	'store' | 'refresh'
> & {
	databaseUrl: string;
	cipher: SecretCipher;
	providersConfiguration: OAuth2ConfigurationOptions;
};
export const createNeonOAuthLinkedProviderCredentialResolver = ({
	databaseUrl,
	cipher,
	...options
}: CreateNeonOAuthLinkedProviderCredentialResolverOptions) =>
	createCoordinatedOAuthLinkedProviderCredentialResolver({
		...options,
		store: createNeonLinkedAccountStore({ cipher, databaseUrl })
	});
