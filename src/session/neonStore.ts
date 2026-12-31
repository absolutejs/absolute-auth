import { neon } from '@neondatabase/serverless';
import { eq, isNull, lt, or, sql } from 'drizzle-orm';
import { drizzle } from 'drizzle-orm/neon-http';
import type { AnyPgDatabase } from '../stores/postgres';
import {
	type AnyPgTable,
	bigint,
	index,
	jsonb,
	pgTable,
	text,
	timestamp,
	varchar
} from 'drizzle-orm/pg-core';
import { isUserSessionId } from '../typeGuards';
import type {
	JsonObject,
	SessionData,
	UnregisteredSessionData,
	UserSessionId
} from '../types';
import type { AuthSessionStore, SessionUserDecoder } from './types';

const sessionColumns = () => ({
	access_token: text('access_token'),
	authenticated_at_ms: bigint('authenticated_at_ms', { mode: 'number' }),
	created_at: timestamp('created_at').notNull().defaultNow(),
	expires_at_ms: bigint('expires_at_ms', { mode: 'number' }).notNull(),
	id: varchar('id', { length: 255 }).primaryKey(),
	oauth_subject_json: jsonb('oauth_subject_json').$type<string | number>(),
	refresh_token: text('refresh_token'),
	sign_in_method: varchar('sign_in_method', { length: 64 }),
	updated_at: timestamp('updated_at').notNull().defaultNow(),
	user_agent: varchar('user_agent', { length: 512 }),
	user_json: jsonb('user_json').$type<Record<string, unknown>>().notNull()
});

export const authSessionsTable = pgTable(
	'auth_sessions',
	sessionColumns(),
	// Indexed so `deleteExpired` (DELETE WHERE expires_at_ms < now) is a range
	// scan, not a full-table scan, on the periodic cleanup.
	(table) => [index('auth_sessions_expires_at_idx').on(table.expires_at_ms)]
);

/* The same table with the column that finds a user's sessions. Kept apart because Drizzle
 * names every column it knows, and apps that have not run the migration lack this one. */
const sessionsByUserTable = pgTable('auth_sessions', {
	...sessionColumns(),
	user_id: varchar('user_id', { length: 255 })
});

export const authUnregisteredSessionsTable = pgTable(
	'auth_unregistered_sessions',
	{
		access_token: text('access_token'),
		created_at: timestamp('created_at').notNull().defaultNow(),
		expires_at_ms: bigint('expires_at_ms', { mode: 'number' }).notNull(),
		id: varchar('id', { length: 255 }).primaryKey(),
		oauth_subject_json: jsonb('oauth_subject_json').$type<
			string | number
		>(),
		refresh_token: text('refresh_token'),
		session_information_json: jsonb(
			'session_information_json'
		).$type<JsonObject>(),
		updated_at: timestamp('updated_at').notNull().defaultNow(),
		user_identity_json: jsonb('user_identity_json').$type<JsonObject>()
	},
	(table) => [
		index('auth_unregistered_sessions_expires_at_idx').on(
			table.expires_at_ms
		)
	]
);

export const authSessionSchema = {
	authSessions: authSessionsTable,
	authUnregisteredSessions: authUnregisteredSessionsTable
} satisfies Record<string, AnyPgTable>;

export type AuthSessionSchema = typeof authSessionSchema;

type AuthSessionRow = typeof authSessionsTable.$inferSelect;
type AuthUnregisteredSessionRow =
	typeof authUnregisteredSessionsTable.$inferSelect;

const cloneUser = <UserType>(value: UserType) => {
	if (value === null || value === undefined) return value;

	return structuredClone(value);
};

const cloneRecord = (value?: JsonObject) =>
	value ? structuredClone(value) : undefined;

const toSessionData = <UserType>(
	row: AuthSessionRow,
	decodeUser: SessionUserDecoder<UserType>
): SessionData<UserType> => ({
	accessToken: row.access_token ?? undefined,
	authenticatedAt: row.authenticated_at_ms ?? undefined,
	expiresAt: row.expires_at_ms,
	oauthSubject: row.oauth_subject_json ?? undefined,
	refreshToken: row.refresh_token ?? undefined,
	signInMethod: row.sign_in_method ?? undefined,
	user: cloneUser(decodeUser(row.user_json)),
	userAgent: row.user_agent ?? undefined
});

const toUnregisteredSessionData = (
	row: AuthUnregisteredSessionRow
): UnregisteredSessionData => ({
	accessToken: row.access_token ?? undefined,
	expiresAt: row.expires_at_ms,
	oauthSubject: row.oauth_subject_json ?? undefined,
	refreshToken: row.refresh_token ?? undefined,
	sessionInformation: cloneRecord(row.session_information_json ?? undefined),
	userIdentity: cloneRecord(row.user_identity_json ?? undefined)
});

/** Convenience adapter for Neon HTTP. Use createPostgresAuthSessionStore with
 * your existing Drizzle client for Bun SQL, node-postgres, or postgres.js. */
export const createNeonAuthSessionStore = <UserType>(
	databaseUrl: string,
	decodeUser: SessionUserDecoder<UserType>
) =>
	createPostgresAuthSessionStore(
		drizzle({ client: neon(databaseUrl) }),
		decodeUser
	);

const toSessionValues = <UserType>(value: SessionData<UserType>) => ({
	access_token: value.accessToken ?? null,
	authenticated_at_ms: value.authenticatedAt ?? null,
	expires_at_ms: value.expiresAt,
	oauth_subject_json: value.oauthSubject ?? null,
	refresh_token: value.refreshToken ?? null,
	sign_in_method: value.signInMethod ?? null,
	updated_at: new Date(),
	user_agent: value.userAgent ?? null,
	user_json: value.user ?? {}
});

const createSessionsByUser = <UserType, DB extends AnyPgDatabase>(
	db: DB,
	decodeUser: SessionUserDecoder<UserType>,
	getUserId: (user: UserType) => string
) => ({
	listUserSessions: async (userId: string) => {
		// Sessions from before the migration have no user id until they are next
		// saved. They are read and compared here, so revoking never misses one.
		const rows = await db
			.select()
			.from(sessionsByUserTable)
			.where(
				or(
					eq(sessionsByUserTable.user_id, userId),
					isNull(sessionsByUserTable.user_id)
				)
			);

		return rows.flatMap((row) => {
			if (!isUserSessionId(row.id)) return [];
			const session = toSessionData(row, decodeUser);

			return getUserId(session.user) === userId
				? [{ id: row.id, session }]
				: [];
		});
	},
	setSession: async (id: UserSessionId, value: SessionData<UserType>) => {
		const row: Omit<typeof sessionsByUserTable.$inferInsert, 'id'> = {
			...toSessionValues(value),
			user_id: getUserId(value.user)
		};
		await db
			.insert(sessionsByUserTable)
			.values({ id, ...row })
			.onConflictDoUpdate({ set: row, target: sessionsByUserTable.id });
	}
});

export type PostgresSessionStoreOptions<UserType> = {
	/** Saves each session under its user, so listing or ending one person's sessions reads
	 *  only theirs instead of every session. Needs the sessions migration
	 *  `0004_user_id`. */
	getUserId?: (user: UserType) => string;
};

export const createPostgresAuthSessionStore = <
	UserType,
	DB extends AnyPgDatabase
>(
	db: DB,
	decodeUser: SessionUserDecoder<UserType>,
	{ getUserId }: PostgresSessionStoreOptions<UserType> = {}
) => {
	const byUser =
		getUserId === undefined
			? undefined
			: createSessionsByUser(db, decodeUser, getUserId);
	const store: AuthSessionStore<UserType> = {
		deleteExpired: async () => {
			const rows = await db
				.delete(authSessionsTable)
				.where(lt(authSessionsTable.expires_at_ms, Date.now()))
				.returning({ id: authSessionsTable.id });

			return rows.length;
		},
		deleteExpiredUnregistered: async () => {
			const rows = await db
				.delete(authUnregisteredSessionsTable)
				.where(
					lt(authUnregisteredSessionsTable.expires_at_ms, Date.now())
				)
				.returning({ id: authUnregisteredSessionsTable.id });

			return rows.length;
		},
		getSession: async (id) => {
			const [row] = await db
				.select()
				.from(authSessionsTable)
				.where(eq(authSessionsTable.id, id))
				.limit(1);

			return row ? toSessionData(row, decodeUser) : undefined;
		},
		getUnregisteredSession: async (id) => {
			const [row] = await db
				.select()
				.from(authUnregisteredSessionsTable)
				.where(eq(authUnregisteredSessionsTable.id, id))
				.limit(1);

			return row ? toUnregisteredSessionData(row) : undefined;
		},
		listSessionIds: async () => {
			const rows = await db
				.select({ id: authSessionsTable.id })
				.from(authSessionsTable);

			return rows.map((row) => row.id).filter(isUserSessionId);
		},
		listSubjectSessions: async (subject) => {
			const rows = await db
				.select()
				.from(authSessionsTable)
				.where(
					sql`${authSessionsTable.oauth_subject_json} #>> '{}' = ${subject}`
				);

			return rows.flatMap((row) =>
				isUserSessionId(row.id)
					? [{ id: row.id, session: toSessionData(row, decodeUser) }]
					: []
			);
		},
		listUnregisteredSessionIds: async () => {
			const rows = await db
				.select({ id: authUnregisteredSessionsTable.id })
				.from(authUnregisteredSessionsTable);

			return rows.map((row) => row.id).filter(isUserSessionId);
		},
		removeSession: async (id) => {
			await db
				.delete(authSessionsTable)
				.where(eq(authSessionsTable.id, id));
		},
		removeSubjectUnregisteredSessions: async (subject) => {
			await db
				.delete(authUnregisteredSessionsTable)
				.where(
					sql`${authUnregisteredSessionsTable.oauth_subject_json} #>> '{}' = ${subject}`
				);
		},
		removeUnregisteredSession: async (id) => {
			await db
				.delete(authUnregisteredSessionsTable)
				.where(eq(authUnregisteredSessionsTable.id, id));
		},
		setSession: async (id, value) => {
			if (byUser !== undefined) {
				await byUser.setSession(id, value);

				return;
			}
			const row = toSessionValues(value);
			await db
				.insert(authSessionsTable)
				.values({ id, ...row })
				.onConflictDoUpdate({ set: row, target: authSessionsTable.id });
		},
		setUnregisteredSession: async (id, value) => {
			await db
				.insert(authUnregisteredSessionsTable)
				.values({
					access_token: value.accessToken ?? null,
					expires_at_ms: value.expiresAt,
					id,
					oauth_subject_json: value.oauthSubject ?? null,
					refresh_token: value.refreshToken ?? null,
					session_information_json: value.sessionInformation ?? null,
					updated_at: new Date(),
					user_identity_json: value.userIdentity ?? null
				})
				.onConflictDoUpdate({
					set: {
						access_token: value.accessToken ?? null,
						expires_at_ms: value.expiresAt,
						oauth_subject_json: value.oauthSubject ?? null,
						refresh_token: value.refreshToken ?? null,
						session_information_json:
							value.sessionInformation ?? null,
						updated_at: new Date(),
						user_identity_json: value.userIdentity ?? null
					},
					target: authUnregisteredSessionsTable.id
				});
		},
		...(byUser === undefined
			? {}
			: { listUserSessions: byUser.listUserSessions })
	};

	return store;
};
