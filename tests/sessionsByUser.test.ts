import { afterAll, beforeAll, expect, test } from 'bun:test';
import { PGlite } from '@electric-sql/pglite';
import { drizzle } from 'drizzle-orm/pglite';
import { blockMigrations } from '../src/migrations';
import { createPostgresAuthSessionStore } from '../src/session/neonStore';
import {
	listUserSessions,
	revokeUserSessions
} from '../src/session/userSessions';
import type { UserSessionId } from '../src/types';

type User = { sub: string };

const LATER = Date.now() + 3_600_000;
const SETUP_MS = 60_000;
const client = new PGlite();
const queries: string[] = [];
const db = drizzle({
	client,
	logger: { logQuery: (query) => queries.push(query) }
});
const getUserId = ({ sub }: User) => sub;
const decodeUser = (value: unknown) => {
	if (typeof value !== 'object' || value === null || !('sub' in value))
		throw new Error('Not a user');

	return { sub: String(value.sub) };
};
const byUser = createPostgresAuthSessionStore(db, decodeUser, { getUserId });
const plain = createPostgresAuthSessionStore(db, decodeUser);
const session = (sub: string) => ({ expiresAt: LATER, user: { sub } });
const newId: () => UserSessionId = () => crypto.randomUUID();

beforeAll(async () => {
	const { migrations } = blockMigrations.sessions;
	const last = migrations.at(-1);
	await client.exec(
		migrations
			.slice(0, -1)
			.map(({ sql }) => sql)
			.join('\n')
	);
	// Saved before the migration, by a store that knows nothing of it.
	await plain.setSession(newId(), session('ann'));
	await plain.setSession(newId(), session('bob'));
	await client.exec(last?.sql ?? '');
}, SETUP_MS);
afterAll(() => client.close());

test('one query finds every session of a user, old ones included', async () => {
	await Promise.all(
		['ann', 'ann', 'bob', 'cat'].map((sub) =>
			byUser.setSession(newId(), session(sub))
		)
	);
	queries.length = 0;
	const found = await listUserSessions({
		authSessionStore: byUser,
		getUserId,
		userId: 'ann'
	});
	expect(queries).toHaveLength(1);
	expect(found).toHaveLength(3);
	expect(found.every(({ session: { user } }) => user.sub === 'ann')).toBe(
		true
	);
	const slow = await listUserSessions({
		authSessionStore: plain,
		getUserId,
		userId: 'ann'
	});
	expect(slow.map(({ id }) => id).sort()).toEqual(
		found.map(({ id }) => id).sort()
	);
});

test("revoking ends all of one user's sessions and nobody else's", async () => {
	await revokeUserSessions({
		authSessionStore: byUser,
		getUserId,
		userId: 'ann'
	});
	const { rows } = await client.query<{ sub: string }>(
		`select user_json ->> 'sub' as sub from auth_sessions order by 1`
	);
	expect(rows.map(({ sub }) => sub)).toEqual(['bob', 'bob', 'cat']);
});

test('a session that changes user moves with it', async () => {
	const id = newId();
	await byUser.setSession(id, session('dee'));
	await byUser.setSession(id, session('eve'));
	expect(await byUser.listUserSessions?.('dee')).toEqual([]);
	expect(await byUser.listUserSessions?.('eve')).toHaveLength(1);
});
