import { PGlite } from '@electric-sql/pglite';
import { describe, expect, test } from 'bun:test';
import { sql } from 'drizzle-orm';
import { drizzle } from 'drizzle-orm/pglite';
import {
	createDryRunDatabase,
	createMemberViewPolicy,
	currentMemberView,
	memberViewFetch,
	noteMemberView,
	runInMemberViewScope,
	sideEffectsSuppressed,
	stampMemberView
} from '../src/impersonation';
import type { Impersonator } from '../src/types';

const stamp = (mode: 'ghost' | 'live' | 'sandbox'): Impersonator => ({
	actorEmail: 'support@example.com',
	actorId: 'admin-1',
	actorKind: 'admin',
	readOnly: mode === 'ghost',
	reason: 'Checking what they see',
	startedAt: 0,
	suppressSideEffects: mode === 'sandbox'
});
const request = (
	method: string,
	path: string,
	mode?: 'ghost' | 'live' | 'sandbox'
) => {
	const headers = new Headers();
	if (mode) headers.set('x-mode', mode);

	return new Request(`https://app.test${path}`, { headers, method });
};
const impersonatorOf = async (incoming: Request) => {
	const mode = incoming.headers.get('x-mode');

	return mode === 'ghost' || mode === 'live' || mode === 'sandbox'
		? stamp(mode)
		: undefined;
};

describe('member view scope', () => {
	test('holds the view for the request only, and marks sandbox suppressed', async () => {
		expect(currentMemberView()).toBeUndefined();
		const view = {
			actorEmail: null,
			actorId: 'admin-1',
			actorKind: null,
			mode: 'sandbox' as const
		};
		await runInMemberViewScope(view, async () => {
			await Promise.resolve();
			expect(currentMemberView()).toEqual(view);
			expect(sideEffectsSuppressed()).toBe(true);
		});
		await runInMemberViewScope({ ...view, mode: 'live' }, async () => {
			expect(sideEffectsSuppressed()).toBe(false);
		});
		expect(currentMemberView()).toBeUndefined();
		expect(sideEffectsSuppressed()).toBe(false);
	});

	test('names who is really acting on audit events, and a view noted mid-request', async () => {
		const view = {
			actorEmail: 'support@example.com',
			actorId: 'admin-1',
			actorKind: 'admin',
			mode: 'live' as const
		};
		const event: { metadata: Record<string, unknown> } = {
			metadata: { a: 1 }
		};
		expect(stampMemberView(event)).toEqual({ metadata: { a: 1 } });
		await runInMemberViewScope(undefined, async () => {
			noteMemberView(view);
			expect(stampMemberView(event)).toEqual({
				metadata: { a: 1, impersonator: view }
			});
		});
		// Outside a scope, noting does nothing.
		noteMemberView(view);
		expect(currentMemberView()).toBeUndefined();
	});
});

describe('member view policy', () => {
	const decide = createMemberViewPolicy({
		impersonatorOf,
		consented: (incoming) => !incoming.url.includes('withdrawn'),
		controls: (incoming) =>
			new URL(incoming.url).pathname.startsWith('/impersonation/'),
		looksOnly: (incoming) => new URL(incoming.url).pathname === '/open',
		sandboxAdmits: (incoming) =>
			new URL(incoming.url).pathname === '/settings'
	});

	test('reads and the view controls always run; no view runs as usual', async () => {
		expect((await decide(request('POST', '/settings'))).kind).toBe('run');
		expect((await decide(request('GET', '/settings', 'ghost'))).kind).toBe(
			'run'
		);
		expect(
			(await decide(request('POST', '/impersonation/end', 'ghost'))).kind
		).toBe('run');
	});

	test('ghost refuses writes except those that only look', async () => {
		const refused = await decide(request('POST', '/settings', 'ghost'));
		expect(refused.kind).toBe('refuse');
		expect(refused.kind === 'refuse' && refused.refusal.code).toBe(
			'read_only_impersonation'
		);
		expect((await decide(request('POST', '/open', 'ghost'))).kind).toBe(
			'run'
		);
	});

	test('sandbox dry-runs only admitted writes and refuses the rest', async () => {
		expect(
			(await decide(request('POST', '/settings', 'sandbox'))).kind
		).toBe('dry-run');
		const refused = await decide(request('POST', '/deploy', 'sandbox'));
		expect(refused.kind === 'refuse' && refused.refusal.code).toBe(
			'sandbox_not_admitted'
		);
	});

	test('live runs every write; withdrawn consent stops every write', async () => {
		expect((await decide(request('POST', '/deploy', 'live'))).kind).toBe(
			'run'
		);
		const refused = await decide(request('POST', '/withdrawn', 'live'));
		expect(refused.kind === 'refuse' && refused.refusal.code).toBe(
			'consent_withdrawn'
		);
	});
});

describe('dry run', () => {
	const setUp = async () => {
		const database = drizzle({ client: new PGlite() });
		await database.execute(sql`create table notes (body text not null)`);

		return { database, ...createDryRunDatabase(database) };
	};
	const count = async (
		database: Awaited<ReturnType<typeof setUp>>['database']
	) =>
		Number(
			(
				await database.execute<{ total: number }>(
					sql`select count(*)::int as total from notes`
				)
			).rows[0]?.total
		);

	test("a dry run's writes are seen inside it and gone after it", async () => {
		const { database, db, dryRun, inDryRun } = await setUp();
		const seen = await dryRun(async () => {
			expect(inDryRun()).toBe(true);
			await db.execute(sql`insert into notes values ('sandbox')`);

			return count(db);
		});
		expect(seen).toBe(1);
		expect(await count(database)).toBe(0);
		await db.execute(sql`insert into notes values ('real')`);
		expect(await count(database)).toBe(1);
	});

	test('a failing dry run rolls back and rethrows', async () => {
		const { database, db, dryRun } = await setUp();
		await expect(
			dryRun(async () => {
				await db.execute(sql`insert into notes values ('sandbox')`);
				throw new Error('handler failed');
			})
		).rejects.toThrow('handler failed');
		expect(await count(database)).toBe(0);
	});

	test('a fetch wrapped for member views refuses, runs, and dry-runs', async () => {
		const { database, db, dryRun } = await setUp();
		const decide = createMemberViewPolicy({
			impersonatorOf,
			sandboxAdmits: (incoming) =>
				new URL(incoming.url).pathname === '/settings'
		});
		const app = memberViewFetch({ decide, dryRun })(async () => {
			await db.execute(sql`insert into notes values ('write')`);

			return Response.json({
				mode: currentMemberView()?.mode ?? null,
				suppressed: sideEffectsSuppressed()
			});
		});

		const ghost = await app(request('POST', '/settings', 'ghost'));
		expect(ghost.status).toBe(403);
		expect(await count(database)).toBe(0);

		const sandbox = await app(request('POST', '/settings', 'sandbox'));
		expect(await sandbox.json()).toEqual({
			mode: 'sandbox',
			suppressed: true
		});
		expect(await count(database)).toBe(0);

		const notAdmitted = await app(request('POST', '/deploy', 'sandbox'));
		expect(notAdmitted.status).toBe(403);

		const live = await app(request('POST', '/deploy', 'live'));
		expect(await live.json()).toEqual({ mode: 'live', suppressed: false });
		expect(await count(database)).toBe(1);

		// Without a dry run, an admitted sandbox write is refused too.
		const refusing = memberViewFetch({ decide })(async () =>
			Response.json({ ran: true })
		);
		expect(
			(await refusing(request('POST', '/settings', 'sandbox'))).status
		).toBe(403);
	});
});
