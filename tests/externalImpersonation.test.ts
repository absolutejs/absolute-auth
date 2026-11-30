import { describe, expect, test } from 'bun:test';
import { Elysia, t } from 'elysia';
import type { AuditEvent } from '../src/audit/types';
import { loadSessionFromSource } from '../src/session/access';
import {
	changeExternalImpersonationMode,
	endImpersonation,
	type ExternalImpersonationActor,
	ImpersonationError,
	startExternalImpersonation
} from '../src/session/impersonation';
import { createInMemoryAuthSessionStore } from '../src/session/inMemoryStore';
import { promoteToSession } from '../src/session/promote';
import { sessionStore } from '../src/session/state';
import { userSessionIdTypebox } from '../src/typebox';

/* An application's own administrator (not a member) viewing a member's
 * account: the same policy as a member actor, with the actor vouched for by
 * the application's own admin session. */

type Member = { email: string; sub: string };
const HOUR_MS = 3_600_000;
const target: Member = { email: 'lindsey@example.test', sub: 'member-1' };
const own: Member = { email: 'alex@example.test', sub: 'member-own' };
const cookieSchema = {
	cookie: t.Cookie({ user_session_id: userSessionIdTypebox })
};
const ActorBody = t.Object({
	authenticatedAgoMs: t.Number(),
	expiresInMs: t.Number(),
	id: t.String(),
	mode: t.Optional(
		t.Union([t.Literal('ghost'), t.Literal('sandbox'), t.Literal('live')])
	),
	reason: t.Optional(t.String())
});
const actorOf = (body: {
	authenticatedAgoMs: number;
	expiresInMs: number;
	id: string;
}): ExternalImpersonationActor => ({
	authenticatedAt: Date.now() - body.authenticatedAgoMs,
	email: 'support@absolutejs.test',
	expiresAt: Date.now() + body.expiresInMs,
	id: body.id,
	kind: 'admin'
});
const refusal = (error: unknown) =>
	error instanceof ImpersonationError
		? { code: error.code }
		: { code: 'unexpected' };

const buildApp = () => {
	const authSessionStore = createInMemoryAuthSessionStore<Member>();
	const events: AuditEvent[] = [];
	const emit = (event: AuditEvent) => {
		events.push(event);
	};
	const getUserId = (user: Member) => user.sub;
	const app = new Elysia()
		.use(sessionStore<Member>())
		.post(
			'/own',
			cookieSchema,
			async ({ cookie: { user_session_id }, store: { session } }) => {
				await promoteToSession({
					authSessionStore,
					cookie: user_session_id,
					inMemorySession: session,
					sessionDurationMs: HOUR_MS,
					user: own
				});

				return { ok: true };
			}
		)
		.post(
			'/start',
			{ ...cookieSchema, body: ActorBody },
			async ({ body, cookie: { user_session_id }, store: { session } }) =>
				startExternalImpersonation({
					actor: actorOf(body),
					authSessionStore,
					cookie: user_session_id,
					emit,
					getUserId,
					inMemorySession: session,
					reason:
						body.reason ??
						'Investigating Studio disconnects for this member',
					user: target,
					authorize: (actor) => actor.kind === 'admin'
				}).then(() => ({ ok: true }), refusal)
		)
		.post(
			'/mode',
			{ ...cookieSchema, body: ActorBody },
			async ({ body, cookie: { user_session_id }, store: { session } }) =>
				changeExternalImpersonationMode({
					actor: actorOf(body),
					authSessionStore,
					cookie: user_session_id,
					emit,
					getUserId,
					inMemorySession: session,
					mode: body.mode ?? 'ghost',
					authorize: () => true
				}).then((result) => result, refusal)
		)
		.post(
			'/end',
			cookieSchema,
			async ({ cookie: { user_session_id }, store: { session } }) =>
				endImpersonation({
					authSessionStore,
					cookie: user_session_id,
					emit,
					getUserId,
					inMemorySession: session
				})
		)
		.get(
			'/whoami',
			cookieSchema,
			async ({ cookie: { user_session_id }, store: { session } }) => {
				const current = await loadSessionFromSource({
					authSessionStore,
					session,
					userSessionId: user_session_id.value
				});

				return {
					expiresAt: current?.expiresAt ?? null,
					impersonator: current?.impersonator ?? null,
					member: current?.user.sub ?? null
				};
			}
		);

	return { app, events };
};

/* A browser: keeps the session cookie between requests. */
const browser = (app: ReturnType<typeof buildApp>['app']) => {
	let cookie = '';
	const call = async (path: string, body?: Record<string, unknown>) => {
		const response = await app.handle(
			new Request(
				`http://auth.test${path}`,
				body
					? {
							body: JSON.stringify(body),
							headers: {
								'content-type': 'application/json',
								cookie
							},
							method: 'POST'
						}
					: { headers: { cookie } }
			)
		);
		const set = response.headers.get('set-cookie');
		if (set) cookie = set.split(';')[0] ?? '';

		return response.json();
	};

	return { call, cookie: () => cookie };
};
const fresh = { authenticatedAgoMs: 0, expiresInMs: 8 * HOUR_MS, id: '7' };

describe('impersonation by an actor outside member sessions', () => {
	test('starts in ghost mode, stamped with the namespaced actor and audited', async () => {
		const { app, events } = buildApp();
		const tab = browser(app);

		expect(await tab.call('/start', fresh)).toEqual({ ok: true });
		const who = await tab.call('/whoami');
		expect(who.member).toBe('member-1');
		expect(who.impersonator).toMatchObject({
			actorEmail: 'support@absolutejs.test',
			actorId: 'admin:7',
			actorKind: 'admin',
			readOnly: true,
			suppressSideEffects: false
		});
		expect(events.map((event) => event.type)).toEqual([
			'impersonation_started'
		]);
	});

	test('refuses a stale sign-in, a missing reason and an expired actor', async () => {
		const { app } = buildApp();

		expect(
			await browser(app).call('/start', {
				...fresh,
				authenticatedAgoMs: HOUR_MS
			})
		).toEqual({ code: 'reauthentication_required' });
		expect(
			await browser(app).call('/start', { ...fresh, reason: 'x' })
		).toEqual({ code: 'impersonation_reason_invalid' });
		expect(
			await browser(app).call('/start', { ...fresh, expiresInMs: -1 })
		).toEqual({ code: 'authentication_required' });
	});

	test('never nests, and ending returns the browser to the member session it had', async () => {
		const { app } = buildApp();
		const tab = browser(app);
		await tab.call('/own', {});
		const ownCookie = tab.cookie();
		await tab.call('/start', fresh);

		expect(await tab.call('/start', fresh)).toEqual({
			code: 'impersonation_nested'
		});
		expect(await tab.call('/end', {})).toEqual({ restored: true });
		expect(tab.cookie()).toBe(ownCookie);
		expect((await tab.call('/whoami')).member).toBe('member-own');
	});

	test('only the same actor may change the mode, and sandbox or live needs a recent sign-in', async () => {
		const { app } = buildApp();
		const tab = browser(app);
		await tab.call('/start', fresh);

		expect(
			await tab.call('/mode', { ...fresh, id: '8', mode: 'live' })
		).toEqual({ code: 'authentication_required' });
		expect(
			await tab.call('/mode', {
				...fresh,
				authenticatedAgoMs: HOUR_MS,
				mode: 'sandbox'
			})
		).toEqual({ code: 'reauthentication_required' });
		expect(await tab.call('/mode', { ...fresh, mode: 'sandbox' })).toEqual({
			mode: 'sandbox',
			readOnly: false,
			suppressSideEffects: true
		});
	});

	test("the member view ends no later than the actor's own session", async () => {
		const { app } = buildApp();
		const tab = browser(app);
		const expiresInMs = 10 * 60_000;
		await tab.call('/start', { ...fresh, expiresInMs });

		expect((await tab.call('/whoami')).expiresAt).toBeLessThanOrEqual(
			Date.now() + expiresInMs
		);
	});
});
