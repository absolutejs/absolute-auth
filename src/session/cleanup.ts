import { describeError, type AuthHealthMonitor } from '../health/monitor';
import { Elysia } from 'elysia';
import { DEFAULT_MAX_SESSIONS, MILLISECONDS_IN_AN_HOUR } from '../constants';
import { isUserSessionId } from '../typeGuards';
import type {
	OnSessionCleanup,
	SessionData,
	SessionRecord,
	UnregisteredSessionData,
	UnregisteredSessionRecord,
	UserSessionId
} from '../types';
import { sessionStore } from './state';
import type { AuthSessionStore } from './types';

type SessionCleanupProps<UserType> = {
	authSessionStore?: AuthSessionStore<UserType>;
	cleanupIntervalMs?: number | false;
	maxSessions?: number;
	onSessionCleanup?: OnSessionCleanup<UserType>;
	/** Records each scheduled sweep for `@absolutejs/auth/health`. */
	health?: AuthHealthMonitor;
};

export const sessionCleanup = <UserType>({
	authSessionStore,
	cleanupIntervalMs = MILLISECONDS_IN_AN_HOUR,
	maxSessions = DEFAULT_MAX_SESSIONS,
	onSessionCleanup,
	health
}: SessionCleanupProps<UserType>) => {
	let intervalId: ReturnType<typeof setInterval> | null = null;
	const sessionState: SessionRecord<UserType> = {};
	const unregisteredSessionState: UnregisteredSessionRecord = {};

	/* The sweep follows the server's own start and stop: Elysia
	 * 2.0.0-rc.0 removed the setup/cleanup lifecycle it ran on. */
	return new Elysia({ name: 'sessionCleanup' })
		.use(sessionStore(sessionState, unregisteredSessionState))
		.onStart(() => {
			if (cleanupIntervalMs === false) return;
			/* A sweep that throws is logged and recorded, never left as an
			 * unhandled rejection: a store that is down for one sweep is
			 * tried again at the next. */
			intervalId = setInterval(async () => {
				const startedAt = Date.now();
				try {
					const evicted = await performCleanup({
						authSessionStore,
						maxSessions,
						onSessionCleanup,
						session: sessionState,
						unregisteredSession: unregisteredSessionState
					});
					health?.recordCleanup({
						durationMs: Date.now() - startedAt,
						evicted,
						ok: true
					});
				} catch (error) {
					console.error(
						'[sessionCleanup] Session sweep failed:',
						error
					);
					health?.recordCleanup({
						durationMs: Date.now() - startedAt,
						error: describeError(error),
						evicted: 0,
						ok: false
					});
				}
			}, cleanupIntervalMs);
		})
		.onStop(() => {
			if (intervalId) {
				clearInterval(intervalId);
				intervalId = null;
			}
		})
		.derive(({ store: { session, unregisteredSession } }) => ({
			cleanupSessions: async () => {
				await performCleanup({
					authSessionStore,
					maxSessions,
					onSessionCleanup,
					session,
					unregisteredSession
				});
			}
		}))
		.as('global');
};

const collectValidSessionEntries = <UserType>(
	session: SessionRecord<UserType>
) => {
	const entries: [UserSessionId, SessionData<UserType>][] = [];
	for (const [key, value] of Object.entries(session)) {
		if (!isUserSessionId(key)) continue;
		entries.push([key, value]);
	}

	return entries;
};

const collectValidUnregisteredEntries = (
	unregisteredSession: UnregisteredSessionRecord
) => {
	const entries: [UserSessionId, UnregisteredSessionData][] = [];
	for (const [key, value] of Object.entries(unregisteredSession)) {
		if (!isUserSessionId(key)) continue;
		entries.push([key, value]);
	}

	return entries;
};

const removeExpiredSessions = <UserType>(
	validEntries: [UserSessionId, SessionData<UserType>][],
	session: SessionRecord<UserType>,
	now: number
) => {
	const removed = new Map<UserSessionId, SessionData<UserType>>();
	for (const [sessionId, userSession] of validEntries) {
		if (userSession.expiresAt >= now) continue;
		removed.set(sessionId, userSession);
		delete session[sessionId];
	}

	return removed;
};

const removeExpiredUnregisteredSessions = (
	validEntries: [UserSessionId, UnregisteredSessionData][],
	unregisteredSession: UnregisteredSessionRecord,
	now: number
) => {
	const removed = new Map<UserSessionId, UnregisteredSessionData>();
	for (const [sessionId, unregSession] of validEntries) {
		if (unregSession.expiresAt >= now) continue;
		removed.set(sessionId, unregSession);
		delete unregisteredSession[sessionId];
	}

	return removed;
};

const evictExcessSessions = <UserType>(
	remainingEntries: [UserSessionId, SessionData<UserType>][],
	session: SessionRecord<UserType>,
	maxSessions: number,
	removedSessions: Map<UserSessionId, SessionData<UserType>>
) => {
	const excessCount = remainingEntries.length - maxSessions;
	if (excessCount <= 0) return 0;

	const sortedByExpiry = remainingEntries.sort(
		([, entryA], [, entryB]) => entryA.expiresAt - entryB.expiresAt
	);
	const toEvict = sortedByExpiry.slice(0, excessCount);

	for (const [key, value] of toEvict) {
		removedSessions.set(key, value);
		delete session[key];
	}

	return toEvict.length;
};

const evictExcessUnregisteredSessions = (
	remainingEntries: [UserSessionId, UnregisteredSessionData][],
	unregisteredSession: UnregisteredSessionRecord,
	maxSessions: number,
	removedUnregisteredSessions: Map<UserSessionId, UnregisteredSessionData>
) => {
	const excessCount = remainingEntries.length - maxSessions;
	if (excessCount <= 0) return 0;

	const sortedByExpiry = remainingEntries.sort(
		([, entryA], [, entryB]) => entryA.expiresAt - entryB.expiresAt
	);
	const toEvict = sortedByExpiry.slice(0, excessCount);

	for (const [key, value] of toEvict) {
		removedUnregisteredSessions.set(key, value);
		delete unregisteredSession[key];
	}

	return toEvict.length;
};

const performRecordCleanup = async <UserType>({
	maxSessions,
	onSessionCleanup,
	session,
	unregisteredSession
}: {
	maxSessions: number;
	onSessionCleanup?: OnSessionCleanup<UserType>;
	session: SessionRecord<UserType>;
	unregisteredSession: UnregisteredSessionRecord;
}) => {
	const now = Date.now();

	const validSessionEntries = collectValidSessionEntries(session);
	const removedSessions = removeExpiredSessions(
		validSessionEntries,
		session,
		now
	);

	const validUnregisteredEntries =
		collectValidUnregisteredEntries(unregisteredSession);
	const removedUnregisteredSessions = removeExpiredUnregisteredSessions(
		validUnregisteredEntries,
		unregisteredSession,
		now
	);

	const remainingEntries = validSessionEntries.filter(
		([key]) => !removedSessions.has(key)
	);
	const evictedSessions = evictExcessSessions(
		remainingEntries,
		session,
		maxSessions,
		removedSessions
	);

	const remainingUnregistered = validUnregisteredEntries.filter(
		([key]) => !removedUnregisteredSessions.has(key)
	);
	const evictedUnregistered = evictExcessUnregisteredSessions(
		remainingUnregistered,
		unregisteredSession,
		maxSessions,
		removedUnregisteredSessions
	);

	try {
		await onSessionCleanup?.({
			removedSessionCount: removedSessions.size,
			removedSessions,
			removedUnregisteredSessionCount: removedUnregisteredSessions.size,
			removedUnregisteredSessions
		});
	} catch (err) {
		console.error('[sessionCleanup] onSessionCleanup handler failed:', err);
	}

	return evictedSessions + evictedUnregistered;
};

const loadStoreSessions = async <UserType>(
	authSessionStore: AuthSessionStore<UserType>
) => {
	const sessionIds = await authSessionStore.listSessionIds?.();
	if (!sessionIds) return null;

	const loaded = await Promise.all(
		sessionIds.map(
			async (sessionId) =>
				[
					sessionId,
					await authSessionStore.getSession(sessionId)
				] as const
		)
	);

	return loaded.filter(
		(entry): entry is [UserSessionId, SessionData<UserType>] =>
			entry[1] !== undefined
	);
};

const loadStoreUnregisteredSessions = async <UserType>(
	authSessionStore: AuthSessionStore<UserType>
) => {
	const sessionIds = await authSessionStore.listUnregisteredSessionIds?.();
	if (!sessionIds) return null;

	const loaded = await Promise.all(
		sessionIds.map(
			async (sessionId) =>
				[
					sessionId,
					await authSessionStore.getUnregisteredSession(sessionId)
				] as const
		)
	);

	return loaded.filter(
		(entry): entry is [UserSessionId, UnregisteredSessionData] =>
			entry[1] !== undefined
	);
};

const selectOverflow = <Entry extends [UserSessionId, { expiresAt: number }]>(
	remainingEntries: Entry[],
	maxSessions: number
) => {
	if (remainingEntries.length <= maxSessions) return [];

	return [...remainingEntries]
		.sort(([, left], [, right]) => left.expiresAt - right.expiresAt)
		.slice(0, remainingEntries.length - maxSessions);
};

const performFastStoreCleanup = async <UserType>(
	authSessionStore: AuthSessionStore<UserType>,
	onSessionCleanup?: OnSessionCleanup<UserType>
) => {
	const removedSessionCount = await authSessionStore.deleteExpired?.();
	if (removedSessionCount === undefined) return false;
	const removedUnregisteredCount =
		(await authSessionStore.deleteExpiredUnregistered?.()) ?? 0;
	if (removedSessionCount > 0 || removedUnregisteredCount > 0) {
		console.info(
			`[sessionCleanup] deleted expired sessions=${removedSessionCount} unregistered=${removedUnregisteredCount}`
		);
	}
	try {
		await onSessionCleanup?.({
			removedSessionCount,
			removedSessions: new Map(),
			removedUnregisteredSessionCount: removedUnregisteredCount,
			removedUnregisteredSessions: new Map()
		});
	} catch (err) {
		console.error('[sessionCleanup] onSessionCleanup handler failed:', err);
	}

	return true;
};

const performStoreCleanup = async <UserType>({
	authSessionStore,
	maxSessions,
	onSessionCleanup
}: {
	authSessionStore: AuthSessionStore<UserType>;
	maxSessions: number;
	onSessionCleanup?: OnSessionCleanup<UserType>;
}) => {
	const now = Date.now();

	// Fast path: a store that can delete expired rows in one indexed query
	// avoids loading EVERY session just to check expiry (the per-hour DB storm).
	// We can't hand the removed session objects to onSessionCleanup here (they
	// were deleted in-store, never loaded), so it fires with empty maps and the
	// exact counts. Overflow eviction is the load-all path
	// below — deleteExpired stores cap per-user sessions at creation time.
	const usedFastPath = await performFastStoreCleanup(
		authSessionStore,
		onSessionCleanup
	);
	if (usedFastPath) return 0;

	const sessionEntries = await loadStoreSessions(authSessionStore);
	const unregisteredEntries =
		await loadStoreUnregisteredSessions(authSessionStore);
	if (!sessionEntries || !unregisteredEntries) {
		return 0;
	}

	const removedSessions = new Map<UserSessionId, SessionData<UserType>>();
	const removedUnregisteredSessions = new Map<
		UserSessionId,
		UnregisteredSessionData
	>();

	const remainingSessions = sessionEntries.filter(([sessionId, session]) => {
		if (session.expiresAt >= now) return true;
		removedSessions.set(sessionId, session);

		return false;
	});
	await Promise.all(
		[...removedSessions.keys()].map((sessionId) =>
			authSessionStore.removeSession(sessionId)
		)
	);

	const remainingUnregistered = unregisteredEntries.filter(
		([sessionId, session]) => {
			if (session.expiresAt >= now) return true;
			removedUnregisteredSessions.set(sessionId, session);

			return false;
		}
	);
	await Promise.all(
		[...removedUnregisteredSessions.keys()].map((sessionId) =>
			authSessionStore.removeUnregisteredSession(sessionId)
		)
	);

	const sessionOverflow = selectOverflow(remainingSessions, maxSessions);
	await Promise.all(
		sessionOverflow.map(([sessionId, session]) => {
			removedSessions.set(sessionId, session);

			return authSessionStore.removeSession(sessionId);
		})
	);

	const unregisteredOverflow = selectOverflow(
		remainingUnregistered,
		maxSessions
	);
	await Promise.all(
		unregisteredOverflow.map(([sessionId, session]) => {
			removedUnregisteredSessions.set(sessionId, session);

			return authSessionStore.removeUnregisteredSession(sessionId);
		})
	);

	try {
		await onSessionCleanup?.({
			removedSessionCount: removedSessions.size,
			removedSessions,
			removedUnregisteredSessionCount: removedUnregisteredSessions.size,
			removedUnregisteredSessions
		});
	} catch (err) {
		console.error('[sessionCleanup] onSessionCleanup handler failed:', err);
	}

	return sessionOverflow.length + unregisteredOverflow.length;
};

const performCleanup = async <UserType>({
	authSessionStore,
	maxSessions,
	onSessionCleanup,
	session,
	unregisteredSession
}: {
	authSessionStore?: AuthSessionStore<UserType>;
	maxSessions: number;
	onSessionCleanup?: OnSessionCleanup<UserType>;
	session: SessionRecord<UserType>;
	unregisteredSession: UnregisteredSessionRecord;
}) => {
	if (authSessionStore)
		return performStoreCleanup({
			authSessionStore,
			maxSessions,
			onSessionCleanup
		});

	return performRecordCleanup({
		maxSessions,
		onSessionCleanup,
		session,
		unregisteredSession
	});
};
