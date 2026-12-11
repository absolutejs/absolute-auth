/* The member view a request is in, for the whole request: who is really
 * acting, and in which mode. `startImpersonation` stamps the session; this is
 * where an app reads it back wherever the request's work goes (audit, emitters,
 * the rollback database) without threading it through every call. */
import { AsyncLocalStorage } from 'node:async_hooks';
import type { ImpersonationMode } from '../impersonationPolicy';
import type { Impersonator } from '../types';

export type MemberView = {
	actorEmail: string | null;
	actorId: string;
	/** The kind of account acting (`startExternalImpersonation`), such as `admin`. */
	actorKind: string | null;
	mode: ImpersonationMode;
};

type Scope = { view?: MemberView };

/* One store per process, even when two copies of the package are installed:
 * an emitter importing one copy must see the scope the other copy opened. */
const STORE_KEY = Symbol.for('@absolutejs/auth/member-view-scope');
const isScopeStorage = (value: unknown): value is AsyncLocalStorage<Scope> =>
	value instanceof AsyncLocalStorage;
const existing: unknown = Reflect.get(globalThis, STORE_KEY);
const scopes = isScopeStorage(existing)
	? existing
	: new AsyncLocalStorage<Scope>();
Reflect.set(globalThis, STORE_KEY, scopes);

/** The member view the current request is in, if any. */
export const currentMemberView = () => scopes.getStore()?.view;

/** The mode a session's impersonator stamp spells with its two flags. */
export const impersonationModeOf = (impersonator: {
	readOnly?: boolean;
	suppressSideEffects?: boolean;
}) => {
	if (impersonator.readOnly) return 'ghost' as const;
	if (impersonator.suppressSideEffects) return 'sandbox' as const;

	return 'live' as const;
};

/** The view a session's impersonator stamp describes. */
export const memberViewOf = (impersonator: Impersonator | undefined) =>
	impersonator
		? {
				actorEmail: impersonator.actorEmail ?? null,
				actorId: impersonator.actorId,
				actorKind: impersonator.actorKind ?? null,
				mode: impersonationModeOf(impersonator)
			}
		: undefined;

/** Notes a view learned partway through a request, such as from a signed
 *  proof a relaying service carries. No-op outside a scope. */
export const noteMemberView = (view: MemberView) => {
	const scope = scopes.getStore();
	if (scope) scope.view = view;
};

/** Runs `run` (one request) in its own scope, holding `view` when it is one. */
export const runInMemberViewScope = <Result>(
	view: MemberView | undefined,
	run: () => Result
) => scopes.run(view ? { view } : {}, run);

/** Whether what the request sends outward (email, SMS, push, notifications,
 *  webhooks, paid calls, queued work) must be held back: true in a sandbox
 *  view. Check it at every emitter. */
export const sideEffectsSuppressed = () =>
	scopes.getStore()?.view?.mode === 'sandbox';

type AppendedAuditEvent = { metadata?: Record<string, unknown> };

/** The audit event as it should be recorded: during a member view it names
 *  who is really acting (`metadata.impersonator`). Stamp before any integrity
 *  hash so the hash covers it. */
export const stampMemberView = <Event extends AppendedAuditEvent>(
	event: Event,
	view = currentMemberView()
) =>
	view
		? {
				...event,
				metadata: { ...event.metadata, impersonator: view }
			}
		: event;
