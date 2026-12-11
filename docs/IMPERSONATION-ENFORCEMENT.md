# Enforcing member-view modes

`startImpersonation` (or `startExternalImpersonation`) puts an administrator
into a member's account in one of three modes, and stamps the session:

- **ghost** (`readOnly`): look only.
- **sandbox** (`suppressSideEffects`): act, but nothing persists and nothing
  leaves the app.
- **live**: act for real, named as the administrator in the audit.

The session only carries the mode. `@absolutejs/auth/impersonation` enforces
it, so apps don't each write their own guard. Your app supplies only its
business rules.

| Piece                                     | What it does                                                                                                     |
| ----------------------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| `createMemberViewPolicy`                  | Decides each request: run, refuse (403), or dry-run.                                                             |
| `memberViewFetch`                         | Wraps your fetch (`app.wrap(...)`) to apply the decision in a per-request scope.                                 |
| `createDryRunDatabase`                    | A wrapper over your Drizzle `db` whose writes roll back inside a dry run.                                        |
| `sideEffectsSuppressed()`                 | True in a sandbox view. Check it at every emitter: email, SMS, push, webhooks, paid calls, queued work.          |
| `stampMemberView(event)`                  | Adds `metadata.impersonator` (actor, kind, mode) to audit events during a view.                                  |
| `currentMemberView()`, `noteMemberView()` | Read the view anywhere in the request, or note one learned mid-request (a signed proof from a relaying service). |

## Rules

- Reads (`GET`, `HEAD`, `OPTIONS`) and the view's own controls (`controls`:
  change mode, end) always run.
- **ghost** refuses every other request, except writes you mark `looksOnly`
  (opening a workspace to look).
- **sandbox fails closed.** It runs only writes you mark `sandboxAdmits`,
  inside a dry run, and refuses every other write. Admit a route only when
  everything it does goes through the wrapped database. If it sends an
  email, starts a container or charges a card, the rollback can't undo it.
- **live** runs everything.
- If the person withdraws consent (`consented` returns false), every write
  is refused, whatever the mode.

## Wiring it (Elysia)

```ts file=impersonation/app.ts
import { PGlite } from '@electric-sql/pglite';
import { sql } from 'drizzle-orm';
import { drizzle } from 'drizzle-orm/pglite';
import { Elysia } from 'elysia';
import type { Impersonator } from '@absolutejs/auth';
import {
	createDryRunDatabase,
	createMemberViewPolicy,
	memberViewFetch,
	sideEffectsSuppressed,
	stampMemberView
} from '@absolutejs/auth/impersonation';

// Your own database. Keep `baseDb` for anything that must survive a
// dry run (the audit); give `db` to everything else.
const baseDb = drizzle({ client: new PGlite() });
const { db, dryRun } = createDryRunDatabase(baseDb);

// Your app's own session lookup: the session's impersonator stamp, if any.
declare const impersonatorOf: (
	request: Request
) => Promise<Impersonator | undefined>;

const decide = createMemberViewPolicy({
	controls: (request) =>
		new URL(request.url).pathname.startsWith('/impersonation/'),
	impersonatorOf,
	// Only routes whose every effect goes through `db`.
	sandboxAdmits: (request) =>
		new URL(request.url).pathname === '/settings/name'
});

// Emitters hold back in sandbox; audit events name the administrator.
export const sendEmail = async (to: string) => {
	if (sideEffectsSuppressed()) return { held: true, to };

	return { sent: true, to };
};
export const auditEvent = (kind: string) =>
	stampMemberView({ kind, metadata: {} });

export const app = new Elysia()
	.wrap(memberViewFetch({ decide, dryRun }))
	.post('/settings/name', async () => {
		await db.execute(sql`update settings set name = 'Dana'`);

		return { ok: true };
	});
```

## Traps

- **Keep the audit off the wrapper.** If the audit sink writes through the
  wrapped `db`, a sandbox request's audit rows roll back with it.
- **One connection per dry run**, held for the whole request (at most
  `DRY_RUN_MAX_MS`, then it's rolled back anyway). Admit only short routes.
  The response body is read before the rollback, so streaming routes don't
  belong in sandbox.
- **A failed query aborts the transaction.** Queries after it in the same
  request fail too. Nested `db.transaction()` calls become savepoints.
- **Work queued for later** (a job, a timer) runs outside the request's
  scope, so `sideEffectsSuppressed()` is false there. Suppress at enqueue
  time, inside the request.
