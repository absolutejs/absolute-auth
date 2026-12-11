/* What a member view may do, decided once per request, before any route runs.
 * The package knows the modes; the app knows its routes. It says which
 * requests are the view's own controls, which writes only look, and which
 * writes are safe to run and roll back. Everything else follows from the
 * mode:
 *
 * - reads (GET, HEAD, OPTIONS) run in every mode;
 * - ghost refuses every other request;
 * - sandbox runs a write only if the app admits it for a dry run, and then
 *   rolls its database work back, with outward effects held back. It refuses
 *   any other write, so a write nobody marked can never happen for real;
 * - live runs everything, named as the actor's in the audit;
 * - with consent withdrawn, nothing but reads and the view's own controls. */
import type { Impersonator } from '../types';
import { type MemberView, memberViewOf, runInMemberViewScope } from './scope';

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const HTTP_FORBIDDEN = 403;

export type MemberViewRefusalCode =
	| 'consent_withdrawn'
	| 'read_only_impersonation'
	| 'sandbox_not_admitted';

export type MemberViewRefusal = {
	code: MemberViewRefusalCode;
	message: string;
};

export type MemberViewDecision =
	| { kind: 'dry-run'; view: MemberView }
	| { kind: 'refuse'; refusal: MemberViewRefusal; view: MemberView }
	| { kind: 'run'; view: MemberView | undefined };

const DEFAULT_MESSAGES: Record<MemberViewRefusalCode, string> = {
	consent_withdrawn:
		'This person no longer allows support to view their account. End the member view.',
	read_only_impersonation:
		"You're viewing in ghost mode, so nothing changes. Switch to live to act as this person.",
	sandbox_not_admitted:
		"This can't be tried in sandbox mode, because it would reach outside the platform. Switch to live to act as this person."
};

export type MemberViewPolicyOptions = {
	/** The session's impersonator stamp for this request, if it has one. */
	impersonatorOf: (request: Request) => Promise<Impersonator | undefined>;
	/** The view's own controls (change mode, end): always run. */
	controls?: (request: Request) => boolean;
	/** Whether the person viewed still allows it. Checked for every write. */
	consented?: (
		request: Request,
		impersonator: Impersonator
	) => Promise<boolean> | boolean;
	/** Writes that change nothing of theirs (opening a workspace to look):
	 *  run in ghost and sandbox too. */
	looksOnly?: (request: Request) => boolean;
	/** The app's wording, per refusal. */
	messages?: Partial<Record<MemberViewRefusalCode, string>>;
	/** Writes that touch nothing but the database the dry run wraps: run, and
	 *  roll back, in sandbox. Leave out and sandbox refuses every write. */
	sandboxAdmits?: (request: Request) => boolean;
};

export const createMemberViewPolicy = ({
	consented,
	controls,
	impersonatorOf,
	looksOnly,
	messages,
	sandboxAdmits
}: MemberViewPolicyOptions) => {
	const refuse = (code: MemberViewRefusalCode, view: MemberView) =>
		({
			kind: 'refuse',
			refusal: {
				code,
				message: messages?.[code] ?? DEFAULT_MESSAGES[code]
			},
			view
		}) satisfies MemberViewDecision;
	const run = (view: MemberView | undefined) =>
		({ kind: 'run', view }) satisfies MemberViewDecision;

	return async (request: Request) => {
		const impersonator = await impersonatorOf(request);
		const view = memberViewOf(impersonator);
		if (!impersonator || !view) return run(undefined);
		if (SAFE_METHODS.has(request.method) || controls?.(request))
			return run(view);
		if (consented && !(await consented(request, impersonator)))
			return refuse('consent_withdrawn', view);
		if (view.mode === 'live' || looksOnly?.(request)) return run(view);
		if (view.mode === 'ghost')
			return refuse('read_only_impersonation', view);

		return sandboxAdmits?.(request)
			? ({ kind: 'dry-run', view } satisfies MemberViewDecision)
			: refuse('sandbox_not_admitted', view);
	};
};

type Fetch<Rest extends unknown[]> = (
	request: Request,
	...rest: Rest
) => Response | Promise<Response>;

/** Wraps an app's fetch (Elysia: `app.wrap(memberViewFetch(...))`) so each
 *  request runs in its member view's scope, refusals answer 403 before any
 *  route runs, and a sandbox write runs inside `dryRun`. The dry run's body is
 *  read before the rollback, so nothing the handler streams runs after it. */
export const memberViewFetch =
	({
		decide,
		dryRun
	}: {
		decide: (request: Request) => Promise<MemberViewDecision>;
		/** `createDryRunDatabase(db).dryRun`. Without it, sandbox writes are
		 *  refused even when admitted. */
		dryRun?: <Result>(work: () => Promise<Result>) => Promise<Result>;
	}) =>
	<Rest extends unknown[]>(fetch: Fetch<Rest>) =>
	async (request: Request, ...rest: Rest) => {
		const decision = await decide(request);
		if (decision.kind === 'refuse')
			return Response.json(decision.refusal, { status: HTTP_FORBIDDEN });
		if (decision.kind === 'run')
			return runInMemberViewScope(decision.view, async () =>
				fetch(request, ...rest)
			);
		if (!dryRun)
			return Response.json(
				{
					code: 'sandbox_not_admitted',
					message: DEFAULT_MESSAGES.sandbox_not_admitted
				},
				{ status: HTTP_FORBIDDEN }
			);

		return runInMemberViewScope(decision.view, async () =>
			dryRun(async () => {
				const response = await fetch(request, ...rest);
				const body = await response.arrayBuffer();

				return new Response(body, response);
			})
		);
	};
