/* Enforcing a member view's mode in an app (`@absolutejs/auth/impersonation`).
 * `startImpersonation` and friends stamp the session; this is the reusable
 * half every app otherwise writes for itself: the request scope, the ghost and
 * sandbox policy, the sandbox's rollback database and its emitter check, and
 * the audit stamp naming who is really acting. The app supplies only its
 * business rules: which routes are controls, which writes only look, which are
 * safe to dry-run, and how consent is read. */
export { createDryRunDatabase, DRY_RUN_MAX_MS } from './dryRunDatabase';
export {
	createMemberViewPolicy,
	type MemberViewDecision,
	memberViewFetch,
	type MemberViewPolicyOptions,
	type MemberViewRefusal,
	type MemberViewRefusalCode
} from './policy';
export {
	currentMemberView,
	impersonationModeOf,
	type MemberView,
	memberViewOf,
	noteMemberView,
	runInMemberViewScope,
	sideEffectsSuppressed,
	stampMemberView
} from './scope';
