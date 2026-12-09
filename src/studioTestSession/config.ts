import type { RouteString } from '../types';

/** One role a test account can take, as the app names it. */
export type StudioTestRole = {
	/** What the role can do, in the app's words; shown to the person
	 *  approving the account (for example "Runs teams and sees athletes"). */
	description?: string;
	/** The app's own role name ("coach", "athlete", "admin"). */
	name: string;
};

/**
 * Lets AbsoluteJS Studio sign its AI into the app under development as a
 * test account, after the person approves it, so the AI can see pages behind
 * sign-in. Mounted only when the process is not production and Studio has
 * given it a key (`ABSOLUTE_STUDIO_TEST_SESSION_KEY`, at least 32
 * characters); a deployed app never has the route.
 *
 * The route can only ever act on test identities the package names itself
 * (`studio-ai+<role>@studio-test.invalid`), one per role. It never takes an
 * email, a user id or anything else that could name a real person.
 */
export type StudioTestSessionConfig<UserType> = {
	/** The roles a test account may take. The first is the default. */
	roles: StudioTestRole[];
	/** Create the test user for this role, or return it if it exists, and
	 *  give it the role. Never set a password: the account must not be able to
	 *  sign in through the app's own forms. */
	provisionTestUser: (input: {
		email: string;
		name: string;
		role: string;
	}) => UserType | Promise<UserType>;
	/** Remove the test users (the person pressed Remove in Studio). */
	removeTestUsers?: (input: { emails: string[] }) => void | Promise<void>;
	/** Defaults to `/auth/__studio/test-session`. */
	route?: RouteString;
	/** Defaults to 30 minutes. */
	sessionDurationMs?: number;
};
