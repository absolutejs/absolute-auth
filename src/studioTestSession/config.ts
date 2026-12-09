import type { RouteString } from '../types';

/** What a role's own sign-in gets: the test identity, and a way to set the
 *  app's session cookie. Cookies set here are HttpOnly, SameSite=Lax, on `/`,
 *  and last as long as the test session. */
export type StudioTestSignIn = {
	email: string;
	/** When the session ends (epoch ms). */
	expiresAt: number;
	name: string;
	role: string;
	setCookie: (name: string, value: string) => void;
};

/** One role a test account can take, as the app names it. */
export type StudioTestRole = {
	/** What the role can do, in the app's words; shown to the person
	 *  approving the account (for example "Runs teams and sees athletes"). */
	description?: string;
	/** The app's own role name ("coach", "athlete", "admin"). */
	name: string;
	/** For a role the app signs in itself, with its own session rather than
	 *  this package's (a `coach_session_id` beside `user_session_id`): create
	 *  the test account for the role and set its cookie. Without it the role
	 *  gets `provisionTestUser` and a session of this package. */
	signIn?: (input: StudioTestSignIn) => void | Promise<void>;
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
	/** For roles without their own `signIn`: create the test user for this
	 *  role, or return it if it exists, and give it the role. Never set a password: the account must not be able to
	 *  sign in through the app's own forms. */
	provisionTestUser: (input: {
		email: string;
		name: string;
		role: string;
	}) => UserType | Promise<UserType>;
	/** Remove the test users, every role's, including those a role's own
	 *  `signIn` created (the person pressed Remove in Studio). */
	removeTestUsers?: (input: { emails: string[] }) => void | Promise<void>;
	/** Defaults to `/auth/__studio/test-session`. */
	route?: RouteString;
	/** Defaults to 30 minutes. */
	sessionDurationMs?: number;
};
