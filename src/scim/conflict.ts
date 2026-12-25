const CONFLICT_NAME = 'ScimConflictError';

/** Throw this from a create or replace hook when the user or group already exists. The
 *  directory is told so (409, `uniqueness`) and matches it, where another error makes it
 *  retry (500). */
export class ScimConflictError extends Error {
	constructor(message = 'This user or group already exists') {
		super(message);
		this.name = CONFLICT_NAME;
	}
}

/* By name: an app may import the class from another entry point, which has its own copy. */
export const isScimConflict = (error: unknown): error is Error =>
	error instanceof Error && error.name === CONFLICT_NAME;
