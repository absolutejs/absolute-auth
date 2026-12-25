import { generateSecureToken, hashToken } from '../crypto';

/* A refresh token is `<lineage>.<secret>`. Every token of one sign-in has the same lineage,
 * and the family id is its hash. A reused token therefore leads straight to its family,
 * with no list of used tokens to keep or search. Family ids are not secret, and knowing one
 * does not give its lineage. Tokens from before 0.122 have no lineage. */
const SEPARATOR = '.';
const LINEAGE_BYTES = 24;
const SECRET_BYTES = 32;

export type RefreshTokenFamilySource = {
	familyId: string;
	/** Absent for a family that started before 0.122, whose tokens stay as they were. */
	lineage?: string;
};

export const createRefreshToken = (lineage?: string) => {
	const secret = generateSecureToken(SECRET_BYTES);

	return lineage === undefined ? secret : `${lineage}${SEPARATOR}${secret}`;
};

/** What a presented token says about itself. `familyId` is only a claim until the token's
 *  hash, or its reuse, is checked against that family. */
export const readRefreshToken = async (token: string) => {
	const split = token.indexOf(SEPARATOR);
	const lineage = split > 0 ? token.slice(0, split) : undefined;

	return {
		familyId: lineage === undefined ? undefined : await hashToken(lineage),
		lineage,
		tokenHash: await hashToken(token)
	};
};
export const startRefreshFamily = async () => {
	const lineage = generateSecureToken(LINEAGE_BYTES);
	const family: RefreshTokenFamilySource = {
		familyId: await hashToken(lineage),
		lineage
	};

	return family;
};
