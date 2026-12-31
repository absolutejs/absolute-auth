import { readUserExport } from '../../import';
import { detectPasswordHashAlgorithm, type ImportResult } from './types';

/** What the shared reader finds, as the records every importer hands over. */
export const toImportResult = (text: string) => {
	const { people, source } = readUserExport([text]);
	const result: ImportResult = {
		identities: people.flatMap(({ createdAt, id, identities }) =>
			identities.map(({ provider, subject }) => ({
				authProvider: provider,
				createdAtMs: createdAt ?? Date.now(),
				providerSubject: subject,
				userExternalId: id
			}))
		),
		source,
		users: people.map((person) => {
			// An application may check other kinds of hash itself.
			const passwordHash =
				person.passwordHash ?? person.otherPassword?.hash;

			return {
				createdAtMs: person.createdAt ?? Date.now(),
				email: person.email,
				emailVerified: person.emailVerified,
				externalId: person.id,
				familyName: person.familyName,
				givenName: person.givenName,
				passwordHash,
				passwordHashAlgo: detectPasswordHashAlgorithm(passwordHash)
			};
		})
	};

	return result;
};
