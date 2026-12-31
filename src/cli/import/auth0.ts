// Auth0 user export importer. Reads the export job's NDJSON or CSV and the Import / Export
// extension's file (see src/import/userExport.ts). Password hashes only come from Auth0's
// support, in a file of their own; merge them into each user as `password_hash`.

import { readFile } from 'node:fs/promises';
import { toImportResult } from './export';
import type { Importer } from './types';

export const auth0Importer: Importer = {
	source: 'auth0',
	parse: async (path) => toImportResult(await readFile(path, 'utf-8'))
};
