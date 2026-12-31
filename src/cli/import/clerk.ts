// Clerk user export importer. Reads the dashboard's CSV (Settings, User exports), which
// carries password digests, or users read from the Backend API as a JSON array, which
// carries their social accounts (see src/import/userExport.ts).

import { readFile } from 'node:fs/promises';
import { toImportResult } from './export';
import type { Importer } from './types';

export const clerkImporter: Importer = {
	source: 'clerk',
	parse: async (path) => toImportResult(await readFile(path, 'utf-8'))
};
