import type * as Api from '../../src/index';
import type { Change } from '@absolutejs/changelog';

export const change: Change<typeof Api> = {
	kind: "added",
	summary: "createEgressGuardedFetch, isPublicIpAddress and readBoundedBody for fetching URLs a client chose; createClientIdMetadataResolver no longer requires a fetch, defaults to the guarded one, enforces a timeout and a bounded cache, and resolves failures as an unknown client instead of throwing; isClientIdMetadataUrl enforces the canonical https-with-path client_id form; resolveOAuthClient looks a client up the way the OIDC routes do",
	symbols: ["resolveOAuthClient"]
};
