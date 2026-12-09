import type * as Api from '../../src/index';
import type { Change } from '@absolutejs/changelog';

export const change: Change<typeof Api> = {
	kind: "security",
	summary: "Client ID Metadata Documents and client jwks_uri keys are fetched only from public HTTPS hosts: private, loopback, link-local and cloud-metadata addresses are refused after DNS resolution, the connection is pinned to the checked address, redirects are refused, and bodies are capped while streaming. A client whose jwks_uri is on a private network must register its keys inline as jwks",
	symbols: ["createClientIdMetadataResolver"]
};
