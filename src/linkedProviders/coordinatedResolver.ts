import {
	createScopedLinkedResolver,
	type LinkedAccountOptions
} from '@absolutejs/linked-providers';
import type { OAuth2ConfigurationOptions } from '../types';
import { oauthRefresh } from './oauthResolver';
export const createCoordinatedOAuthLinkedProviderCredentialResolver = ({
	providersConfiguration,
	...options
}: Omit<LinkedAccountOptions, 'refresh'> & {
	providersConfiguration: OAuth2ConfigurationOptions;
}) => {
	const refresh = oauthRefresh(providersConfiguration);

	return createScopedLinkedResolver({
		...options,
		refresh: async (grant) => (await refresh(grant)).grant
	});
};
