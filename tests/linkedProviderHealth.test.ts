import { afterEach, beforeEach, describe, expect, test } from 'bun:test';
import type {
	LinkedProviderBinding,
	LinkedProviderGrant
} from '@absolutejs/linked-providers';
import {
	clearLinkedProvidersHealthLog,
	createLinkedProvidersHealthChecks,
	type LinkedProvidersHealthCheckName
} from '@absolutejs/linked-providers/health';
import {
	createEncryptedLinkedProviderGrantStore,
	createInMemoryLinkedProviderStores,
	createLinkedProviderCredentialResolver,
	createSecretCipher
} from '../src';

const grant: LinkedProviderGrant = {
	accessTokenCiphertext: 'access-1',
	authProviderKey: 'google',
	createdAt: 1,
	expiresAt: 0,
	grantedScopes: [],
	id: 'grant-1',
	ownerRef: 'user-1',
	providerFamily: 'google',
	providerSubject: 'account-1',
	refreshTokenCiphertext: 'refresh-1',
	status: 'active',
	updatedAt: 1
};
const binding: LinkedProviderBinding = {
	availableScopes: [],
	connectorProvider: 'gmail',
	createdAt: 1,
	externalAccountId: 'account-1',
	externalAccountType: 'mailbox',
	grantId: 'grant-1',
	id: 'binding-1',
	status: 'active',
	updatedAt: 1
};

const KEY_BYTES = 32;
const ORIGINAL_KEY_BYTE = 7;
const ROTATED_KEY_BYTE = 9;
const keyFilledWith = (byte: number) =>
	Buffer.alloc(KEY_BYTES, byte).toString('base64url');

beforeEach(() => clearLinkedProvidersHealthLog());
afterEach(() => clearLinkedProvidersHealthLog());

const run = async (name: LinkedProvidersHealthCheckName) => {
	const check = createLinkedProvidersHealthChecks({ graceMs: 0 }).find(
		(entry) => entry.name === name
	);
	if (!check) throw new Error(`no check ${name}`);

	return check.check();
};
const resolverRefreshingWith = (message: string) => {
	const stores = createInMemoryLinkedProviderStores({
		bindings: [binding],
		grants: [grant]
	});

	return createLinkedProviderCredentialResolver({
		synthetic: true,
		...stores,
		loadAccessTokenLease: (stored) => ({
			accessToken: stored.accessTokenCiphertext ?? '',
			expiresAt: stored.expiresAt,
			grantedScopes: stored.grantedScopes
		}),
		refreshAccessTokenLease: () => {
			throw new Error(message);
		}
	});
};
const leaseFrom = async (
	resolver: ReturnType<typeof resolverRefreshingWith>
) => {
	const credential = await resolver.resolveCredential({
		connectorProvider: 'gmail',
		ownerRef: 'user-1',
		purpose: 'agent_action'
	});
	if (!credential) throw new Error('no credential');
	await Promise.resolve(resolver.getAccessToken(credential)).catch(
		() => undefined
	);
};

describe('linked provider health', () => {
	test('a misconfigured provider client fails tokens at once', async () => {
		await leaseFrom(resolverRefreshingWith('invalid_client'));
		expect(await run('linked_providers_tokens')).toMatchObject({
			observed: { failing: ['gmail'] },
			status: 'fail'
		});
	});

	test('an account holder revoking access never counts', async () => {
		await leaseFrom(resolverRefreshingWith('invalid_grant'));
		expect((await run('linked_providers_tokens')).status).toBe('pass');
	});

	test('a cipher that cannot open stored tokens fails encryption at once', async () => {
		const { grantStore: raw } = createInMemoryLinkedProviderStores();
		await createEncryptedLinkedProviderGrantStore({
			cipher: createSecretCipher(keyFilledWith(ORIGINAL_KEY_BYTE)),
			store: raw
		}).saveGrant(grant);
		const rotated = createEncryptedLinkedProviderGrantStore({
			cipher: createSecretCipher(keyFilledWith(ROTATED_KEY_BYTE)),
			store: raw
		});
		await rotated.getGrant('grant-1').catch(() => undefined);
		expect(await run('linked_providers_encryption')).toMatchObject({
			observed: { failing: ['decrypt'] },
			status: 'fail'
		});
	});
});
