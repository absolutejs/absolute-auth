import {
	createPostgresKnownDeviceStore,
	createPostgresLoginHistoryStore
} from '../src/adaptive/postgresStores';
import {
	createPostgresAgentDelegationStore,
	createPostgresAgentIdentityRegistrationStore,
	createPostgresAgentRegistrationStore
} from '../src/agents/postgresStores';
import {
	createPostgresAccessTokenStore,
	createPostgresApiClientStore,
	createPostgresApiKeyStore
} from '../src/apikeys/postgresStores';
import { createPostgresAuditSink } from '../src/audit/postgresAuditStore';
import { createPostgresCredentialStore } from '../src/credentials/postgresCredentialStore';
import { createPostgresWarrantStore } from '../src/fga/postgresStores';
import { createPostgresIdentityStore } from '../src/identities/postgresIdentityStore';
import { createPostgresLockoutStore } from '../src/lockout/postgresLockoutStore';
import { createPostgresMfaStore } from '../src/mfa/postgresMfaStore';
import { createPostgresSmsChallengeStore } from '../src/mfa/scopedSmsStore';
import {
	createPostgresAuthorizationCodeStore,
	createPostgresBackchannelAuthStore,
	createPostgresClientAssertionJtiStore,
	createPostgresClientRegistrationTokenStore,
	createPostgresDeviceAuthorizationStore,
	createPostgresInitialAccessTokenStore,
	createPostgresLogoutDeliveryStore,
	createPostgresOAuthClientStore,
	createPostgresOidcRefreshTokenStore,
	createPostgresPushedAuthorizationRequestStore,
	createPostgresSocketTicketStore
} from '../src/oidc/postgresStores';
import { createPostgresOrganizationStore } from '../src/organizations/postgresOrganizationStore';
import { createPostgresPasswordlessTokenStore } from '../src/passwordless/postgresPasswordlessTokenStore';
import { createPostgresSetupSessionStore } from '../src/portal/postgresSetupSessionStore';
import { createPostgresRoleStore } from '../src/roles/postgresRoleStore';
import { createPostgresScimTokenStore } from '../src/scim/postgresScimTokenStore';
import { createPostgresAuthSessionStore } from '../src/session/neonStore';
import { createPostgresSamlServiceProviderStore } from '../src/sso/postgresSamlServiceProviderStore';
import { createPostgresSsoConnectionStore } from '../src/sso/postgresSsoConnectionStore';
import { createPostgresSamlAssertionStore } from '../src/sso/samlAssertionStore';
import type { AnyPgDatabase } from '../src/stores/postgres';
import { createPostgresVaultStore } from '../src/vault/postgresVaultStore';
import {
	createPostgresCredentialNonceStore,
	createPostgresCredentialOfferStore,
	createPostgresPresentationRequestStore
} from '../src/vc/postgresVcStores';
import { createPostgresWebAuthnChallengeStore } from '../src/webauthn/challengeStore';
import { createPostgresWebAuthnCredentialStore } from '../src/webauthn/postgresWebAuthnCredentialStore';
import { createPostgresWebhookDeliveryStore } from '../src/webhooks/postgresStore';

/** What each store is asked to do. Every tenant uses the same emails, ids and token
 *  hashes; `mark` is the only difference, so a row from the wrong tenant shows. */
export type Call = [method: string, ...args: unknown[]];
export type StoreScript = {
	create: (db: AnyPgDatabase) => object;
	/** Rows both tenants hold before anything is changed. */
	seed: (mark: string) => Call[];
	/** Everything else the store can do, run for one tenant only. */
	use: (mark: string) => Call[];
};

const NOW = Date.now();
const LATER = NOW + 3_600_000;
const PAST = NOW - 3_600_000;
const USER = 'user-1';
const SUBJECT = 'subject-1';
const EMAIL = 'same@example.com';
const LIVE = '11111111-1111-4111-8111-111111111111';
const EXPIRED = '22222222-2222-4222-8222-222222222222';

const each = (ids: string[], build: (id: string) => Call) => ids.map(build);
const eachMany = (ids: string[], build: (id: string) => Call[]) =>
	ids.flatMap(build);

const refresh = (mark: string, tokenHash: string, familyId: string) => ({
	audience: mark,
	claims: { mark },
	clientId: 'client-1',
	createdAt: NOW,
	expiresAt: LATER,
	familyId,
	scopes: [mark],
	tokenHash,
	userId: USER
});
const code = (mark: string, codeHash: string, clientId = 'client-1') => ({
	clientId,
	codeChallenge: mark,
	codeHash,
	createdAt: NOW,
	expiresAt: LATER,
	redirectUri: 'https://a.example',
	scopes: [mark],
	userId: USER
});
const device = (mark: string, id: string, clientId = 'client-1') => ({
	clientId,
	createdAt: NOW,
	deviceCodeHash: id,
	expiresAt: LATER,
	intervalSeconds: 5,
	scopes: [mark],
	status: 'pending',
	userCode: `code-${id}`,
	userSub: USER
});
const enrollment = (mark: string, userId = USER) => ({
	backupCodeHashes: ['b1', 'b2'],
	createdAt: NOW,
	factors: [
		{
			id: 'f1',
			label: mark,
			phone: '+15550100',
			type: 'sms',
			verified: true
		}
	],
	smsFailedAttempts: 0,
	smsPhone: '+15550100',
	smsVerified: true,
	totpFailedAttempts: 0,
	totpSecretCiphertext: mark,
	totpVerified: true,
	updatedAt: NOW,
	userId
});
const agentIdentity = (mark: string) => ({
	agentId: 'agent-1',
	claimAttempt: {
		attempts: 0,
		email: EMAIL,
		expiresAt: LATER,
		tokenHash: 'attempt-1',
		userCodeHash: 'uc'
	},
	claimExpiresAt: LATER,
	claimTokenHash: 'claim-1',
	createdAt: NOW,
	expiresAt: LATER,
	kind: 'identity_assertion',
	loginHint: mark,
	registrationId: 'reg-1',
	status: 'pending',
	updatedAt: NOW,
	upstream: { clientId: 'c', issuer: 'https://i.example', subject: 's' },
	version: 1
});
const invitation = (mark: string, id: string) => ({
	createdAt: NOW,
	email: EMAIL,
	expiresAt: LATER,
	invitationId: id,
	message: mark,
	organizationId: 'org-1',
	roles: [mark],
	state: 'pending',
	tokenHash: `t-${id}`
});
const membership = (mark: string, userId: string) => ({
	createdAt: NOW,
	organizationId: 'org-1',
	roles: [mark],
	status: 'active',
	updatedAt: NOW,
	userId
});
const warrant = (mark: string) => ({
	relation: 'viewer',
	resourceId: 'doc-1',
	resourceType: 'doc',
	subjectId: mark,
	subjectType: 'user'
});
const event = (mark: string, id: string) => ({
	attempts: 1,
	createdAt: NOW,
	endpointUrl: 'https://a.example',
	envelope: {
		createdAt: NOW,
		data: { at: NOW, metadata: { mark }, type: 'logout' },
		id,
		type: 'logout'
	},
	lastError: mark
});
const passkey = (mark: string, id: string) => ({
	counter: 1,
	createdAt: NOW,
	credentialId: id,
	name: mark,
	publicKey: mark,
	transports: ['usb'],
	userId: USER
});
const challenge = (mark: string, id: string) => ({
	challenge: mark,
	expiresAt: LATER,
	id,
	purpose: 'registration',
	userId: USER
});

export const storeScripts: Record<string, StoreScript> = {
	accessTokens: {
		create: createPostgresAccessTokenStore,
		seed: (mark) =>
			each(['1', '2', '3'], (id) => [
				'saveToken',
				{
					clientId: 'c',
					createdAt: NOW,
					expiresAt: id === '3' ? PAST : LATER,
					hashedToken: `h-${id}`,
					scopes: [mark],
					tokenId: id
				}
			]),
		use: (mark) => [
			['findByHashedToken', 'h-1'],
			[
				'saveToken',
				{
					clientId: 'c2',
					createdAt: NOW,
					expiresAt: LATER,
					hashedToken: 'h-1',
					scopes: [mark, 'new'],
					tokenId: '1'
				}
			],
			['findByHashedToken', 'h-1'],
			['deleteToken', '2'],
			['findByHashedToken', 'h-2'],
			['deleteExpired', NOW],
			['findByHashedToken', 'h-3']
		]
	},
	agentDelegations: {
		create: createPostgresAgentDelegationStore,
		seed: (mark) => [
			[
				'saveDelegation',
				{
					agentId: 'a',
					createdAt: NOW,
					delegationId: 'd-1',
					scopes: [mark],
					status: 'active',
					updatedAt: NOW,
					userId: USER
				}
			]
		],
		use: (mark) => [
			['findActiveDelegation', { agentId: 'a', userId: USER }],
			['listDelegations'],
			['listDelegations', 'a'],
			[
				'saveDelegation',
				{
					agentId: 'a',
					createdAt: NOW,
					delegationId: 'd-1',
					scopes: [mark],
					status: 'revoked',
					updatedAt: NOW,
					userId: USER
				}
			],
			['findByDelegationId', 'd-1'],
			['findActiveDelegation', { agentId: 'a', userId: USER }]
		]
	},
	agentIdentities: {
		create: createPostgresAgentIdentityRegistrationStore,
		seed: (mark) => [['create', agentIdentity(mark)]],
		use: (mark) => [
			['create', agentIdentity(mark)],
			['findByAgentId', 'agent-1'],
			['findByAttemptTokenHash', 'attempt-1'],
			['findByClaimTokenHash', 'claim-1'],
			[
				'findByUpstreamIdentity',
				{ clientId: 'c', issuer: 'https://i.example', subject: 's' }
			],
			[
				'replace',
				{
					...agentIdentity(mark),
					status: 'claimed',
					userId: USER,
					version: 2
				},
				1
			],
			['replace', { ...agentIdentity(mark), version: 2 }, 1],
			['findByRegistrationId', 'reg-1']
		]
	},
	agentRegistrations: {
		create: createPostgresAgentRegistrationStore,
		seed: (mark) => [
			[
				'saveRegistration',
				{
					agentId: 'a',
					allowedScopes: ['x'],
					clientId: 'c',
					createdAt: NOW,
					name: mark,
					status: 'active',
					updatedAt: NOW
				}
			]
		],
		use: (mark) => [
			['findByAgentId', 'a'],
			['findByClientId', 'c'],
			[
				'saveRegistration',
				{
					agentId: 'a',
					allowedScopes: ['y'],
					clientId: 'c',
					createdAt: NOW,
					name: `${mark}2`,
					status: 'revoked',
					updatedAt: NOW
				}
			],
			['listRegistrations']
		]
	},
	apiClients: {
		create: createPostgresApiClientStore,
		seed: (mark) =>
			each(['1', '2'], (id) => [
				'saveClient',
				{
					clientId: id,
					createdAt: NOW,
					hashedSecret: mark,
					name: mark,
					ownerId: 'o',
					scopes: []
				}
			]),
		use: (mark) => [
			['findClient', '1'],
			['listClients'],
			['listClients', 'o'],
			[
				'saveClient',
				{
					clientId: '1',
					createdAt: NOW,
					hashedSecret: `${mark}2`,
					name: mark,
					ownerId: 'o',
					scopes: ['n']
				}
			],
			['deleteClient', '2'],
			['listClients']
		]
	},
	apiKeys: {
		create: createPostgresApiKeyStore,
		seed: (mark) =>
			each(['1', '2'], (id) => [
				'saveKey',
				{
					createdAt: NOW,
					hashedKey: `h-${id}`,
					keyId: id,
					name: mark,
					ownerId: 'o',
					prefix: 'p',
					scopes: []
				}
			]),
		use: (mark) => [
			['findByHashedKey', 'h-1'],
			['listKeys'],
			['listKeys', 'o'],
			['touchKey', '1', NOW],
			[
				'saveKey',
				{
					createdAt: NOW,
					hashedKey: 'h-1',
					keyId: '1',
					name: `${mark}2`,
					ownerId: 'o',
					prefix: 'p',
					scopes: []
				}
			],
			['deleteKey', '2'],
			['listKeys']
		]
	},
	assertionIds: {
		create: createPostgresClientAssertionJtiStore,
		seed: () => [['recordIfFresh', 'c', 'jti-1', LATER]],
		use: () => [
			['recordIfFresh', 'c', 'jti-1', LATER],
			['recordIfFresh', 'c', 'jti-2', LATER]
		]
	},
	audit: {
		create: createPostgresAuditSink,
		seed: (mark) => [
			[
				'append',
				{
					at: PAST,
					id: `${mark}-out`,
					metadata: { mark },
					type: 'logout',
					userId: USER
				}
			],
			[
				'append',
				{
					at: NOW,
					id: `${mark}-in`,
					metadata: { mark },
					type: 'register',
					userId: USER
				}
			]
		],
		use: () => [
			['list'],
			['list', { userId: USER }],
			['prune', NOW],
			['list']
		]
	},
	authorizationCodes: {
		create: createPostgresAuthorizationCodeStore,
		seed: (mark) => [
			['saveCode', code(mark, '1')],
			['saveCode', code(mark, '2')],
			['saveCode', code(mark, '3', 'client-2')]
		],
		use: () => [
			['consumeCode', '1'],
			['consumeCode', '1'],
			['deleteForUserClient', USER, 'client-1'],
			['deleteForClient', 'client-2'],
			['consumeCode', '3']
		]
	},
	backchannel: {
		create: createPostgresBackchannelAuthStore,
		seed: (mark) =>
			each(['1', '2'], (id) => [
				'saveBackchannelAuth',
				{
					authReqId: id,
					bindingMessage: mark,
					clientId: 'c',
					createdAt: NOW,
					expiresAt: LATER,
					intervalSeconds: 5,
					scopes: [],
					status: 'pending',
					userSub: USER
				}
			]),
		use: () => [
			['findByAuthReqId', '1'],
			['recordPoll', '1', NOW],
			['updateStatus', '1', 'approved', USER],
			['findByAuthReqId', '1'],
			['deleteByAuthReqId', '2'],
			['findByAuthReqId', '2']
		]
	},
	clientTokens: {
		create: createPostgresClientRegistrationTokenStore,
		seed: () =>
			each(['1', '2'], (id) => [
				'saveToken',
				{ clientId: `c-${id}`, createdAt: NOW, tokenHash: id }
			]),
		use: () => [
			['findByTokenHash', '1'],
			['deleteByClientId', 'c-1'],
			['findByTokenHash', '1'],
			['deleteForClient', 'c-2'],
			['findByTokenHash', '2']
		]
	},
	credentials: {
		create: createPostgresCredentialStore,
		seed: (mark) => [
			[
				'saveCredential',
				{
					createdAt: NOW,
					email: EMAIL,
					emailVerified: false,
					passwordHash: mark,
					status: 'active',
					updatedAt: NOW,
					userId: USER
				}
			],
			[
				'saveResetToken',
				{ email: EMAIL, expiresAt: LATER, tokenHash: 'r1' }
			],
			[
				'saveVerificationToken',
				{ email: EMAIL, expiresAt: LATER, tokenHash: 'v1' }
			]
		],
		use: (mark) => [
			['getCredentialByEmail', EMAIL],
			[
				'saveResetToken',
				{ email: EMAIL, expiresAt: LATER, tokenHash: 'r2' }
			],
			['consumeResetToken', 'r1'],
			['consumeResetToken', 'r2'],
			['consumeVerificationToken', 'v1'],
			['consumeVerificationToken', 'v1'],
			[
				'saveCredential',
				{
					createdAt: NOW,
					email: EMAIL,
					emailVerified: false,
					passwordHash: `${mark}2`,
					status: 'active',
					updatedAt: NOW,
					userId: USER
				}
			],
			['setEmailVerified', EMAIL],
			['getCredentialByEmail', EMAIL]
		]
	},
	deviceCodes: {
		create: createPostgresDeviceAuthorizationStore,
		seed: (mark) => [
			['saveDeviceAuthorization', device(mark, '1')],
			['saveDeviceAuthorization', device(mark, '2')],
			['saveDeviceAuthorization', device(mark, '3', 'client-2')],
			['saveDeviceAuthorization', device(mark, '4', 'client-3')]
		],
		use: () => [
			['findByDeviceCodeHash', '1'],
			['findByUserCode', 'code-1'],
			['updateStatus', '1', 'approved', USER],
			['findByDeviceCodeHash', '1'],
			['deleteByDeviceCodeHash', '1'],
			['deleteForUserClient', USER, 'client-1'],
			['deleteForClient', 'client-2'],
			['findByUserCode', 'code-3'],
			['findByUserCode', 'code-4']
		]
	},
	devices: {
		create: createPostgresKnownDeviceStore,
		seed: (mark) => [
			[
				'saveDevice',
				{
					deviceId: 'd',
					firstSeenAt: NOW,
					label: mark,
					lastSeenAt: NOW,
					trusted: false,
					userId: USER
				}
			]
		],
		use: (mark) => [
			['findDevice', USER, 'd'],
			[
				'saveDevice',
				{
					deviceId: 'd',
					firstSeenAt: NOW,
					label: `${mark}2`,
					lastSeenAt: LATER,
					trusted: true,
					userId: USER
				}
			],
			['listDevices', USER]
		]
	},
	identities: {
		create: createPostgresIdentityStore,
		seed: (mark) => [
			[
				'linkIdentity',
				{
					metadata: { mark },
					provider: 'google',
					providerSubject: 's1',
					userId: USER
				}
			],
			[
				'linkIdentity',
				{
					metadata: { mark },
					provider: 'google',
					providerSubject: 's2',
					userId: USER
				}
			]
		],
		use: () => [
			['findIdentity', 'google', 's1'],
			['getIdentity', 'google:s1'],
			[
				'linkIdentity',
				{ provider: 'google', providerSubject: 's1', userId: USER }
			],
			['touchIdentity', 'google:s1', NOW],
			['removeIdentity', 'google:s2'],
			['listIdentitiesByUser', USER]
		]
	},
	initialTokens: {
		create: createPostgresInitialAccessTokenStore,
		seed: () => [],
		use: () => [['consumeToken', 'missing']]
	},
	lockouts: {
		create: createPostgresLockoutStore,
		seed: (mark) => [
			['increment', 'k', 60_000],
			['increment', `only-${mark}`, 60_000]
		],
		use: () => [
			['increment', 'k', 60_000],
			['lock', 'k', LATER],
			['get', 'k'],
			['reset', 'k'],
			['get', 'k']
		]
	},
	loginHistory: {
		create: createPostgresLoginHistoryStore,
		seed: (mark) => [
			[
				'recordAttempt',
				{
					attemptId: '1',
					country: 'US',
					deviceId: mark,
					outcome: 'allow',
					timestamp: NOW,
					userId: USER
				}
			]
		],
		use: () => [['listRecent', USER, 10]]
	},
	logoutDeliveries: {
		create: createPostgresLogoutDeliveryStore,
		seed: (mark) =>
			each(['1', '2'], (id) => [
				'recordFailure',
				{
					attempts: 1,
					clientId: 'c',
					createdAt: NOW,
					endpointUrl: 'https://a.example',
					id,
					lastError: mark,
					logoutToken: 't',
					userId: USER
				}
			]),
		use: () => [['listFailed'], ['removeFailure', '1'], ['listFailed', 5]]
	},
	mfa: {
		create: createPostgresMfaStore,
		seed: (mark) => [
			['saveEnrollment', enrollment(mark)],
			['saveEnrollment', enrollment(mark, 'user-2')],
			[
				'claimCodeAttempt',
				{
					factor: 'totp',
					maxAttempts: 3,
					now: NOW,
					userId: USER,
					windowMs: 60_000
				}
			]
		],
		use: (mark) => [
			['getEnrollment', USER],
			[
				'claimCodeAttempt',
				{
					factor: 'totp',
					maxAttempts: 3,
					now: NOW,
					userId: USER,
					windowMs: 60_000
				}
			],
			[
				'resetCodeAttempts',
				{
					attempt: {
						allowed: true,
						attempts: 2,
						retryAfterMs: 0,
						windowStartedAt: NOW
					},
					factor: 'totp',
					userId: USER
				}
			],
			[
				'completeCodeChallenge',
				{ backupCodeHash: 'b1', now: NOW, userId: USER }
			],
			[
				'completeCodeChallenge',
				{ backupCodeHash: 'b1', now: NOW, userId: USER }
			],
			[
				'claimSmsChallenge',
				{
					challengeId: 'c1',
					cooldownCutoff: NOW,
					enrollment: {
						...enrollment(mark),
						smsChallengeId: 'c1',
						smsCodeSentAt: NOW,
						smsPendingFactorId: 'f1'
					}
				}
			],
			[
				'finalizeSmsChallenge',
				{ challengeId: 'c1', expiresAt: LATER, hash: 'h', userId: USER }
			],
			[
				'recordSmsFailure',
				{ challengeId: 'c1', maxAttempts: 5, userId: USER }
			],
			[
				'completeSmsChallenge',
				{ challengeId: 'c1', smsVerified: true, userId: USER }
			],
			['rollbackSmsChallenge', { challengeId: 'c1', userId: USER }],
			[
				'saveTotpEnrollment',
				{ enrollment: enrollment(mark, 'user-3'), expected: undefined }
			],
			['listEnrollments'],
			['removeEnrollment', 'user-2'],
			[
				'getSmsChallengeStore',
				{
					expiresAt: LATER,
					factorId: 'f',
					sessionId: 's',
					userId: USER
				}
			],
			['getEnrollment', 'user-2']
		]
	},
	nonces: {
		create: createPostgresCredentialNonceStore,
		seed: () => [['saveNonce', { expiresAt: LATER, nonceHash: 'n' }]],
		use: () => [
			['consumeNonce', 'n'],
			['consumeNonce', 'n']
		]
	},
	oauthClients: {
		create: createPostgresOAuthClientStore,
		seed: (mark) =>
			each(['1', '2'], (id) => [
				'saveClient',
				{
					clientId: id,
					name: mark,
					redirectUris: ['https://a.example'],
					scopes: ['x']
				}
			]),
		use: (mark) => [
			['findClient', '1'],
			[
				'updateClient',
				'1',
				{
					clientId: '1',
					name: `${mark}2`,
					redirectUris: [],
					scopes: []
				}
			],
			['findClient', '1'],
			['deleteClient', '2'],
			['findClient', '2']
		]
	},
	offers: {
		create: createPostgresCredentialOfferStore,
		seed: (mark) => [
			[
				'saveOffer',
				{
					clientId: 'c',
					configurationId: mark,
					createdAt: NOW,
					expiresAt: LATER,
					preAuthorizedCodeHash: 'o',
					redeemed: false,
					userId: USER
				}
			]
		],
		use: () => [
			['consumeOffer', 'o'],
			['consumeOffer', 'missing']
		]
	},
	organizations: {
		create: createPostgresOrganizationStore,
		seed: (mark) => [
			[
				'saveOrganization',
				{
					createdAt: NOW,
					name: mark,
					organizationId: 'org-1',
					updatedAt: NOW
				}
			],
			[
				'saveOrganization',
				{
					createdAt: NOW,
					name: mark,
					organizationId: 'org-2',
					updatedAt: NOW
				}
			],
			['saveInvitation', invitation(mark, 'i1')],
			['saveInvitation', invitation(mark, 'i2')],
			['saveMembership', membership(mark, USER)]
		],
		use: (mark) => [
			['getOrganization', 'org-1'],
			['getInvitation', 'i1'],
			['getInvitationByTokenHash', 't-i1'],
			[
				'acceptInvitation',
				{
					now: NOW,
					tokenHash: 't-i1',
					userId: 'user-2',
					verifiedEmail: EMAIL
				}
			],
			[
				'acceptInvitation',
				{
					now: NOW,
					tokenHash: 't-i1',
					userId: 'user-3',
					verifiedEmail: EMAIL
				}
			],
			['getMembership', 'org-1', 'user-2'],
			['listInvitationsByOrganization', 'org-1'],
			['listMembershipsByOrganization', 'org-1'],
			['listMembershipsByUser', USER],
			[
				'saveMembership',
				{ ...membership(mark, USER), status: 'suspended' }
			],
			['removeMembership', 'org-1', 'user-2'],
			['listMembershipsByOrganization', 'org-1'],
			['deleteOrganization', 'org-2'],
			['listOrganizations']
		]
	},
	passkeyChallenges: {
		create: createPostgresWebAuthnChallengeStore,
		seed: (mark) => [['save', challenge(mark, '1')]],
		use: () => [
			[
				'consume',
				{ id: '1', now: NOW, purpose: 'registration', userId: USER }
			],
			[
				'consume',
				{ id: '1', now: NOW, purpose: 'registration', userId: USER }
			]
		]
	},
	passkeys: {
		create: createPostgresWebAuthnCredentialStore,
		seed: (mark) => [
			['saveCredential', passkey(mark, '1')],
			['saveCredential', passkey(mark, '2')]
		],
		use: (mark) => [
			['getCredential', '1'],
			['recordCredentialUse', passkey(mark, '1'), 2, NOW],
			['recordCredentialUse', passkey(mark, '1'), 2, NOW],
			['renameCredential', '1', `${mark}2`],
			['saveCredential', { ...passkey(mark, '1'), counter: 9 }],
			['removeCredential', '2'],
			['listCredentialsByUser', USER]
		]
	},
	passwordless: {
		create: createPostgresPasswordlessTokenStore,
		seed: () => [
			['saveToken', { email: EMAIL, expiresAt: LATER, tokenHash: 't' }]
		],
		use: () => [
			['consumeToken', 't'],
			['consumeToken', 't']
		]
	},
	presentations: {
		create: createPostgresPresentationRequestStore,
		seed: (mark) => [
			[
				'saveRequest',
				{
					clientId: 'c',
					createdAt: NOW,
					expectedIssuerPublicJwk: { kty: 'EC' },
					expiresAt: LATER,
					nonce: mark,
					requestedClaims: ['x'],
					requestId: 'q',
					responseUri: 'https://a.example'
				}
			]
		],
		use: () => [
			['getRequest', 'q'],
			['consumeRequest', 'q'],
			['consumeRequest', 'q']
		]
	},
	pushedRequests: {
		create: createPostgresPushedAuthorizationRequestStore,
		seed: (mark) => [
			[
				'saveRequest',
				{
					clientId: 'c',
					createdAt: NOW,
					expiresAt: LATER,
					params: { mark },
					requestUriHash: 'u'
				}
			]
		],
		use: () => [
			['consumeRequest', 'u'],
			['consumeRequest', 'u']
		]
	},
	refreshTokens: {
		create: createPostgresOidcRefreshTokenStore,
		seed: (mark) => [
			['saveToken', refresh(mark, '1', 'f1')],
			['saveToken', refresh(mark, '2', 'f2')],
			[
				'saveToken',
				{ ...refresh(mark, '3', 'f3'), clientId: 'client-2' }
			],
			[
				'saveToken',
				{ ...refresh(mark, '4', 'f4'), clientId: 'client-3' }
			],
			['saveToken', { ...refresh(mark, '5', 'f5'), userId: 'user-2' }]
		],
		use: (mark) => [
			['getToken', '1'],
			['listClientIdsForUser', USER],
			['listConnections'],
			['listFamilies', USER],
			['listFamilies', USER, 'client-1'],
			['getFamily', 'f1'],
			['rotateToken', '1', refresh(mark, '1b', 'f1')],
			['rotateToken', '1', refresh(mark, '1c', 'f1')],
			['getToken', '1b'],
			['rotateToken', '1b', refresh(mark, '1d', 'f1'), 'f1'],
			['revokeByConsumedToken', '1b', 'f1'],
			['consumeToken', 'old', 'f1'],
			['revokeByConsumedToken', '1'],
			['consumeToken', '2'],
			['consumeToken', '2'],
			['revokeFamily', USER, 'f3'],
			['deleteForUserClient', USER, 'client-1'],
			['deleteForClient', 'client-3'],
			['deleteForUser', 'user-2'],
			['listConnections']
		]
	},
	roles: {
		create: createPostgresRoleStore,
		seed: (mark) =>
			each(['r1', 'r2'], (slug) => [
				'saveRole',
				{
					createdAt: NOW,
					organizationId: 'org-1',
					permissions: [mark],
					slug,
					updatedAt: NOW
				}
			]),
		use: (mark) => [
			['getRole', 'r1', 'org-1'],
			[
				'saveRole',
				{
					createdAt: NOW,
					organizationId: 'org-1',
					permissions: [mark, 'new'],
					slug: 'r1',
					updatedAt: NOW
				}
			],
			['deleteRole', 'r2', 'org-1'],
			['listRoles', 'org-1'],
			['listRoles']
		]
	},
	samlAssertions: {
		create: createPostgresSamlAssertionStore,
		seed: () => [
			[
				'consumeAssertion',
				{ expiresAt: PAST, key: 'old', now: PAST - 1 }
			],
			['consumeAssertion', { expiresAt: LATER, key: 'a', now: PAST - 1 }]
		],
		use: () => [
			['consumeAssertion', { expiresAt: LATER, key: 'a', now: NOW }],
			['consumeAssertion', { expiresAt: LATER, key: 'b', now: NOW }]
		]
	},
	samlProviders: {
		create: createPostgresSamlServiceProviderStore,
		seed: (mark) =>
			each(['e1', 'e2'], (entityId) => [
				'saveServiceProvider',
				{
					acsUrl: 'https://a.example',
					createdAt: NOW,
					entityId,
					signingCert: mark,
					updatedAt: NOW
				}
			]),
		use: (mark) => [
			['findServiceProvider', 'e1'],
			[
				'saveServiceProvider',
				{
					acsUrl: 'https://b.example',
					createdAt: NOW,
					entityId: 'e1',
					signingCert: mark,
					updatedAt: NOW
				}
			],
			['deleteServiceProvider', 'e2'],
			['listServiceProviders']
		]
	},
	scimTokens: {
		create: createPostgresScimTokenStore,
		seed: () =>
			each(['1', '2'], (id) => [
				'saveToken',
				{
					createdAt: NOW,
					hashedToken: `h-${id}`,
					organizationId: 'org-1',
					tokenId: id
				}
			]),
		use: () => [
			['findByHashedToken', 'h-1'],
			[
				'saveToken',
				{
					createdAt: NOW,
					hashedToken: 'h-1',
					lastUsedAt: NOW,
					organizationId: 'org-1',
					tokenId: '1'
				}
			],
			['deleteToken', '2'],
			['listTokens', 'org-1']
		]
	},
	sessions: {
		create: (db) =>
			createPostgresAuthSessionStore(db, (user) => user, {
				getUserId: () => USER
			}),
		seed: (mark) =>
			eachMany([LIVE, EXPIRED], (id) => {
				const expiresAt = id === LIVE ? LATER : PAST;

				return [
					[
						'setSession',
						id,
						{ expiresAt, oauthSubject: SUBJECT, user: { mark } }
					],
					[
						'setUnregisteredSession',
						id,
						{
							expiresAt,
							oauthSubject: SUBJECT,
							sessionInformation: { mark }
						}
					]
				];
			}),
		use: (mark) => [
			['getSession', LIVE],
			['getUnregisteredSession', LIVE],
			['listUserSessions', USER],
			['listSubjectSessions', SUBJECT],
			['listSessionIds'],
			['listUnregisteredSessionIds'],
			['deleteExpired'],
			['deleteExpiredUnregistered'],
			[
				'setSession',
				LIVE,
				{ expiresAt: LATER, user: { mark, more: true } }
			],
			['getSession', LIVE],
			['removeSession', LIVE],
			['removeSubjectUnregisteredSessions', SUBJECT],
			['listUnregisteredSessionIds'],
			['removeUnregisteredSession', LIVE],
			['listSessionIds']
		]
	},
	setupSessions: {
		create: createPostgresSetupSessionStore,
		seed: (mark) => [
			[
				'saveSetupSession',
				{
					capabilities: ['scim'],
					createdAt: NOW,
					createdBy: mark,
					expiresAt: LATER,
					organizationId: 'org-1',
					setupSessionId: 's',
					tokenHash: 't'
				}
			]
		],
		use: () => [
			['getSetupSessionByTokenHash', 't'],
			['deleteSetupSession', 's'],
			['getSetupSessionByTokenHash', 't']
		]
	},
	smsChallenges: {
		create: (db) =>
			createPostgresSmsChallengeStore(db, {
				expiresAt: LATER,
				factorId: 'f',
				sessionId: 's',
				userId: USER
			}),
		seed: (mark) => [
			[
				'claimSmsChallenge',
				{
					challengeId: 'c1',
					cooldownCutoff: NOW,
					enrollment: {
						...enrollment(mark),
						smsChallengeId: 'c1',
						smsCodeSentAt: NOW
					}
				}
			]
		],
		use: () => [
			['getEnrollment', USER],
			[
				'finalizeSmsChallenge',
				{ challengeId: 'c1', expiresAt: LATER, hash: 'h', userId: USER }
			],
			[
				'recordSmsFailure',
				{ challengeId: 'c1', maxAttempts: 5, userId: USER }
			],
			[
				'completeSmsChallenge',
				{ challengeId: 'c1', smsVerified: true, userId: USER }
			],
			['rollbackSmsChallenge', { challengeId: 'c1', userId: USER }],
			['getEnrollment', USER]
		]
	},
	socketTickets: {
		create: createPostgresSocketTicketStore,
		seed: (mark) => [
			[
				'saveTicket',
				{
					audience: mark,
					clientId: 'c',
					expiresAt: LATER,
					scopes: [],
					subject: USER,
					ticketHash: 't'
				}
			]
		],
		use: () => [
			['consumeTicket', 't', NOW],
			['consumeTicket', 't', NOW]
		]
	},
	ssoConnections: {
		create: createPostgresSsoConnectionStore,
		seed: (mark) =>
			each(['c1', 'c2'], (connectionId) => [
				'saveConnection',
				{
					config: {
						idpEntityId: mark,
						idpSsoUrl: 'https://i.example',
						idpX509Cert: 'x'
					},
					connectionId,
					createdAt: NOW,
					enabled: true,
					organizationId: 'org-1',
					type: 'saml',
					updatedAt: NOW
				}
			]),
		use: (mark) => [
			['getConnection', 'c1'],
			['getConnectionByOrganization', 'org-1', 'saml'],
			['listConnectionsByOrganization', 'org-1'],
			[
				'saveConnection',
				{
					config: {
						idpEntityId: `${mark}2`,
						idpSsoUrl: 'https://i.example',
						idpX509Cert: 'x'
					},
					connectionId: 'c1',
					createdAt: NOW,
					enabled: false,
					organizationId: 'org-1',
					type: 'saml',
					updatedAt: NOW
				}
			],
			['deleteConnection', 'c2'],
			['listSamlConnections']
		]
	},
	vault: {
		create: createPostgresVaultStore,
		seed: (mark) =>
			each(['n1', 'n2'], (name) => [
				'saveEntry',
				{
					createdAt: NOW,
					encryptedValue: mark,
					name,
					ownerId: 'o',
					updatedAt: NOW
				}
			]),
		use: (mark) => [
			['getEntry', 'o', 'n1'],
			[
				'saveEntry',
				{
					createdAt: NOW,
					encryptedValue: `${mark}2`,
					name: 'n1',
					ownerId: 'o',
					updatedAt: NOW
				}
			],
			['deleteEntry', 'o', 'n2'],
			['listEntries', 'o'],
			['listAllEntries']
		]
	},
	warrants: {
		create: createPostgresWarrantStore,
		seed: (mark) => [
			['saveWarrant', warrant(mark)],
			['saveWarrant', { ...warrant('everyone'), resourceId: 'doc-2' }]
		],
		use: (mark) => [
			['listForResource', 'doc', 'doc-1', 'viewer'],
			['listResourceIds', 'doc'],
			['saveWarrant', warrant(mark)],
			['deleteWarrant', { ...warrant('everyone'), resourceId: 'doc-2' }],
			['listResourceIds', 'doc']
		]
	},
	webhooks: {
		create: createPostgresWebhookDeliveryStore,
		seed: (mark) => [
			['recordFailure', event(mark, 'w1')],
			['recordFailure', event(mark, 'w2')]
		],
		use: () => [['listFailed'], ['removeFailure', 'w1'], ['listFailed', 5]]
	}
};
