import { webauthnChallengesTable } from '../webauthn/challengeStore';
import { mfaSmsChallengesTable } from '../mfa/scopedSmsStore';
import {
	knownDevicesTable,
	loginHistoryTable
} from '../adaptive/postgresStores';
import {
	accessTokensTable,
	apiClientsTable,
	apiKeysTable
} from '../apikeys/postgresStores';
import {
	agentDelegationsTable,
	agentIdentityRegistrationsTable,
	agentRegistrationsTable
} from '../agents/postgresStores';
import { auditEventsTable } from '../audit/postgresAuditStore';
import {
	credentialResetTokensTable,
	credentialVerificationTokensTable,
	credentialsTable
} from '../credentials/postgresCredentialStore';
import { warrantsTable } from '../fga/postgresStores';
import { lockoutsTable } from '../lockout/postgresLockoutStore';
import {
	mfaCodeAttemptsTable,
	mfaEnrollmentsTable
} from '../mfa/postgresMfaStore';
import {
	oauthBackchannelAuthRequestsTable,
	oauthClientAssertionJtisTable,
	oauthClientRegistrationTokensTable,
	oauthClientsTable,
	oauthCodesTable,
	oauthDeviceAuthorizationsTable,
	oauthInitialAccessTokensTable,
	oauthLogoutDeliveriesTable,
	oauthPushedAuthorizationRequestsTable,
	oauthRefreshTokensTable,
	oauthSocketTicketsTable
} from '../oidc/postgresStores';
import {
	organizationInvitationsTable,
	organizationMembershipsTable,
	organizationsTable
} from '../organizations/postgresOrganizationStore';
import { passwordlessTokensTable } from '../passwordless/postgresPasswordlessTokenStore';
import { setupSessionsTable } from '../portal/postgresSetupSessionStore';
import { rolesTable } from '../roles/postgresRoleStore';
import { scimTokensTable } from '../scim/postgresScimTokenStore';
import {
	authSessionsTable,
	authUnregisteredSessionsTable
} from '../session/neonStore';
import { samlAssertionsTable } from '../sso/samlAssertionStore';
import { samlServiceProvidersTable } from '../sso/postgresSamlServiceProviderStore';
import { ssoConnectionsTable } from '../sso/postgresSsoConnectionStore';
import {
	vcCredentialNoncesTable,
	vcCredentialOffersTable,
	vcPresentationRequestsTable
} from '../vc/postgresVcStores';
import { vaultEntriesTable } from '../vault/postgresVaultStore';
import { webauthnCredentialsTable } from '../webauthn/postgresWebAuthnCredentialStore';
import { authIdentitiesTable } from '../identities/postgresIdentityStore';
import { webhookDeliveriesTable } from '../webhooks/postgresStore';
import type { BlockName } from '../migrations';
import type { BlockMigrations, Migration } from '../migrations/types';
import type { PgTable } from 'drizzle-orm/pg-core';
import { type SharedIndex, tablesToSharedSql } from './schema';

// Migrations for a database many tenants share. They start from today's tables, so the
// column-by-column history in `../migrations` does not apply. When a table changes, add
// a `0002_…` here as well; tests/tenantSchema.test.ts fails until both agree.

/** Blocks a shared database can hold. `linkedProviders` is left out: its token renewal
 *  runs raw SQL, which a tenant database cannot limit. */
export type SharedBlockName = Exclude<BlockName, 'linkedProviders'>;

export const sharedBlockTables: Record<SharedBlockName, PgTable[]> = {
	adaptive: [knownDevicesTable, loginHistoryTable],
	agents: [
		agentRegistrationsTable,
		agentDelegationsTable,
		agentIdentityRegistrationsTable
	],
	apikeys: [accessTokensTable, apiClientsTable, apiKeysTable],
	audit: [auditEventsTable],
	credentials: [
		credentialsTable,
		credentialResetTokensTable,
		credentialVerificationTokensTable
	],
	fga: [warrantsTable],
	identities: [authIdentitiesTable],
	lockout: [lockoutsTable],
	mfa: [mfaEnrollmentsTable, mfaCodeAttemptsTable, mfaSmsChallengesTable],
	oidc: [
		oauthBackchannelAuthRequestsTable,
		oauthClientAssertionJtisTable,
		oauthClientRegistrationTokensTable,
		oauthClientsTable,
		oauthCodesTable,
		oauthDeviceAuthorizationsTable,
		oauthInitialAccessTokensTable,
		oauthLogoutDeliveriesTable,
		oauthPushedAuthorizationRequestsTable,
		oauthRefreshTokensTable,
		oauthSocketTicketsTable
	],
	organizations: [
		organizationsTable,
		organizationMembershipsTable,
		organizationInvitationsTable
	],
	passwordless: [passwordlessTokensTable],
	portal: [setupSessionsTable],
	roles: [rolesTable],
	scim: [scimTokensTable],
	sessions: [authSessionsTable, authUnregisteredSessionsTable],
	sso: [ssoConnectionsTable, samlServiceProvidersTable, samlAssertionsTable],
	vault: [vaultEntriesTable],
	vc: [
		vcCredentialOffersTable,
		vcCredentialNoncesTable,
		vcPresentationRequestsTable
	],
	webauthn: [webauthnCredentialsTable, webauthnChallengesTable],
	webhooks: [webhookDeliveriesTable]
};

// Indexes the single-tenant history adds by hand, so no table definition names them.
const extraIndexes: Partial<Record<SharedBlockName, SharedIndex[]>> = {
	oidc: [
		{
			columns: ['family_id'],
			name: 'auth_oauth_refresh_tokens_family_id_idx',
			table: 'auth_oauth_refresh_tokens'
		},
		{
			columns: ['user_id', 'client_id'],
			name: 'auth_oauth_refresh_tokens_user_client_idx',
			table: 'auth_oauth_refresh_tokens'
		}
	],
	sso: [
		{
			columns: ['expires_at_ms'],
			name: 'auth_saml_assertions_expires_at_idx',
			table: 'auth_saml_assertions'
		}
	]
};

export const isSharedBlockName = (value: string): value is SharedBlockName =>
	Object.hasOwn(sharedBlockTables, value);
/** Changes since the shared tables were first released. */
const laterMigrations: Partial<Record<SharedBlockName, Migration[]>> = {
	sessions: [
		{
			id: '0002_user_id',
			sql: `ALTER TABLE "auth_sessions" ADD COLUMN IF NOT EXISTS "user_id" varchar(255);
CREATE INDEX IF NOT EXISTS "auth_sessions_user_id_idx" ON "auth_sessions" ("tenant_id", "user_id");`
		}
	]
};

export const sharedBlockMigrations = (
	block: SharedBlockName
): BlockMigrations => ({
	block,
	migrations: [
		{
			id: '0001_init',
			sql: tablesToSharedSql(
				sharedBlockTables[block],
				extraIndexes[block]
			)
		},
		...(laterMigrations[block] ?? [])
	]
});
export const sharedBlockNames = () =>
	Object.keys(sharedBlockTables).filter(isSharedBlockName);
