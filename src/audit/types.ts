import type { OrganizationId } from '../tenancy';

export type AuditEventType =
	| 'account_deleted'
	| 'agent_credential_issued'
	| 'agent_delegated'
	| 'agent_registered'
	| 'agent_revoked'
	| 'authorization_denied'
	| 'credentials_login'
	| 'credentials_login_failed'
	| 'data_exported'
	| 'email_verified'
	| 'identity_conflict'
	| 'identity_linked'
	| 'identity_unlinked'
	| 'impersonation_mode_changed'
	| 'impersonation_ended'
	| 'impersonation_started'
	| 'invitation_accepted'
	| 'invitation_created'
	| 'logout'
	| 'membership_removed'
	| 'mfa_challenge'
	| 'mfa_challenge_failed'
	| 'mfa_backup_codes_replaced'
	| 'mfa_enrolled'
	| 'oauth_login'
	| 'oauth_mfa_required'
	| 'organization_created'
	| 'password_reset'
	| 'passwordless_login'
	| 'passwordless_mfa_required'
	| 'register'
	| 'role_assigned'
	| 'scim_provision'
	| 'scim_token_created'
	| 'session_revoked'
	| 'setup_session_created'
	| 'sso_connection_configured'
	| 'sso_login'
	| 'sso_login_failed'
	| 'token_refreshed'
	| 'token_revoked'
	| 'webauthn_authenticated'
	| 'webauthn_registered'
	| 'webauthn_removed'
	| 'webauthn_renamed';

export const AUDIT_EVENT_TYPES: readonly AuditEventType[] = [
	'account_deleted',
	'agent_credential_issued',
	'agent_delegated',
	'agent_registered',
	'agent_revoked',
	'authorization_denied',
	'credentials_login',
	'credentials_login_failed',
	'data_exported',
	'email_verified',
	'identity_conflict',
	'identity_linked',
	'identity_unlinked',
	'impersonation_ended',
	'impersonation_mode_changed',
	'impersonation_started',
	'invitation_accepted',
	'invitation_created',
	'logout',
	'membership_removed',
	'mfa_challenge',
	'mfa_challenge_failed',
	'mfa_backup_codes_replaced',
	'mfa_enrolled',
	'oauth_login',
	'oauth_mfa_required',
	'organization_created',
	'password_reset',
	'passwordless_login',
	'passwordless_mfa_required',
	'register',
	'role_assigned',
	'scim_provision',
	'scim_token_created',
	'session_revoked',
	'setup_session_created',
	'sso_connection_configured',
	'sso_login',
	'sso_login_failed',
	'token_refreshed',
	'token_revoked',
	'webauthn_authenticated',
	'webauthn_registered',
	'webauthn_removed',
	'webauthn_renamed'
];

export const isAuditEventType = (value: string): value is AuditEventType =>
	AUDIT_EVENT_TYPES.some((eventType) => eventType === value);

export type AuditEvent = {
	at: number;
	/** The same for every sink, so a receiver can drop an event it already has. */
	id?: string;
	ip?: string;
	metadata?: Record<string, unknown>;
	organizationId?: OrganizationId;
	type: AuditEventType;
	userId?: string;
};

export type AuditEventFilter = {
	limit?: number;
	userId?: string;
};

// Append-only sink for auth events. `list` is optional (in-memory + Neon provide it);
// an exporter / SIEM forwarder only needs `append`. `prune` (also optional) enforces a
// retention window by deleting events older than a cutoff and returning the count removed —
// note this necessarily drops the tamper-evidence of the pruned rows (the chain can only be
// verified forward of the oldest retained event per writer).
export type AuditSink = {
	append: (event: AuditEvent) => Promise<void>;
	list?: (filter?: AuditEventFilter) => Promise<AuditEvent[]>;
	prune?: (before: number) => Promise<number>;
};
