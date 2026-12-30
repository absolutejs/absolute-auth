import { currentClientIp } from './clientIp';
import type { AuditEvent, AuditSink } from './types';

export type AuditConfig<UserType> = {
	auditStore?: AuditSink;
	// The header your own proxy or CDN puts the visitor's address in, such as
	// `cf-connecting-ip`. When named, every event carries that address as `ip`. Any client can
	// send a header, so name only one your proxy always sets.
	clientIpHeader?: string;
	// Optional extractor for the stable user id recorded on events that carry a user.
	getUserId?: (user: UserType) => string;
	// Additional consumer sink (forward to a SIEM, etc.) fired alongside `auditStore`.
	onAuditEvent?: (event: AuditEvent) => void | Promise<void>;
	// Optional PII redaction applied to every event before it reaches any sink (E5). See
	// `createAuditRedactor` for a configurable drop/hash redactor.
	redact?: (event: AuditEvent) => AuditEvent | Promise<AuditEvent>;
};

export type AuditEmitter = (event: AuditEvent) => Promise<void>;

export const createAuditEmitter =
	<UserType>({ auditStore, onAuditEvent, redact }: AuditConfig<UserType>) =>
	async (event: AuditEvent) => {
		const identified: AuditEvent = {
			...event,
			id: event.id ?? crypto.randomUUID(),
			ip: event.ip ?? currentClientIp()
		};
		const finalEvent = redact ? await redact(identified) : identified;
		await auditStore?.append(finalEvent);
		await onAuditEvent?.(finalEvent);
	};
