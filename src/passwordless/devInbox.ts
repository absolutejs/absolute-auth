import { createHash, randomUUID } from 'node:crypto';
import { chmod, mkdir, rename, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import type { MagicLinkMessage, PasswordlessOtpMessage } from './config';

// A development inbox for passwordless sign-in. AbsoluteJS Studio sets
// ABSOLUTE_AUTH_DEV_INBOX for an app's development server, which has none of
// the app's email credentials: each magic link and code is written to that
// directory instead of being sent, so Studio's checks (and the app's owner)
// can complete a sign-in in the preview. Ignored when NODE_ENV is production.
export const DEV_INBOX_ENV = 'ABSOLUTE_AUTH_DEV_INBOX';

export type DevInboxMessage =
	| ({ kind: 'magic-link' } & MagicLinkMessage)
	| ({ kind: 'otp' } & PasswordlessOtpMessage);

export const deliverToDevInbox = async (
	directory: string,
	message: DevInboxMessage
) => {
	await mkdir(directory, { mode: 0o700, recursive: true });
	const file = devInboxFile(directory, message.email);
	const pending = `${file}.${randomUUID()}.tmp`;
	await writeFile(
		pending,
		JSON.stringify({ ...message, deliveredAt: Date.now() }),
		{ mode: 0o600 }
	);
	await chmod(pending, 0o600);
	await rename(pending, file);
};
export const devInboxDirectory = (
	env: Record<string, string | undefined> = process.env
) => {
	const directory = env[DEV_INBOX_ENV]?.trim();
	if (!directory || env.NODE_ENV === 'production') return null;

	return directory;
};
// One file per address, holding its latest message: sha256(email).json.
export const devInboxFile = (directory: string, email: string) =>
	join(
		directory,
		`${createHash('sha256').update(email.trim().toLowerCase()).digest('hex')}.json`
	);
