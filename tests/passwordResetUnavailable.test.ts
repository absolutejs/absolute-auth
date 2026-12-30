import { expect, test } from 'bun:test';
import { Elysia } from 'elysia';
import type { CredentialsConfig } from '../src/credentials/config';
import { createInMemoryCredentialStore } from '../src/credentials/inMemoryCredentialStore';
import { credentialsPasswordReset } from '../src/credentials/passwordReset';

type TestUser = { email: string; sub: string };
type Credential = Parameters<
	CredentialsConfig<TestUser>['credentialStore']['saveCredential']
>[0];

const ask = async (
	email: string,
	saved?: Partial<Credential>,
	user?: TestUser
) => {
	const credentialStore = createInMemoryCredentialStore();
	const told: string[] = [];
	const works: Promise<void>[] = [];
	if (saved !== undefined)
		await credentialStore.saveCredential({
			createdAt: 1,
			email: 'ann@example.com',
			emailVerified: true,
			passwordHash: 'hash',
			status: 'active',
			updatedAt: 1,
			...saved
		});
	const app = new Elysia().use(
		credentialsPasswordReset<TestUser>({
			credentialStore,
			recoveryDelivery: { waitUntil: (work) => works.push(work) },
			getUserByEmail: () => user ?? null,
			onCreateCredentialUser: ({ email: address }) => ({
				email: address,
				sub: 'new'
			}),
			onPasswordResetUnavailable: ({ email: address, reason }) => {
				told.push(`${reason} ${address}`);
			},
			onSendEmail: ({ email: address, type }) => {
				told.push(`${type} ${address}`);
			}
		})
	);
	const response = await app.handle(
		new Request('http://localhost/auth/reset-password/request', {
			body: JSON.stringify({ email }),
			headers: { 'content-type': 'application/json' },
			method: 'POST'
		})
	);
	const answer = [response.status, await response.text()];
	const early = told.length;
	await Promise.all(works);

	return { answer, early, told };
};

test('an inbox is told why its password cannot be reset, and whoever asked is not', async () => {
	const [reset, imported, unknown, pending, disabled] = await Promise.all([
		ask('Ann@Example.com', {}),
		ask('ann@example.com', undefined, {
			email: 'ann@example.com',
			sub: 'ann'
		}),
		ask('Ann@Example.com'),
		ask('ann@example.com', { emailVerified: false, registrationData: {} }),
		ask('ann@example.com', { status: 'disabled' })
	]);
	expect(reset.told).toEqual(['reset_password ann@example.com']);
	expect(imported.told).toEqual(['reset_password ann@example.com']);
	expect(unknown.told).toEqual(['unknown ann@example.com']);
	expect(pending.told).toEqual(['pending ann@example.com']);
	expect(disabled.told).toEqual(['disabled ann@example.com']);
	[imported, unknown, pending, disabled].forEach(({ answer, early }) => {
		expect(answer).toEqual(reset.answer);
		expect(early).toBe(0);
	});
});

test('what is not an address gets the same answer and no message', async () => {
	const { answer, told } = await ask('not an address');
	expect(answer).toEqual((await ask('ann@example.com')).answer);
	expect(told).toEqual([]);
});
