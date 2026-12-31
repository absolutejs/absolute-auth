import { describe, expect, test } from 'bun:test';
import { Elysia } from 'elysia';
import { hashToken } from '../src/crypto';
import type { MfaRouteProps } from '../src/mfa/config';
import { createInMemoryMfaStore } from '../src/mfa/inMemoryMfaStore';
import { mfaManagementRoutes } from '../src/mfa/management';
import { createInMemoryAuthSessionStore } from '../src/session/inMemoryStore';
import { TEST_SESSION_ID } from './setup';

type TestUser = { sub: string };
const USER_ID = 'mfa-management-user';

const buildApp = async (authenticatedAt = Date.now()) => {
	const mfaStore = createInMemoryMfaStore();
	const authSessionStore = createInMemoryAuthSessionStore<TestUser>();
	await authSessionStore.setSession(TEST_SESSION_ID, {
		authenticatedAt,
		expiresAt: Date.now() + 60_000,
		user: { sub: USER_ID }
	});
	const replaced: string[] = [];
	const config: MfaRouteProps<TestUser> = {
		authSessionStore,
		mfaStore,
		getChallengeUser: () => null,
		getUserId: (user) => user.sub,
		onBackupCodesReplaced: ({ userId }) => {
			replaced.push(userId);
		}
	};

	return {
		app: new Elysia().use(mfaManagementRoutes(config)),
		mfaStore,
		replaced
	};
};

const request = (
	app: Elysia,
	method: 'DELETE' | 'GET' | 'POST',
	authenticated = true,
	path = '/auth/mfa'
) =>
	app.handle(
		new Request(`http://localhost${path}`, {
			headers: authenticated
				? { cookie: `user_session_id=${TEST_SESSION_ID}` }
				: undefined,
			method
		})
	);

describe('MFA management', () => {
	test('requires authentication', async () => {
		const { app } = await buildApp();
		expect((await request(app, 'GET', false)).status).toBe(401);
		expect((await request(app, 'DELETE', false)).status).toBe(401);
	});

	test('returns a safe summary of the enrolled factors', async () => {
		const { app, mfaStore } = await buildApp();
		await mfaStore.saveEnrollment({
			backupCodeHashes: ['hash-1', 'hash-2'],
			createdAt: Date.now(),
			smsPhone: '+12125551234',
			smsVerified: true,
			totpSecretCiphertext: 'encrypted-secret',
			totpVerified: true,
			updatedAt: Date.now(),
			userId: USER_ID
		});

		const response = await request(app, 'GET');
		expect(response.status).toBe(200);
		expect(await response.json()).toEqual({
			backupCodesRemaining: 2,
			enabled: true,
			factors: [
				{
					id: 'legacy-totp',
					label: 'Authenticator app',
					phone: null,
					type: 'totp'
				},
				{
					id: 'legacy-sms',
					label: 'Text message',
					phone: '********1234',
					type: 'sms'
				}
			],
			smsBackup: { enabled: true, phone: '********1234' },
			totp: { enabled: true }
		});
	});

	test('removes one labeled factor without disabling the others', async () => {
		const { app, mfaStore } = await buildApp();
		await mfaStore.saveEnrollment({
			backupCodeHashes: ['recovery'],
			createdAt: Date.now(),
			factors: [
				{
					id: 'alex-phone',
					label: 'Alex',
					phone: '+12125550100',
					type: 'sms',
					verified: true
				},
				{
					id: 'kyle-authenticator',
					label: 'Kyle',
					secretCiphertext: 'secret',
					type: 'totp',
					verified: true
				}
			],
			smsPhone: '+12125550100',
			smsVerified: true,
			totpSecretCiphertext: 'secret',
			totpVerified: true,
			updatedAt: Date.now(),
			userId: USER_ID
		});

		const response = await request(
			app,
			'DELETE',
			true,
			'/auth/mfa/factors/alex-phone'
		);
		expect(response.status).toBe(200);
		const enrollment = await mfaStore.getEnrollment(USER_ID);
		expect(enrollment?.factors?.map(({ id }) => id)).toEqual([
			'kyle-authenticator'
		]);
		expect(enrollment?.totpVerified).toBe(true);
		expect(enrollment?.smsVerified).toBe(false);
	});

	const CODES = '/auth/mfa/backup-codes';
	const enroll = (verified: boolean) => ({
		backupCodeHashes: ['old-1', 'old-2'],
		createdAt: 1,
		factors: [
			{
				id: 'phone',
				label: 'Phone',
				secretCiphertext: 'secret',
				type: 'totp' as const,
				verified
			}
		],
		smsVerified: false,
		totpSecretCiphertext: 'secret',
		totpVerified: verified,
		updatedAt: 1,
		userId: USER_ID
	});

	test('replaces the recovery codes, and nothing else', async () => {
		const { app, mfaStore, replaced } = await buildApp();
		await mfaStore.saveEnrollment(enroll(true));
		const response = await request(app, 'POST', true, CODES);
		expect(response.status).toBe(200);
		const { backupCodes }: { backupCodes: string[] } =
			await response.json();
		expect(new Set(backupCodes).size).toBe(10);
		const stored = await mfaStore.getEnrollment(USER_ID);
		expect(stored?.backupCodeHashes).toEqual(
			await Promise.all(backupCodes.map((code) => hashToken(code)))
		);
		expect(stored?.factors).toEqual(enroll(true).factors);
		expect(replaced).toEqual([USER_ID]);
	});

	test('a code spent meanwhile does not bring the old ones back', async () => {
		const { app, mfaStore } = await buildApp();
		await mfaStore.saveEnrollment(enroll(true));
		const { saveTotpEnrollment } = mfaStore;
		let tries = 0;
		mfaStore.saveTotpEnrollment = async (input) => {
			tries += 1;
			if (tries === 1)
				await mfaStore.completeCodeChallenge({
					backupCodeHash: 'old-1',
					now: 2,
					userId: USER_ID
				});

			return saveTotpEnrollment(input);
		};
		expect((await request(app, 'POST', true, CODES)).status).toBe(200);
		expect(tries).toBe(2);
		const stored = await mfaStore.getEnrollment(USER_ID);
		expect(stored?.backupCodeHashes).toHaveLength(10);
		expect(stored?.backupCodeHashes).not.toContain('old-2');
	});

	test('makes no codes without a factor, a session or a recent sign-in', async () => {
		const { app, mfaStore, replaced } = await buildApp();
		expect((await request(app, 'POST', true, CODES)).status).toBe(404);
		await mfaStore.saveEnrollment(enroll(false));
		expect((await request(app, 'POST', true, CODES)).status).toBe(404);
		expect((await request(app, 'POST', false, CODES)).status).toBe(401);
		const old = await buildApp(1);
		await old.mfaStore.saveEnrollment(enroll(true));
		expect((await request(old.app, 'POST', true, CODES)).status).toBe(401);
		expect(
			(await old.mfaStore.getEnrollment(USER_ID))?.backupCodeHashes
		).toEqual(['old-1', 'old-2']);
		expect(replaced).toEqual([]);
	});

	test('removes the persisted enrollment', async () => {
		const { app, mfaStore } = await buildApp();
		await mfaStore.saveEnrollment({
			backupCodeHashes: [],
			createdAt: Date.now(),
			smsVerified: false,
			totpSecretCiphertext: 'encrypted-secret',
			totpVerified: true,
			updatedAt: Date.now(),
			userId: USER_ID
		});

		const response = await request(app, 'DELETE');
		expect(response.status).toBe(200);
		expect(await response.json()).toEqual({ status: 'disabled' });
		expect(await mfaStore.getEnrollment(USER_ID)).toBeUndefined();
	});
});
