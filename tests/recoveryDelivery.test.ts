import { expect, test } from 'bun:test';
import { Elysia } from 'elysia';
import {
	createInMemoryAuthSessionStore,
	createInMemoryCredentialStore,
	createInMemoryPasswordlessTokenStore,
	credentialsPasswordReset,
	passwordlessRoutes,
	type RecoveryOperation
} from '../src/index';
import { recoveryWork } from './recoveryWork';

const HTTP_OK = 200;
const member = 'member@example.test';
const unknown = 'unknown@example.test';
const post = async (
	app: { handle: (request: Request) => Promise<Response> },
	path: string,
	email: string
) => {
	const response = await app.handle(
		new Request(`http://localhost${path}`, {
			body: JSON.stringify({ email }),
			headers: { 'content-type': 'application/json' },
			method: 'POST'
		})
	);
	expect(response.status).toBe(HTTP_OK);
	expect(response.headers.getSetCookie()).toEqual([]);

	return response.json();
};

test('reset acknowledgement is independent of lookup, eligibility and failed delivery', async () => {
	const work = recoveryWork();
	const lookup = Promise.withResolvers<void>();
	const calls: string[] = [];
	const failures: RecoveryOperation[] = [];
	const recipients: string[] = [];
	const app = new Elysia().use(
		credentialsPasswordReset({
			credentialStore: createInMemoryCredentialStore(),
			recoveryDelivery: {
				...work.delivery,
				onFailure: (kind) => {
					failures.push(kind);
				}
			},
			getUserByEmail: async (email) => {
				calls.push(email);
				await lookup.promise;

				return email === member ? { email } : null;
			},
			onCreateCredentialUser: () => null,
			onSendEmail: ({ email }) => {
				recipients.push(email);
				throw new Error('simulated mail failure');
			}
		})
	);
	const path = '/auth/reset-password/request';
	const response = await post(app, path, member);
	expect(calls).toEqual([]);
	expect(response).toEqual({ status: 'reset_requested' });
	expect(await post(app, path, unknown)).toEqual(response);
	lookup.resolve();
	await work.drain();
	expect(calls.sort()).toEqual([member, unknown]);
	expect(recipients).toEqual([member]);
	expect(failures).toEqual(['password_reset']);
});

test('magic link acceptance does not wait for or expose the result of the account-aware mail hook', async () => {
	const work = recoveryWork();
	const ready = Promise.withResolvers<void>();
	const failures: RecoveryOperation[] = [];
	const recipients: string[] = [];
	const app = new Elysia().use(
		passwordlessRoutes({
			authSessionStore: createInMemoryAuthSessionStore<{
				email: string;
			}>(),
			passwordlessTokenStore: createInMemoryPasswordlessTokenStore(),
			recoveryDelivery: {
				...work.delivery,
				onFailure: (kind) => {
					failures.push(kind);
				}
			},
			getUserByEmail: (email) => (email === member ? { email } : null),
			onSendMagicLink: async ({ email }) => {
				if (email !== member) return;
				recipients.push(email);
				await ready.promise;
				throw new Error('simulated delivery failure');
			}
		})
	);
	const path = '/auth/passwordless/magic-link';
	const response = await post(app, path, member);
	expect(recipients).toEqual([]);
	expect(response).toEqual({ status: 'magic_link_sent' });
	expect(await post(app, path, unknown)).toEqual(response);
	ready.resolve();
	await work.drain();
	expect(recipients).toEqual([member]);
	expect(failures).toEqual(['magic_link']);
});
