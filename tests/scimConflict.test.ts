import { expect, test } from 'bun:test';
import { auth } from '../src/index';
import { createScimToken } from '../src/scim/config';
import { ScimConflictError } from '../src/scim/conflict';
import { createInMemoryScimTokenStore } from '../src/scim/inMemoryScimTokenStore';

const NO_CONTENT = 204;
const BAD_REQUEST = 400;
const CONFLICT = 409;
const SERVER_ERROR = 500;

const create = async (failure: Error) => {
	const scimTokenStore = createInMemoryScimTokenStore();
	const { token } = await createScimToken(scimTokenStore, 'acme');
	const fail = () => {
		throw failure;
	};
	const app = await auth({
		providersConfiguration: {},
		scim: {
			onScimUserCreate: fail,
			onScimUserReplace: fail,
			scimTokenStore,
			getScimUser: () => undefined,
			listScimUsers: () => [],
			onScimUserDeactivate: () => undefined
		}
	});
	const send = (method: string, path: string) =>
		app.handle(
			new Request(`https://id.example/scim/v2/Users${path}`, {
				body: JSON.stringify({ userName: 'ann@example.com' }),
				headers: {
					authorization: `Bearer ${token}`,
					'content-type': 'application/scim+json'
				},
				method
			})
		);

	return Promise.all([send('POST', ''), send('PUT', '/ann')]);
};

test('a directory is told when someone already exists', async () => {
	const responses = await create(new ScimConflictError());
	const bodies = await Promise.all(
		responses.map((response) => response.json())
	);
	expect(responses.map(({ status }) => status)).toEqual([CONFLICT, CONFLICT]);
	expect(bodies[0]).toMatchObject({
		scimType: 'uniqueness',
		status: String(CONFLICT)
	});
});

test('any other failure stays a failure', async () => {
	const responses = await create(new Error('database is down'));
	expect(responses.map(({ status }) => status)).toEqual([
		SERVER_ERROR,
		SERVER_ERROR
	]);
});

test('a delete may name a content type and carry no body', async () => {
	const scimTokenStore = createInMemoryScimTokenStore();
	const { token } = await createScimToken(scimTokenStore, 'acme');
	const removed: string[] = [];
	const app = await auth({
		providersConfiguration: {},
		scim: {
			scimTokenStore,
			getScimUser: () => undefined,
			listScimUsers: () => [],
			onScimUserCreate: ({ input }) => ({ ...input, id: 'ann' }),
			onScimUserDeactivate: ({ id }) => {
				removed.push(id);
			},
			onScimUserReplace: () => undefined
		}
	});
	const send = (method: string, path: string, body?: string) =>
		app.handle(
			new Request(`https://id.example/scim/v2/Users${path}`, {
				body,
				headers: {
					authorization: `Bearer ${token}`,
					'content-type': 'application/scim+json'
				},
				method
			})
		);
	expect((await send('DELETE', '/ann')).status).toBe(NO_CONTENT);
	expect(removed).toEqual(['ann']);
	expect((await send('POST', '', '{not json')).status).toBe(BAD_REQUEST);
	expect((await send('POST', '')).status).toBe(BAD_REQUEST);
});
