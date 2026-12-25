import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { PGlite } from '@electric-sql/pglite';
import { drizzle } from 'drizzle-orm/pglite';
import { hashToken } from '../src/crypto';
import { blockMigrations } from '../src/migrations';
import {
	issueTokenSet,
	revokeRefreshToken,
	type OidcProviderConfig
} from '../src/oidc/config';
import {
	createInMemoryAuthorizationCodeStore,
	createInMemoryOAuthClientStore,
	createInMemoryOidcRefreshTokenStore
} from '../src/oidc/inMemoryStores';
import { generateSigningKey } from '../src/oidc';
import { createPostgresOidcRefreshTokenStore } from '../src/oidc/postgresStores';
import { oidcProviderRoutes } from '../src/oidc/routes';
import type { OidcRefreshTokenStore } from '../src/oidc/types';

const OK = 200;
const REFUSED = 400;
const SETUP_MS = 60_000;
const client = new PGlite();
const queries: { params: unknown[]; query: string }[] = [];
const db = drizzle({
	client,
	logger: { logQuery: (query, params) => queries.push({ params, query }) }
});

beforeAll(async () => {
	await client.exec(
		blockMigrations.oidc.migrations.map(({ sql }) => sql).join('\n')
	);
}, SETUP_MS);
afterAll(() => client.close());

const provider = async (
	refreshTokenStore: OidcRefreshTokenStore,
	acceptLegacyRefreshTokens?: boolean
) => {
	const config: OidcProviderConfig<{ sub: string }> = {
		acceptLegacyRefreshTokens,
		authorizationCodeStore: createInMemoryAuthorizationCodeStore(),
		clientStore: createInMemoryOAuthClientStore([
			{
				clientId: 'app',
				name: 'App',
				redirectUris: [],
				scopes: ['openid']
			}
		]),
		issuer: 'https://id.example',
		refreshTokenStore,
		signingKey: await generateSigningKey(),
		getUserId: ({ sub }) => sub
	};
	const app = oidcProviderRoutes({ ...config });
	const refresh = async (token: string) => {
		const response = await app.handle(
			new Request('https://id.example/oauth2/token', {
				body: new URLSearchParams({
					client_id: 'app',
					grant_type: 'refresh_token',
					refresh_token: token
				}).toString(),
				headers: {
					'content-type': 'application/x-www-form-urlencoded'
				},
				method: 'POST'
			})
		);
		const body = await response.json();

		return { status: response.status, token: String(body.refresh_token) };
	};
	const start = async (sub: string) => {
		const tokens = await issueTokenSet({
			claims: { plan: { name: 'gold' } },
			clientId: 'app',
			config,
			scopes: ['openid'],
			sub
		});

		return tokens.refresh_token;
	};
	/** A token as versions before 0.122 issued it. */
	const startLegacy = async (sub: string) => {
		const token = `legacy-${sub}`;
		await refreshTokenStore.saveToken({
			clientId: 'app',
			createdAt: Date.now(),
			expiresAt: Date.now() + SETUP_MS,
			familyId: `family-${sub}`,
			scopes: ['openid'],
			tokenHash: await hashToken(token),
			userId: sub
		});

		return token;
	};

	return { config, refresh, start, startLegacy };
};

const stores = {
	memory: () => createInMemoryOidcRefreshTokenStore(),
	Postgres: () => createPostgresOidcRefreshTokenStore(db)
};

describe.each(Object.entries(stores))(
	'refresh tokens in %s',
	(name, create) => {
		test('reusing one ends its sign-in, and no other', async () => {
			const { refresh, start } = await provider(create());
			const [first, other] = await Promise.all([
				start(`${name}-ann`),
				start(`${name}-ann`)
			]);
			const second = await refresh(first);
			const third = await refresh(second.token);
			expect([second.status, third.status]).toEqual([OK, OK]);
			// Any earlier token gives the thief away, not only the last one.
			expect((await refresh(first)).status).toBe(REFUSED);
			expect((await refresh(third.token)).status).toBe(REFUSED);
			expect((await refresh(other)).status).toBe(OK);
		});

		test('used twice at once, it works once and then ends', async () => {
			const { refresh, start } = await provider(create());
			const token = await start(`${name}-bob`);
			const results = await Promise.all([refresh(token), refresh(token)]);
			const [won, ...rest] = results.filter(
				({ status }) => status === OK
			);
			expect(rest).toEqual([]);
			expect((await refresh(won?.token ?? '')).status).toBe(REFUSED);
		});

		test('a family id without its lineage cannot end a sign-in', async () => {
			const store = create();
			const { refresh, start } = await provider(store);
			const token = await start(`${name}-cat`);
			const [family] = (await store.listFamilies?.(`${name}-cat`)) ?? [];
			expect((await refresh(`${family?.familyId}.guess`)).status).toBe(
				REFUSED
			);
			expect((await refresh(token)).status).toBe(OK);
		});

		test('a token from before 0.122 keeps working and catches reuse', async () => {
			const { refresh, startLegacy } = await provider(create());
			const first = await startLegacy(`${name}-dee`);
			const second = await refresh(first);
			const third = await refresh(second.token);
			expect(third.status).toBe(OK);
			expect((await refresh(first)).status).toBe(REFUSED);
			expect((await refresh(third.token)).status).toBe(REFUSED);
		});

		test('or is refused before the store is asked', async () => {
			const { config, refresh, startLegacy } = await provider(
				create(),
				false
			);
			const token = await startLegacy(`${name}-eve`);
			queries.length = 0;
			expect((await refresh(token)).status).toBe(REFUSED);
			expect(await revokeRefreshToken(config, token)).toBe(false);
			expect(queries).toEqual([]);
		});

		test('signing out with a used token ends its sign-in', async () => {
			const { config, refresh, start } = await provider(create());
			const first = await start(`${name}-fay`);
			const second = await refresh(first);
			expect(await revokeRefreshToken(config, first)).toBe(true);
			expect((await refresh(second.token)).status).toBe(REFUSED);
		});
	}
);

test('Postgres finds the token by index and keeps nothing about used ones', async () => {
	const store = createPostgresOidcRefreshTokenStore(db);
	const { refresh, start } = await provider(store);
	await client.exec(
		`insert into auth_oauth_refresh_tokens (token_hash, client_id, user_id, scopes, created_at_ms, expires_at_ms, family_id)
		select 'filler-' || n, 'app', 'filler', '{openid}', 1, 9e12, 'filler-' || n from generate_series(1, 20000) n;
		analyze auth_oauth_refresh_tokens;`
	);
	const first = await start('gus');
	queries.length = 0;
	const second = await refresh(first);
	const third = await refresh(second.token);
	await refresh(first);
	expect(third.status).toBe(OK);
	const plans = await Promise.all(
		queries
			.filter(({ query }) => query.includes('auth_oauth_refresh_tokens'))
			.map(async ({ params, query }) => {
				const { rows } = await client.query(`explain ${query}`, params);

				return JSON.stringify(rows);
			})
	);
	expect(plans.length).toBeGreaterThan(4);
	expect(plans.filter((plan) => plan.includes('Seq Scan'))).toEqual([]);
	const { rows } = await client.query(
		`select claims_json, consumed_token_hashes from auth_oauth_refresh_tokens where user_id = 'gus'`
	);
	expect(rows).toEqual([
		{
			claims_json: { plan: { name: 'gold' } },
			consumed_token_hashes: []
		}
	]);
});
