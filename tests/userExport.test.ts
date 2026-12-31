import { describe, expect, test } from 'bun:test';
import { joinSameAddress, readUserExport } from '../src/import';

const bcrypt = await Bun.password.hash('a password', {
	algorithm: 'bcrypt',
	cost: 4
});
const argon = await Bun.password.hash('a password', {
	algorithm: 'argon2id',
	memoryCost: 8,
	timeCost: 1
});
const lines = (...rows: unknown[]) =>
	rows.map((row) => JSON.stringify(row)).join('\n');

describe("Clerk's dashboard file", () => {
	const csv = [
		'id,first_name,last_name,primary_email_address,verified_email_addresses,unverified_email_addresses,totp_secret,password_digest,password_hasher',
		`user_1,Ann,"O'Hara, ""Jr""",Ann@Example.com,"other@example.com,ann@example.com",,jbsw y3dp ehpk 3pxp,"${argon}",argon2id`,
		`user_2,\t=SUM(1),,bo@example.com,,bo@example.com,,${bcrypt},bcrypt`,
		'user_3,"Two\nlines",,cy@example.com,cy@example.com,,,5f4dcc3b5aa765d61d8327deb882cf99,md5',
		'user_4,Phone only,,,,,,,'
	].join('\r\n');

	test('carries people, passwords and authenticator secrets', async () => {
		const read = readUserExport([`\uFEFF${csv}\r\n`]);
		expect(read).toMatchObject({ source: 'clerk', withoutEmail: 1 });
		const [ann, bob, cyd] = read.people;
		expect(ann).toEqual({
			blocked: false,
			createdAt: undefined,
			email: 'ann@example.com',
			emailVerified: true,
			familyName: 'O\'Hara, "Jr"',
			givenName: 'Ann',
			id: 'user_1',
			identities: [],
			name: 'Ann O\'Hara, "Jr"',
			passwordHash: argon,
			totpSecret: 'JBSWY3DPEHPK3PXP'
		});
		expect(await Bun.password.verify('a password', argon)).toBe(true);
		expect(bob).toMatchObject({
			emailVerified: false,
			givenName: '=SUM(1)',
			passwordHash: bcrypt
		});
		expect(cyd?.passwordHash).toBeUndefined();
		expect(cyd).toMatchObject({
			givenName: 'Two\nlines',
			otherPassword: {
				hash: '5f4dcc3b5aa765d61d8327deb882cf99',
				hasher: 'md5'
			}
		});
	});
});

test("users from Clerk's API bring their social accounts, and their main address", () => {
	const { people } = readUserExport([
		JSON.stringify([
			{
				banned: true,
				created_at: 1_709_999_999_000,
				email_addresses: [
					{
						email_address: 'old@example.com',
						id: 'e1',
						verification: { status: 'verified' }
					},
					{
						email_address: 'new@example.com',
						id: 'e2',
						verification: { status: 'unverified' }
					}
				],
				external_accounts: [
					{ provider: 'oauth_google', provider_user_id: '118' },
					{ provider: 'oauth_linkedin_oidc', provider_user_id: 'x1' }
				],
				id: 'user_1',
				primary_email_address_id: 'e2'
			}
		])
	]);
	expect(people).toMatchObject([
		{
			blocked: true,
			createdAt: 1_709_999_999_000,
			email: 'new@example.com',
			emailVerified: false,
			identities: [
				{ provider: 'google', subject: '118' },
				{ provider: 'linkedin', subject: 'x1' }
			]
		}
	]);
});

describe('Auth0', () => {
	const users = lines(
		{
			blocked: true,
			created_at: '2024-03-12T10:00:00.000Z',
			email: 'ann@example.com',
			email_verified: true,
			identities: [
				{ provider: 'auth0', user_id: 'a1' },
				{ provider: 'google-oauth2', user_id: '118' }
			],
			name: 'ann@example.com',
			user_id: 'auth0|a1'
		},
		{ email: 'bob@example.com', user_id: 'github|42' }
	);
	const passwords = lines(
		{ _id: { $oid: 'a1' }, email: 'ann@example.com', passwordHash: bcrypt },
		{ _id: { $oid: 'gone' }, passwordHash: bcrypt }
	);

	test('the password file finds its people, in any order', () => {
		for (const files of [
			[users, passwords],
			[passwords, users]
		]) {
			const read = readUserExport(files);
			expect(read).toMatchObject({ passwordsLeft: 1, source: 'auth0' });
			expect(read.people).toMatchObject([
				{
					blocked: true,
					createdAt: Date.parse('2024-03-12T10:00:00.000Z'),
					emailVerified: true,
					id: 'auth0|a1',
					identities: [{ provider: 'google', subject: '118' }],
					passwordHash: bcrypt
				},
				{
					emailVerified: false,
					id: 'github|42',
					identities: [{ provider: 'github', subject: '42' }]
				}
			]);
			expect(read.people[0]?.name).toBeUndefined();
		}
	});

	test("reads the job's CSV and the extension's names", () => {
		expect(
			readUserExport([
				'user_id,email,email_verified\nauth0|a1,ann@example.com,true\n'
			]).people
		).toMatchObject([{ emailVerified: true, id: 'auth0|a1' }]);
		expect(
			readUserExport([
				lines({
					Email: 'ann@example.com',
					'Email Verified': true,
					'Given Name': 'Ann',
					Id: 'auth0|a1'
				})
			]).people
		).toMatchObject([{ emailVerified: true, name: 'Ann' }]);
	});

	test('says what is wrong with other files', () => {
		expect(() => readUserExport([passwords])).toThrow(
			'only the password file'
		);
		expect(() => readUserExport(['name,color\nx,red'])).toThrow(
			'not a user export'
		);
		expect(() => readUserExport(['name\n"x'])).toThrow('quoted cell');
	});
});

test('accounts at one address become one only when each had proven it', () => {
	const person = (id: string, email_verified: boolean, more = {}) => ({
		email: 'ann@example.com',
		email_verified,
		user_id: id,
		...more
	});
	const join = (...rows: unknown[]) =>
		joinSameAddress(readUserExport([lines(...rows)]).people);

	expect(
		join(
			person('google-oauth2|118', true),
			person('auth0|a1', true, { password_hash: bcrypt })
		)
	).toMatchObject({
		joined: 1,
		people: [
			{
				id: 'auth0|a1',
				identities: [{ provider: 'google', subject: '118' }]
			}
		]
	});
	// Whoever made the unproven one does not get into the other.
	expect(
		join(
			person('auth0|thief', false, { password_hash: bcrypt }),
			person('google-oauth2|118', true)
		).people
	).toMatchObject([{ id: 'google-oauth2|118' }]);
	expect(
		join(
			person('auth0|thief', false, { password_hash: bcrypt }),
			person('google-oauth2|118', true)
		).people[0]?.passwordHash
	).toBeUndefined();
	expect(
		join(
			person('auth0|a1', true, { blocked: true }),
			person('github|42', true)
		).people[0]?.blocked
	).toBe(true);
});
