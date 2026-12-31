import { readCsv } from './csv';

/* Reads the files Auth0 and Clerk give their customers, in a browser or on a server. The
 * column names are the ones their own tools read:
 * - Clerk: the dashboard's CSV, or users read from its API as JSON.
 * - Auth0: the export job's NDJSON or CSV, the Import / Export extension's file, and the
 *   separate password file its support sends. */

export type UserExportSource = 'auth0' | 'clerk';
export type ExportedPerson = {
	blocked: boolean;
	createdAt?: number;
	email: string;
	emailVerified: boolean;
	familyName?: string;
	givenName?: string;
	/** Their id at the old service, which apps may have stored. */
	id: string;
	identities: { provider: string; subject: string }[];
	name?: string;
	/** A password in another form, or one cut short. `hasher` is Clerk's name for it. */
	otherPassword?: { hash: string; hasher?: string };
	/** bcrypt or Argon2, which `Bun.password.verify` reads as it is. */
	passwordHash?: string;
	/** Base32, for 6 digits every 30 seconds. */
	totpSecret?: string;
};
export type UserExport = {
	people: ExportedPerson[];
	/** Password lines that belong to nobody in the other files. */
	passwordsLeft: number;
	source: UserExportSource;
	/** People without an email address, who can't be carried over. */
	withoutEmail: number;
};

type Row = Record<string, unknown>;

/** Names that differ from the ones we use for the same provider. */
const PROVIDERS: Record<string, string | undefined> = {
	'google-oauth2': 'google',
	linkedin_oidc: 'linkedin',
	windowslive: 'microsoft'
};
const PASSWORD =
	/^(?:\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}|\$argon2(?:id|i|d)\$v=\d+\$[^\s$]+\$[^\s$]+\$[^\s$]+)$/u;
const BASE32 = /^[A-Z2-7]{16,}$/u;
const MS_PER_SECOND = 1_000;
/** Seconds stay below this until the year 5138; milliseconds passed it in 1973. */
const LARGEST_SECONDS = 100_000_000_000;

const isRow = (value: unknown): value is Row =>
	typeof value === 'object' && value !== null && !Array.isArray(value);
const rowsOf = (value: unknown) =>
	Array.isArray(value) ? value.filter(isRow) : [];
/** Clerk puts a tab before a cell a spreadsheet would run as a formula. */
const textOf = (value: unknown) => {
	const text =
		typeof value === 'string'
			? value.replace(/^\t(?=[=+\-@＝＋－＠])/u, '').trim()
			: '';

	return text === '' ? undefined : text;
};
const first = (row: Row, ...names: string[]) =>
	names.map((name) => textOf(row[name])).find((text) => text !== undefined);
const isYes = (value: unknown) =>
	value === true || (typeof value === 'string' && /^true$/iu.test(value));
const emailOf = (value?: string) =>
	value !== undefined && /^[^\s@]+@[^\s@]+$/u.test(value)
		? value.toLowerCase()
		: undefined;
const listOf = (value: unknown) =>
	(Array.isArray(value) ? value : (textOf(value) ?? '').split(/[,|]/u))
		.map((item) => emailOf(textOf(item)))
		.filter((item) => item !== undefined);
const timeOf = (value: unknown) => {
	const number = typeof value === 'number' ? value : Number(textOf(value));
	const time = Number.isFinite(number)
		? number * (number < LARGEST_SECONDS ? MS_PER_SECOND : 1)
		: Date.parse(textOf(value) ?? '');

	return Number.isFinite(time) && time > 0 ? Math.trunc(time) : undefined;
};
const namesOf = (row: Row, email: string) => {
	const givenName = first(row, 'given_name', 'first_name', 'Given Name');
	const familyName = first(row, 'family_name', 'last_name', 'Family Name');
	const parts = [givenName, familyName].filter((part) => part !== undefined);
	const whole =
		parts.length > 0 ? parts.join(' ') : first(row, 'name', 'Name');

	return {
		familyName,
		givenName,
		// Auth0 fills a missing name with the address.
		name: whole?.toLowerCase() === email ? undefined : whole
	};
};
const passwordOf = (hash?: string, hasher?: string) => {
	if (hash === undefined) return {};

	return PASSWORD.test(hash)
		? { passwordHash: hash }
		: { otherPassword: { hash, hasher } };
};
const secretOf = (value?: string) => {
	const secret = value?.toUpperCase().replaceAll(/[\s=]/gu, '');

	return secret !== undefined && BASE32.test(secret) ? secret : undefined;
};
const providerOf = (name: string) => {
	const plain = name.replace(/^oauth_/u, '');

	return PROVIDERS[plain] ?? plain;
};

const fromClerk = (row: Row) => {
	const addresses = rowsOf(row.email_addresses);
	const main =
		addresses.find(({ id }) => id === row.primary_email_address_id) ??
		addresses[0];
	const verified = listOf(row.verified_email_addresses);
	const email =
		addresses.length > 0
			? emailOf(textOf(main?.email_address))
			: (listOf(row.primary_email_address)[0] ??
				verified[0] ??
				listOf(row.unverified_email_addresses)[0]);
	const id = textOf(row.id);
	if (email === undefined || id === undefined) return undefined;
	const check = main?.verification;
	const person: ExportedPerson = {
		blocked: isYes(row.banned),
		createdAt: timeOf(row.created_at),
		email,
		emailVerified:
			addresses.length > 0
				? isRow(check) && check.status === 'verified'
				: verified.includes(email),
		id,
		identities: rowsOf(row.external_accounts).flatMap((account) => {
			const provider = textOf(account.provider);
			const subject = first(account, 'provider_user_id', 'external_id');

			return provider === undefined || subject === undefined
				? []
				: [{ provider: providerOf(provider), subject }];
		}),
		totpSecret: secretOf(textOf(row.totp_secret)),
		...namesOf(row, email),
		...passwordOf(textOf(row.password_digest), textOf(row.password_hasher))
	};

	return person;
};

const identitiesOf = (row: Row, id: string) => {
	const listed = rowsOf(row.identities).flatMap((identity) => {
		const provider = textOf(identity.provider);
		const subject =
			typeof identity.user_id === 'number'
				? String(identity.user_id)
				: textOf(identity.user_id);

		return provider === undefined || subject === undefined
			? []
			: [{ provider, subject }];
	});
	const [provider = '', ...rest] = id.split('|');
	// A file with few fields still names the first one in the id.
	const all =
		listed.length > 0 ? listed : [{ provider, subject: rest.join('|') }];

	return all
		.filter((identity) => identity.provider !== 'auth0')
		.map(({ provider: name, subject }) => ({
			provider: providerOf(name),
			subject
		}));
};
const fromAuth0 = (row: Row, passwords: Map<string, string>) => {
	const email = emailOf(first(row, 'email', 'Email'));
	const id = first(row, 'user_id', 'Id');
	if (email === undefined || id === undefined) return undefined;
	const hash =
		first(row, 'password_hash', 'passwordHash') ??
		passwords.get(id.replace(/^auth0\|/u, ''));
	const person: ExportedPerson = {
		blocked: isYes(row.blocked) || isYes(row.Blocked),
		createdAt: timeOf(row.created_at ?? row['Created At']),
		email,
		emailVerified:
			isYes(row.email_verified) || isYes(row['Email Verified']),
		id,
		identities: identitiesOf(row, id),
		...namesOf(row, email),
		...passwordOf(hash)
	};

	return person;
};

const readRows = (text: string) => {
	const content = text.replace(/^\uFEFF/u, '').trim();
	if (content.startsWith('[')) return rowsOf(JSON.parse(content));
	if (!content.startsWith('{')) return readCsv(content);

	return rowsOf(
		content
			.split('\n')
			.filter((line) => line.trim() !== '')
			.map((line) => JSON.parse(line))
	);
};
const passwordLine = (row: Row) => {
	const id = isRow(row._id) ? textOf(row._id.$oid) : undefined;
	const hash = textOf(row.passwordHash);

	return id === undefined || hash === undefined
		? undefined
		: ([id.replace(/^auth0\|/u, ''), hash] as const);
};
const isAuth0 = (row: Row) =>
	'user_id' in row || ('Id' in row && 'Email' in row);
const isClerk = (row: Row) => {
	const clerk = [
		'primary_email_address',
		'verified_email_addresses',
		'email_addresses'
	];

	return 'id' in row && clerk.some((name) => name in row);
};

/** Everyone in the files of one export. Give the contents of all its files together, in any
 *  order. Throws an `Error` whose message can be shown when they are not such files. */
export const readUserExport = (files: string[]) => {
	const rows = files.flatMap(readRows);
	const passwords = new Map(
		rows.map(passwordLine).filter((line) => line !== undefined)
	);
	const people = rows.filter((row) => passwordLine(row) === undefined);
	const isFromAuth0 = people.some(isAuth0);
	if (!isFromAuth0 && !people.some(isClerk))
		throw new Error(
			passwords.size > 0
				? 'This is only the password file. Add the user export too.'
				: 'This is not a user export from Auth0 or Clerk.'
		);
	const read = people
		.map((row) =>
			isFromAuth0 ? fromAuth0(row, passwords) : fromClerk(row)
		)
		.filter((person) => person !== undefined);
	const known = new Set(read.map(({ id }) => id.replace(/^auth0\|/u, '')));
	const result: UserExport = {
		passwordsLeft: [...passwords.keys()].filter((id) => !known.has(id))
			.length,
		people: read,
		source: isFromAuth0 ? 'auth0' : 'clerk',
		withoutEmail: people.length - read.length
	};

	return result;
};

/** A password first, then a proven address, then whoever came first. */
const rank = (person: ExportedPerson) =>
	(person.passwordHash === undefined ? 0 : 2) +
	(person.emailVerified ? 1 : 0);

/** Auth0 can hold several accounts at one address, one for each way of signing in. Here an
 *  address has one account, so they become one when each had proven the address. Otherwise
 *  only one is kept: an unproven account may be somebody else's. */
export const joinSameAddress = (people: ExportedPerson[]) => {
	const groups = Map.groupBy(people, ({ email }) => email);
	const joined = [...groups.values()].map((group) => {
		const proven = group.filter(({ emailVerified }) => emailVerified);
		const [kept, ...others] = (
			proven.length > 0 ? proven : group.slice(0, 1)
		).toSorted((left, right) => rank(right) - rank(left));
		if (kept === undefined) throw new Error('An address without anyone');

		return {
			...kept,
			// Being let in through another way would undo a block.
			blocked: group.some(({ blocked }) => blocked),
			identities: [kept, ...others].flatMap(
				({ identities }) => identities
			)
		};
	});

	return { joined: people.length - joined.length, people: joined };
};
