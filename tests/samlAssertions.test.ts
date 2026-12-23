import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { PGlite } from '@electric-sql/pglite';
import { drizzle } from 'drizzle-orm/pglite';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SignedXml } from 'xml-crypto';
import { blockMigrations } from '../src/migrations';
import {
	createInMemorySamlAssertionStore,
	createPostgresSamlAssertionStore
} from '../src/sso/samlAssertionStore';
import { createNodeSamlAdapter } from '../src/saml';
import type { SamlConnection } from '../src/sso/types';

const ACS_URL = 'https://app.test/sso/saml/acme/acs';
const LIFETIME_MS = 300_000;
let certificate = '';
let directory = '';
let privateKey = '';

beforeAll(async () => {
	directory = await mkdtemp(join(tmpdir(), 'saml-assertions-'));
	const keyFile = join(directory, 'key.pem');
	const certificateFile = join(directory, 'cert.pem');
	const made = Bun.spawnSync([
		'openssl',
		...'req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=idp'.split(' '),
		'-keyout',
		keyFile,
		'-out',
		certificateFile
	]);
	expect(made.exitCode).toBe(0);
	privateKey = await Bun.file(keyFile).text();
	certificate = await Bun.file(certificateFile).text();
});

afterAll(() => rm(directory, { force: true, recursive: true }));

const connection = (): SamlConnection => ({
	config: {
		idpEntityId: 'urn:idp',
		idpSsoUrl: 'https://idp.test/sso',
		idpX509Cert: certificate
	},
	connectionId: 'conn-saml',
	createdAt: 1,
	enabled: true,
	organizationId: 'acme',
	type: 'saml',
	updatedAt: 1
});

const sign = (xml: string, element: string) => {
	const signer = new SignedXml({
		canonicalizationAlgorithm: 'http://www.w3.org/2001/10/xml-exc-c14n#',
		privateKey,
		signatureAlgorithm: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256'
	});
	signer.addReference({
		digestAlgorithm: 'http://www.w3.org/2001/04/xmlenc#sha256',
		transforms: [
			'http://www.w3.org/2000/09/xmldsig#enveloped-signature',
			'http://www.w3.org/2001/10/xml-exc-c14n#'
		],
		xpath: `/*[local-name(.)='${element}']`
	});
	signer.computeSignature(xml);

	return signer.getSignedXml();
};

// The assertion is signed, then the Response around it, as node-saml requires.
const samlResponse = (input: {
	answers?: string;
	expiresAt?: number;
	responseAnswers?: string;
}) => {
	const now = new Date().toISOString();
	const attribute = (name: string, value?: string) =>
		value === undefined ? '' : ` ${name}="${value}"`;
	const expiry = attribute(
		'NotOnOrAfter',
		input.expiresAt === undefined
			? undefined
			: new Date(input.expiresAt).toISOString()
	);
	const assertion = `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_assertion1" Version="2.0" IssueInstant="${now}"><saml:Issuer>urn:idp</saml:Issuer><saml:Subject><saml:NameID>sam@acme.test</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData Recipient="${ACS_URL}"${expiry}${attribute('InResponseTo', input.answers)}/></saml:SubjectConfirmation></saml:Subject><saml:Conditions${expiry}><saml:AudienceRestriction><saml:Audience>https://app.test</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="${now}" SessionIndex="idx-1"/></saml:Assertion>`;

	return Buffer.from(
		sign(
			`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_response1" Version="2.0" IssueInstant="${now}"${attribute('InResponseTo', input.responseAnswers)}><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>${sign(assertion, 'Assertion')}</samlp:Response>`,
			'Response'
		)
	).toString('base64');
};

const validate = async (input: Parameters<typeof samlResponse>[0]) =>
	(await createNodeSamlAdapter()).validateAssertion({
		acsUrl: ACS_URL,
		connection: connection(),
		samlResponse: samlResponse(input)
	});

describe('node-saml adapter', () => {
	test('sends the request id it is given', async () => {
		const adapter = await createNodeSamlAdapter();
		const url = await adapter.createAuthorizationUrl({
			acsUrl: ACS_URL,
			connection: connection(),
			requestId: '_s123'
		});
		const request = new URL(url).searchParams.get('SAMLRequest') ?? '';

		expect(
			Buffer.from(
				Bun.inflateSync(Buffer.from(request, 'base64'))
			).toString()
		).toContain('ID="_s123"');
	});

	test('reads the id, expiry and request from the signed assertion', async () => {
		const expiresAt = Date.now() + LIFETIME_MS;
		const profile = await validate({ answers: '_s123', expiresAt });

		expect(profile).toMatchObject({
			assertionExpiresAt: expiresAt,
			assertionId: '_assertion1',
			inResponseTo: '_s123',
			nameId: 'sam@acme.test'
		});
	});

	test('does not take the request id from outside the assertion', async () => {
		const profile = await validate({
			expiresAt: Date.now() + LIFETIME_MS,
			responseAnswers: '_s123'
		});

		expect(profile.inResponseTo).toBeUndefined();
	});

	test('refuses an assertion that never expires', () => {
		expect(validate({ answers: '_s123' })).rejects.toThrow('NotOnOrAfter');
	});

	test('refuses an assertion changed after signing', async () => {
		const adapter = await createNodeSamlAdapter();
		const changed = Buffer.from(
			samlResponse({
				answers: '_s123',
				expiresAt: Date.now() + LIFETIME_MS
			}),
			'base64'
		)
			.toString()
			.replace('_s123', '_s999');

		expect(
			adapter.validateAssertion({
				acsUrl: ACS_URL,
				connection: connection(),
				samlResponse: Buffer.from(changed).toString('base64')
			})
		).rejects.toThrow('Invalid document signature');
	});
});

const usesOnce = async (
	store: ReturnType<typeof createInMemorySamlAssertionStore>
) => {
	const use = (now: number) =>
		store.consumeAssertion({ expiresAt: 100, key: 'a', now });

	expect(await Promise.all([use(1), use(1)])).toEqual([true, false]);
	expect(await use(2)).toBe(false);
	expect(await use(100)).toBe(true);
};

describe('used assertion record', () => {
	test('in memory: accepts a key once, and forgets it after it expires', () =>
		usesOnce(createInMemorySamlAssertionStore()));

	test('Postgres: the same, on the migrated table', async () => {
		const client = new PGlite();
		try {
			await client.exec(
				blockMigrations.sso.migrations.map(({ sql }) => sql).join('\n')
			);
			await usesOnce(
				createPostgresSamlAssertionStore(drizzle({ client }))
			);
		} finally {
			await client.close();
		}
	});
});
