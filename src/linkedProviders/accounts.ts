import { neon } from '@neondatabase/serverless';
import type {
	LinkedAccountStore,
	LinkedAccountState,
	LinkedAccountKey
} from '@absolutejs/linked-providers';
import type { SecretCipher } from '../compliance/cipher';

export const LINKED_ACCOUNT_SQL = `
CREATE TABLE IF NOT EXISTS public.absolute_linked_account (
 tenant text NOT NULL, grant_id text NOT NULL, revision bigint NOT NULL CHECK(revision>0),
 payload text NOT NULL, PRIMARY KEY(tenant, grant_id)
);
CREATE TABLE IF NOT EXISTS public.absolute_linked_audit (
 tenant text NOT NULL, grant_id text NOT NULL, revision bigint NOT NULL, decision jsonb NOT NULL,
 PRIMARY KEY(tenant, grant_id, revision)
);
CREATE OR REPLACE FUNCTION public.absolute_linked_commit(
 t text, g text, expected bigint, sealed text, audit jsonb
) RETURNS boolean LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog AS $$
BEGIN
 IF expected=0 THEN
  INSERT INTO public.absolute_linked_account VALUES(t,g,1,sealed) ON CONFLICT DO NOTHING;
 ELSE
  UPDATE public.absolute_linked_account SET payload=sealed,revision=expected+1
    WHERE tenant=t AND grant_id=g AND revision=expected;
 END IF;
 IF NOT FOUND THEN RETURN false; END IF;
 INSERT INTO public.absolute_linked_audit VALUES(t,g,expected+1,audit);
 RETURN true;
END;
$$;
`;

export type LinkedAccountQuery = (
	statement: string,
	values: string[]
) => Promise<readonly Record<string, unknown>[]>;
const protect = async (
	key: LinkedAccountKey,
	state: LinkedAccountState,
	cipher: SecretCipher
) => {
	const input = JSON.stringify({
		grantId: key.grantId,
		state,
		tenant: key.tenant
	});
	const output = await cipher.encrypt(input);
	if (!output || output === input)
		throw new Error('Linked account protection failed');

	return output;
};
export const createNeonLinkedAccountStore = ({
	databaseUrl,
	cipher
}: {
	databaseUrl: string;
	cipher: SecretCipher;
}) => {
	const sql = neon(databaseUrl);

	return createPostgresLinkedAccountStore({
		cipher,
		query: async (statement, values) => sql.query(statement, values)
	});
};
export const createPostgresLinkedAccountStore = ({
	query,
	cipher
}: {
	query: LinkedAccountQuery;
	cipher: SecretCipher;
}): LinkedAccountStore => ({
	durable: true,
	commit: async (key, expected, next, audit) => {
		if (
			!Number.isSafeInteger(expected) ||
			expected < 0 ||
			next.revision !== expected + 1 ||
			!Number.isSafeInteger(next.revision) ||
			next.grant.id !== key.grantId
		)
			throw new Error('Invalid linked account revision');
		try {
			const payload = await protect(key, next, cipher);
			const result = await query(
				'select public.absolute_linked_commit($1,$2,$3::bigint,$4,$5::jsonb) as accepted',
				[
					key.tenant,
					key.grantId,
					String(expected),
					payload,
					JSON.stringify(audit)
				]
			);

			return result.length === 1 && result[0]?.accepted === true;
		} catch {
			throw new Error('Linked account commit unavailable');
		}
	},
	read: async (key) => {
		try {
			const rows = await query(
				'select revision,payload from public.absolute_linked_account where tenant=$1 and grant_id=$2',
				[key.tenant, key.grantId]
			);
			if (rows.length === 0) return null;
			const [row] = rows;
			if (rows.length !== 1 || !row || typeof row.payload !== 'string')
				throw new Error('Invalid row');
			const record: LinkedAccountKey & { state: LinkedAccountState } =
				JSON.parse(await cipher.decrypt(row.payload));
			if (
				record.tenant === key.tenant &&
				record.grantId === key.grantId &&
				record.state.revision === Number(row.revision) &&
				record.state.grant.id === key.grantId
			)
				return record.state;
		} catch {
			throw new Error('Linked account read unavailable');
		}
		throw new Error('Invalid linked account state');
	}
});
