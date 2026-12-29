// Package-owned offline checks. Only static call metadata is inspected.
const targets = Array.of(
	{ from: '@absolutejs/auth', name: 'auth' },
	{ from: '@absolutejs/auth', name: 'createAuthApplications' },
	{ from: '@absolutejs/auth', name: 'createInMemoryAuthSessionStore' },
	{ from: '@absolutejs/auth', name: 'createNeonAuthSessionStore' },
	{ from: '@absolutejs/auth', name: 'createPostgresAuthSessionStore' },
	{ from: '@absolutejs/auth', name: 'createRedisAuthSessionStore' },
	{ from: '@absolutejs/auth', name: 'generateAgentOAuthGuide' },
	{ from: '@absolutejs/auth', name: 'providersFromEnv' },
	{ from: '@absolutejs/auth/agents', name: 'generateAgentOAuthGuide' },
	{
		from: '@absolutejs/auth/client',
		methods: ['signIn'],
		name: 'createMobileAuthClient'
	},
	{ from: '@absolutejs/auth/client', name: 'createMobileAuthTransport' },
	{
		from: '@absolutejs/auth/client/mobile',
		methods: ['signIn'],
		name: 'createMobileAuthClient'
	},
	{
		from: '@absolutejs/auth/client/mobile',
		name: 'createMobileAuthTransport'
	},
	{ from: '@absolutejs/auth/server', name: 'auth' }
);
const inspect = (input, { absent, unknown }) => {
	const host = (call, review) => {
		const { get, errors, warnings, pending, object, callback, prod } =
			review;
		const enabled = (field) =>
			get(field) !== absent &&
			get(field) !== false &&
			get(field) !== null;
		const same = (first, second) => {
			if (get(first) === unknown || get(second) === unknown)
				pending.add(first);
			else if (get(first) !== get(second))
				errors.add(`Match ${first} to ${second}`);
		};
		const path = (field, fallback) =>
			get(field) === absent ? fallback : get(field);
		callback('getUser');
		if (get('sessions') !== absent && object('sessions'))
			callback('sessions.getUserId');
		object('providersConfiguration');
		if (get('cookieSecure') !== absent)
			verify(
				review,
				get('cookieSecure'),
				'boolean cookieSecure',
				(value) => typeof value === 'boolean'
			);
		if (
			get('authSessionStore') !== absent &&
			get('authSessionStore') !== unknown
		)
			errors.add('Provide a session store object');
		if (prod && get('cookieSecure') === false)
			errors.add('Enable cookieSecure in production');
		if (prod && get('bindLinkingToSession') === false)
			warnings.add('Review account linking without session binding');
		if (prod && get('authSessionStore') === absent)
			warnings.add('Configure a shared session store for production');
		if (call.objectLiteral?.('authSessionStore'))
			for (const field of [
				'getSession',
				'setSession',
				'removeSession',
				'getUnregisteredSession',
				'setUnregisteredSession',
				'removeUnregisteredSession'
			])
				callback(`authSessionStore.${field}`);
		for (const field of [
			'sessionDurationMs',
			'unregisteredSessionDurationMs',
			'maxSessions',
			'apikeys.accessTokenTtlMs',
			'oidc.idTokenTtlMs',
			'oidc.refreshTokenTtlMs',
			'oidc.deviceCodeTtlMs',
			'oidc.socketTicketTtlMs',
			'oidc.backchannelAuthTtlMs',
			'oidc.pushedAuthorizationRequestTtlMs',
			'oidc.accessTokenTtlMs'
		]) {
			if (
				field === 'oidc.accessTokenTtlMs' &&
				call.callback?.(field) === true
			)
				pending.add('access token lifetime callback');
			else review.limit(field);
		}
		const hasOidc = enabled('oidc') && object('oidc');
		if (hasOidc) {
			url(review, get('oidc.issuer'), 'OIDC issuer');
			oidcStores(review);
		}
		if (
			hasOidc &&
			enabled('apikeys.apiClientStore') &&
			enabled('apikeys.accessTokenStore')
		) {
			const api = path('apikeys.tokenRoute', '/auth/api/token'),
				base = path('oidc.oidcRoute', '/oauth2');
			if (api === unknown || base === unknown)
				pending.add('token routes');
			else if (
				typeof base === 'string' &&
				typeof api === 'string' &&
				api.replace(/\/$/, '') === `${base}/token`
			)
				errors.add('Use separate API client and OIDC token routes');
		}

		const active = ['push', 'nativePush'].filter(
			(field) => enabled(field) && object(field)
		);
		if (active.length > 1)
			errors.add('Configure either push or nativePush');
		for (const field of active) {
			if (!enabled('oidc')) errors.add('Push requires OIDC');
			callback(`${field}.route`);
			object(`${field}.registrar`);
			review.required(`${field}.tenant`);
		}
		const reg = 'agentAuth.agentRegistration',
			doc = 'agentAuth.oauthGuide';
		const register = enabled(reg) && object(reg),
			hasGuide = enabled(doc) && object(doc);
		if (!register && !hasGuide) return;
		if (!enabled('oidc'))
			errors.add('Agent registration and guides require OIDC');
		same('agentAuth.authorizationServer', 'oidc.issuer');
		const declared = list(call, review, 'agentAuth.scopes');
		checkScopes(review, declared);
		const checkRegistration = () => {
			for (const key of [
				'assertionTtlMs',
				'attemptTtlMs',
				'claimTtlMs',
				'maxAuthenticationAgeMs',
				'maxCodeAttempts',
				'pollIntervalSeconds',
				'tokenTtlMs'
			]) {
				const value = get(`${reg}.${key}`);
				if (value !== absent)
					verify(
						review,
						value,
						`positive ${key}`,
						(amount) =>
							typeof amount === 'number' &&
							Number.isFinite(amount) &&
							amount > 0
					);
			}
			if (get(`${reg}.allowAnonymous`) === true)
				callback(`${reg}.revokeAccessTokens`);
			for (const field of ['preClaimScopes', 'postClaimScopes'])
				checkScopes(
					review,
					list(
						call,
						review,
						`${reg}.${field}`,
						field === 'preClaimScopes'
					),
					declared
				);
		};
		if (register) checkRegistration();
		if (hasGuide) {
			same(`${doc}.authorizationServer`, 'agentAuth.authorizationServer');
			guide(call, review, `${doc}.`, declared);
		}
		if (hasGuide && register) {
			const guidePath = path(`${reg}.guideRoute`, '/auth.md'),
				docPath = path(`${doc}.route`, '/auth.md');
			if (guidePath === unknown || docPath === unknown)
				pending.add('agent guide routes');
			else if (guidePath === docPath)
				errors.add('Use separate agent guide routes');
		}
	};
	const verify = (review, value, label, test) => {
		if (value === unknown) review.pending.add(label);
		else if (!test(value)) review.errors.add(`Check ${label}`);
	};
	const url = (review, value, label, isGuide = false) => {
		if (value === unknown) {
			review.pending.add(label);
			return undefined;
		}
		const u = typeof value === 'string' ? URL.parse(value) : null;
		const loopback =
			u?.protocol === 'http:' &&
			['localhost', '127.0.0.1', ...(isGuide ? [] : ['[::1]'])].includes(
				u.hostname
			);
		if (
			!u ||
			(!loopback && u.protocol !== 'https:') ||
			u.username ||
			u.password ||
			u.hash ||
			(!isGuide && u.search)
		) {
			review.errors.add(
				`Use HTTPS without credentials or a fragment for ${label}`
			);
			return undefined;
		}
		if (loopback && review.prod)
			review.warnings.add(`Verify loopback ${label} in production`);
		return u;
	};
	const oidcStores = (review) => {
		const { get, text, callback, object, errors, pending } = review;
		callback('oidc.getUserId');
		for (const [store, methods] of Object.entries({
			authorizationCodeStore: [
				'consumeCode',
				'deleteForUserClient',
				'saveCode'
			],
			clientStore: ['findClient'],
			refreshTokenStore: [
				'consumeToken',
				'deleteForUser',
				'deleteForUserClient',
				'getToken',
				'listClientIdsForUser',
				'listConnections',
				'revokeByConsumedToken',
				'rotateToken',
				'saveToken'
			]
		})) {
			const path = `oidc.${store}`;
			if (object(path))
				for (const key of methods) callback(`${path}.${key}`);
		}
		if (!object('oidc.signingKey')) return;
		const key = 'oidc.signingKey.';
		text(`${key}kid`);
		if (object(`${key}publicJwk`)) {
			const secret = get(`${key}publicJwk.d`);
			if (secret === unknown) pending.add('public JWK fields');
			else if (secret !== absent)
				errors.add('Remove private key material from the public JWK');
		}
		const local = get(`${key}privateJwk`),
			sign = get(`${key}sign`);
		if (local === absent) callback(`${key}sign`);
		else if (sign === absent) object(`${key}privateJwk`);
		else if (local === unknown || sign === unknown)
			pending.add('choose a single signing source');
		else errors.add('Choose a single signing source');
	};
	const list = (call, review, key, optional = false) => {
		if (optional && review.get(key) === absent) return undefined;
		const items = call.members?.(key, 'list');
		if (!items) {
			if (review.get(key) === unknown && !call.objectLiteral?.(key))
				review.pending.add(key);
			else review.errors.add(`Supply a list for ${key}`);
		}
		return items?.map((i) => i.literal('$self'));
	};
	const checkScopes = (review, values, declared) => {
		for (const value of values ?? []) {
			verify(review, value, 'nonblank OAuth scope', nonblank);
			if (
				typeof value !== 'string' ||
				!declared ||
				declared.includes(value)
			)
				continue;
			if (declared.includes(unknown))
				review.pending.add('declared agent scopes');
			else
				review.errors.add(
					'Declare requested scopes in agentAuth.scopes'
				);
		}
	};
	const nonblank = (value) =>
		typeof value === 'string' && value.trim().length > 0;
	const guide = (call, review, prefix = '', declared) => {
		const server = `${prefix}authorizationServer`,
			resources = `${prefix}resources`;
		review.text(`${prefix}serviceName`);
		url(review, review.get(server), 'guide authorization server', true);
		const rows = call.members?.(resources, 'list');
		if (
			!rows &&
			review.get(resources) === unknown &&
			!call.objectLiteral?.(resources)
		)
			review.pending.add('guide resources');
		else if (!rows?.length)
			review.errors.add('Supply at least one guide resource');
		const seen = new Set();
		for (const row of rows ?? []) {
			verify(
				review,
				row.literal('name'),
				'guide resource name',
				nonblank
			);
			url(
				review,
				row.literal('metadataUrl'),
				'resource metadata URL',
				true
			);
			const href = url(
				review,
				row.literal('resource'),
				'protected resource URL',
				true
			)?.href;
			if (href && seen.has(href))
				review.errors.add('Use unique OAuth guide resources');
			if (href) seen.add(href);
			const scopes = row.list?.('scopes');
			if (!scopes && row.literal('scopes') === unknown)
				review.pending.add('resource scopes');
			else if (!scopes?.length)
				review.errors.add('Declare guide resource scopes');
			checkScopes(review, scopes, declared);
		}
	};
	const signIn = (call, review) => {
		if (
			review.get('authorizationParameters') === absent ||
			!review.object('authorizationParameters')
		)
			return;
		for (const key of [
			'client_id',
			'code_challenge',
			'code_challenge_method',
			'nonce',
			'redirect_uri',
			'response_type',
			'state'
		]) {
			const name = `authorizationParameters.${key}`;
			const value = review.get(name);
			if (
				value === unknown &&
				!call
					.members?.('authorizationParameters', 'registry')
					?.some((member) => member.name === key)
			)
				review.pending.add(name);
			else if (value !== absent)
				review.errors.add(`Leave ${key} under mobile client control`);
		}
	};
	const mobileClient = (call, review) => {
		if (call.name === 'createMobileAuthTransport') {
			if (review.object('$self'))
				for (const field of ['fetchOptional', 'signIn', 'signOut'])
					review.callback(field);
			const base = call.argumentLiteral?.(1, 'baseUrl');
			if (base !== undefined && base !== absent)
				url(review, base, 'mobile transport base URL');
			return;
		}
		mobileOptions(call, review);
		verify(
			review,
			review.get('redirectUri'),
			'an absolute mobile redirect URI',
			(value) => {
				const u = typeof value === 'string' ? URL.parse(value) : null;
				return (
					Boolean(u) &&
					!u.username &&
					!u.password &&
					!['javascript:', 'data:', 'file:'].includes(u.protocol)
				);
			}
		);
		if (review.object('storage')) {
			for (const field of ['get', 'set', 'remove'])
				review.callback(`storage.${field}`);
			for (const field of ['capability', 'withLock'])
				review.callback(`storage.${field}`, true);
		}
		if (review.object('links'))
			for (const field of ['getLaunchUrl', 'onOpen', 'openExternal'])
				review.callback(`links.${field}`);
		if (review.get('lifecycle') !== absent && review.object('lifecycle'))
			review.callback('lifecycle.onResume', true);
	};
	const mobileOptions = (call, review) => {
		const { get, text, callback, limit, object } = review;
		text('clientId');
		url(review, get('issuer'), 'issuer');
		limit('clockSkewMs', 0);
		for (const field of ['fetch', 'now', 'beforeSignOut'])
			callback(field, true);
		if (get('crypto') !== absent && object('crypto'))
			for (const field of ['randomBytes', 'digestSha256', 'verifyEs256'])
				callback(`crypto.${field}`);
		for (const value of list(call, review, 'scopes', true) ?? [])
			verify(review, value, 'mobile scope', nonblank);
		for (const value of list(call, review, 'allowedOrigins', true) ?? []) {
			const origin = url(review, value, 'allowedOrigins entry');
			if (origin && origin.pathname !== '/')
				review.warnings.add(
					'Mobile auth grants access to the whole origin. Remove the path from allowedOrigins'
				);
		}
	};
	const sessions = (call, review) => {
		if (call.name === 'createInMemoryAuthSessionStore') {
			if (review.prod)
				review.warnings.add(
					'Process-local sessions are lost on restart. Use a shared persistent store across replicas'
				);
			return;
		}
		if (call.name === 'createNeonAuthSessionStore')
			verify(
				review,
				review.get('$self'),
				'Neon Postgres URL',
				(value) =>
					typeof value === 'string' &&
					/^postgres(?:ql)?:$/.test(URL.parse(value)?.protocol ?? '')
			);
		else if (review.object('$self')) {
			const keys =
				call.name === 'createRedisAuthSessionStore'
					? ['get', 'set', 'del', 'keys']
					: ['select', 'insert', 'delete'];
			for (const field of keys) review.callback(field);
		}
		const decoder = call.argumentCallback?.(1);
		if (decoder === unknown) review.pending.add('session decoder');
		else if (decoder !== true)
			review.errors.add(
				'Supply a session user decoder as the second argument'
			);
		if (call.name === 'createRedisAuthSessionStore') {
			const prefix = call.argumentLiteral?.(2);
			if (prefix !== undefined && prefix !== absent)
				verify(
					review,
					prefix,
					'a nonblank Redis session prefix without glob patterns',
					(value) =>
						typeof value === 'string' &&
						value.trim().length > 0 &&
						!/[*?[\]]/.test(value)
				);
		}
	};
	const { call } = input;
	if (call.method === 'signIn') signIn(call, input);
	else if (
		['createMobileAuthClient', 'createMobileAuthTransport'].includes(
			call.name
		)
	)
		mobileClient(call, input);
	else if (call.name.endsWith('AuthSessionStore')) sessions(call, input);
	else if (call.name === 'generateAgentOAuthGuide') guide(call, input);
	else if (call.name === 'providersFromEnv') {
		if (!input.object('$self')) return;
		const options = call.members?.('$self', 'registry');
		if (!options) input.pending.add('providers');
		const inspectProvider = (option) => {
			const scopes = option.list?.('scope');
			if (scopes) checkScopes(input, scopes);
			else if (option.literal('scope') === unknown)
				input.pending.add('provider scopes');
			else if (option.literal('scope') !== absent)
				input.errors.add('Supply a list of provider scopes');
		};
		options?.forEach(inspectProvider);
	} else if (input.object('$self')) host(call, input);
};

export default {
	contract: 1,
	check(context) {
		if (!context.reviewSource)
			return [
				{
					detail: 'Use Doctor 0.147.0 or later for package source checks.',
					id: 'source',
					label: 'auth diagnostics',
					status: 'skip'
				}
			];
		return context.reviewSource(targets, inspect);
	}
};
