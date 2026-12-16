import { credentialsIntegrationSource } from './credentials/integration';
import {
	defineImplementation,
	defineManifest,
	toolFactory
} from '@absolutejs/manifest';
import { Type } from 'typebox';
import type { AuthConfig } from './types';

const tool = toolFactory<never>();

/* Providers whose citra credentials are the standard clientId/clientSecret
 * pair (see providersFromEnv). Exotic credential shapes (apple) are
 * configured manually in providersConfiguration. */
const COMMON_PROVIDERS = [
	'absolutejs',
	'discord',
	'facebook',
	'github',
	'google',
	'linkedin',
	'microsoft',
	'slack',
	'spotify',
	'twitch'
] as const;

/* Where to actually create the OAuth app for each provider — real developer
 * console deep-links, so a "Create credentials" affordance lands the user on
 * the right page instead of our README. */
const PROVIDER_CONSOLE_URLS: Record<(typeof COMMON_PROVIDERS)[number], string> =
	{
		absolutejs: 'https://absolutejs.ai/dashboard',
		discord: 'https://discord.com/developers/applications',
		facebook: 'https://developers.facebook.com/apps',
		github: 'https://github.com/settings/developers',
		google: 'https://console.cloud.google.com/apis/credentials',
		linkedin: 'https://www.linkedin.com/developers/apps',
		microsoft:
			'https://portal.azure.com/#blade/Microsoft_AAD_RegisteredApps/ApplicationsListBlade',
		slack: 'https://api.slack.com/apps',
		spotify: 'https://developer.spotify.com/dashboard',
		twitch: 'https://dev.twitch.tv/console/apps'
	};

const providerEnv = COMMON_PROVIDERS.flatMap((provider) => {
	const upper = provider.toUpperCase();
	const title = provider.charAt(0).toUpperCase() + provider.slice(1);

	return [
		{
			description: `${title} OAuth client id`,
			docsUrl: PROVIDER_CONSOLE_URLS[provider],
			key: `${upper}_CLIENT_ID`,
			when: `providersConfiguration.${provider}`
		},
		{
			description: `${title} OAuth client secret`,
			docsUrl: PROVIDER_CONSOLE_URLS[provider],
			key: `${upper}_CLIENT_SECRET`,
			secret: true,
			when: `providersConfiguration.${provider}`
		}
	];
});

/* Serializable deep-subset of AuthConfig<unknown>. getUser, all on*
 * callbacks, and the function-bearing feature blocks (credentials, mfa, sso,
 * scim, oidc, …) are wiring concerns. Provider entries omit `credentials` —
 * providersFromEnv merges them from env inside the user's app. */
const settings = Type.Object({
	cleanupIntervalMs: Type.Optional(
		Type.Number({
			description:
				'How often expired sessions are swept, in milliseconds.',
			minimum: 1000,
			title: 'Session cleanup interval',
			'x-group': 'advanced'
		})
	),
	cookieSecure: Type.Optional(
		Type.Boolean({
			description:
				'Only send the sign-in cookie over HTTPS. Leave off in local development.',
			title: 'HTTPS-only cookies',
			'x-group': 'advanced'
		})
	),
	maxSessions: Type.Optional(
		Type.Integer({
			description:
				'How many devices someone can stay signed in on at once.',
			minimum: 1,
			title: 'Signed-in devices per person',
			'x-group': 'sessions'
		})
	),
	providersConfiguration: Type.Optional(
		Type.Record(
			Type.String(),
			Type.Object({
				scope: Type.Optional(
					Type.Array(Type.String(), {
						description:
							'Extra permissions to request from the provider.',
						title: 'Permissions'
					})
				)
			}),
			{
				description:
					'Which services people can sign in with. Each needs a client id and secret from that provider.',
				title: 'Sign-in providers',
				'x-group': 'providers'
			}
		)
	),
	sessionDurationMs: Type.Optional(
		Type.Number({
			description:
				'How long someone stays signed in, in milliseconds. Default is 7 days.',
			minimum: 60000,
			title: 'Stay signed in for',
			'x-group': 'sessions'
		})
	)
});

export const manifest = defineManifest<AuthConfig<unknown>, never>()({
	contract: 2,
	discovery: {
		audiences: ['applications', 'agent-hosts'],
		intents: [
			'authenticate people and agents',
			'issue scoped agent delegations',
			'publish OAuth discovery'
		],
		keywords: [
			'auth',
			'oauth',
			'oidc',
			'agents',
			'delegation',
			'device-flow'
		],
		protocols: ['OAuth 2.0', 'OpenID Connect', 'ID-JAG']
	},
	identity: {
		accent: '#6366f1',
		category: 'auth',
		description:
			'OAuth/OIDC sign-in for people and AI agents, including open auth.md registration, scoped delegation, agent account linking, 60+ providers, passkeys, MFA, enterprise SSO/SCIM, organizations, roles, and API keys.',
		docsUrl: 'https://github.com/absolutejs/auth',
		name: '@absolutejs/auth',
		tagline: 'Let people and agents create accounts and sign in.'
	},
	implements: [
		defineImplementation<never>()({
			contract: 'auth/session-store',
			factory: 'createNeonAuthSessionStore',
			from: '@absolutejs/auth',
			requires: {
				env: [
					{
						description: 'Postgres connection string',
						example: 'postgres://user:pass@host/db',
						key: 'DATABASE_URL',
						secret: true
					}
				]
			},
			title: 'Neon Postgres (persistent sessions)',
			wiring: {
				code: 'createNeonAuthSessionStore(${env.DATABASE_URL} ?? "", decodeSessionUserRecord)',
				imports: [
					{
						from: '@absolutejs/auth',
						names: [
							'createNeonAuthSessionStore',
							'decodeSessionUserRecord'
						]
					}
				]
			}
		}),
		defineImplementation<never>()({
			contract: 'auth/session-store',
			factory: 'createInMemoryAuthSessionStore',
			from: '@absolutejs/auth',
			title: 'In memory (development only — sign-ins reset on restart)',
			wiring: {
				code: 'createInMemoryAuthSessionStore()',
				imports: [
					{
						from: '@absolutejs/auth',
						names: ['createInMemoryAuthSessionStore']
					}
				]
			}
		})
	],
	lifecycle: [
		{
			// Setup inspects the selected adapter before requiring a database.
			command: 'bunx absolute-auth setup',
			id: 'migrate',
			idempotent: true,
			kind: 'migration',
			title: 'Set up the selected sign-in storage',
			when: 'after-install'
		},
		{
			command: 'bunx absolute-auth setup',
			id: 'migrate-upgrade',
			idempotent: true,
			kind: 'migration',
			title: 'Upgrade the selected sign-in storage',
			when: 'after-upgrade'
		}
	],
	presets: [
		{
			id: 'social-login',
			title: 'Social login (Google + GitHub)',
			values: {
				providersConfiguration: { github: {}, google: {} }
			}
		}
	],
	requires: {
		env: providerEnv,
		peers: [{ name: 'elysia', range: '>=1.0', reason: 'plugin host' }],
		services: [
			{
				description: 'Stores accounts, sessions, and audit events',
				id: 'postgres',
				optional: true
			}
		]
	},
	settings,
	slots: {
		sessionStore: {
			configPath: 'authSessionStore',
			contract: 'auth/session-store',
			description: 'Where live sign-in sessions are kept',
			known: [
				'@absolutejs/auth#createNeonAuthSessionStore',
				'@absolutejs/auth#createInMemoryAuthSessionStore',
				'@absolutejs/auth#createPostgresAuthSessionStore',
				'@absolutejs/auth#createRedisAuthSessionStore'
			],
			required: true
		},
		verificationProvider: {
			configPath: 'verificationProvider',
			contract: 'auth/verification-provider',
			description:
				'Provider-managed phone verification for MFA and future passwordless flows',
			known: ['@absolutejs/auth-twilio'],
			required: false
		}
	},
	tools: {
		get_credentials_integration: tool.workspace({
			annotations: { readOnlyHint: true },
			authorization: {
				approval: 'never',
				audience: 'admin',
				effects: ['read'],
				requiredScopes: ['auth:inspect']
			},
			capabilities: ['read'],
			description:
				'Get the package-owned typed email/password API and protected account route recipe. Reuse createCredentialsApi rather than inventing request wrappers. Requires application-owned user callbacks, a durable session and credential store, and real email delivery.',
			input: Type.Object({}),
			handler: () =>
				JSON.stringify({
					configurationModule: 'credentials.config.ts',
					requiredBindings: [
						'authSessionStore',
						'credentialStore',
						'getUserByEmail',
						'onCreateCredentialUser',
						'onSendEmail'
					],
					requiredExport: 'credentialsConfiguration',
					routes: [
						'POST /auth/register',
						'POST /auth/login',
						'POST /auth/verify-email',
						'POST /auth/verify-email/request',
						'POST /auth/reset-password',
						'POST /auth/reset-password/request'
					],
					source: credentialsIntegrationSource,
					validation:
						'Typecheck the generated module and run signup, login, verification, reset and protected-route tests. Never replace missing infrastructure with an in-memory production store or no-op email delivery.'
				})
		}),
		list_sign_in_providers: tool.workspace({
			annotations: { readOnlyHint: true },
			authorization: {
				approval: 'never',
				audience: 'admin',
				effects: ['read'],
				requiredScopes: ['auth:inspect']
			},
			capabilities: ['read', 'glob'],
			description:
				'List which sign-in providers this project has configured, and which are missing credentials.',
			input: Type.Object({}),
			handler: async (_input, workspace) => {
				const files =
					(await workspace.glob?.('**/auth.config.ts')) ?? [];
				const [file] = files;
				if (file === undefined)
					return 'auth is not configured yet — no auth.config.ts found';
				const source = (await workspace.read(file)) ?? '';
				const providers = [...source.matchAll(/(\w+):\s*\{/g)]
					.map((match) => match[1])
					.filter(
						(name) =>
							name !== undefined &&
							name !== 'providersConfiguration' &&
							name !== 'scope'
					);

				return providers.length === 0
					? 'no sign-in providers configured'
					: `configured providers: ${providers.join(', ')}`;
			}
		})
	},
	wiring: [
		{
			description:
				'Sign in with Google, GitHub, and 60+ other services. For email/password use get_credentials_integration and supply application-owned user, storage and email bindings.',
			id: 'default',
			server: {
				code: [
					'.use(',
					'\tawait auth({',
					'\t\t// TODO: return your application user for a session subject.',
					'\t\tgetUser: (sub) => ({ sub }),',
					'\t\tauthSessionStore: ${slot.sessionStore},',
					'\t\tcookieSecure: ${settings.cookieSecure},',
					'\t\tmaxSessions: ${settings.maxSessions},',
					'\t\tprovidersConfiguration: providersFromEnv(${settings.providersConfiguration} ?? {}),',
					'\t\tsessionDurationMs: ${settings.sessionDurationMs}',
					'\t})',
					')'
				].join('\n'),
				imports: [
					{
						from: '@absolutejs/auth',
						names: ['auth', 'providersFromEnv']
					}
				],
				placement: 'server-plugin'
			},
			title: 'Social sign-in (OAuth)'
		}
	]
});
