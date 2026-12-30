import { Elysia, t } from 'elysia';
import type { RouteString } from '../types';
import {
	DEFAULT_SCIM_ROUTE,
	resolveScimOrganization,
	type ScimConfig
} from './config';
import { isScimConflict } from './conflict';
import {
	applyGroupPatch,
	applyPatch,
	listResponse,
	parseFilter,
	parseGroupInput,
	parseUserInput,
	resourceTypeList,
	resourceTypeOne,
	schemaList,
	schemaOne,
	scimError,
	scimJson,
	serviceProviderConfig,
	toGroupResource,
	toUserResource
} from './serialize';

const SCIM_OK = 200;
const SCIM_CREATED = 201;
const SCIM_NO_CONTENT = 204;
const SCIM_BAD_REQUEST = 400;
const SCIM_UNAUTHORIZED = 401;
const SCIM_NOT_FOUND = 404;
const SCIM_CONFLICT = 409;
const SCIM_NOT_IMPLEMENTED = 501;
const SCIM_CONTENT_TYPE = 'application/scim+json';

const unauthorized = () =>
	scimError(SCIM_UNAUTHORIZED, 'Invalid or missing SCIM bearer token');

const notImplemented = () =>
	scimError(SCIM_NOT_IMPLEMENTED, 'Group provisioning is not configured');

const ListQuery = t.Object({
	count: t.Optional(t.Numeric()),
	filter: t.Optional(t.String()),
	startIndex: t.Optional(t.Numeric())
});

const badFilter = () =>
	scimError(
		SCIM_BAD_REQUEST,
		'Only filters like userName eq "someone@example.com" are supported',
		'invalidFilter'
	);

export const scimRoutes = ({
	customAttributes,
	getScimGroup,
	getScimUser,
	listScimGroups,
	listScimUsers,
	onScimGroupCreate,
	onScimGroupDelete,
	onScimGroupReplace,
	onScimUserCreate,
	onScimUserDeactivate,
	onScimUserReplace,
	scimRoute = DEFAULT_SCIM_ROUTE,
	scimTokenStore
}: ScimConfig) => {
	const usersRoute: RouteString = `${scimRoute}/Users`;
	const userRoute: RouteString = `${scimRoute}/Users/:id`;
	const groupsRoute: RouteString = `${scimRoute}/Groups`;
	const groupRoute: RouteString = `${scimRoute}/Groups/:id`;
	const spcRoute: RouteString = `${scimRoute}/ServiceProviderConfig`;
	const schemasRoute: RouteString = `${scimRoute}/Schemas`;
	const schemaRoute: RouteString = `${scimRoute}/Schemas/:id`;
	const resourceTypesRoute: RouteString = `${scimRoute}/ResourceTypes`;
	const resourceTypeRoute: RouteString = `${scimRoute}/ResourceTypes/:id`;
	const extensionSchemas = customAttributes?.schemas ?? [];

	const userLocation = (requestUrl: string, id: string) =>
		`${new URL(requestUrl).origin}${scimRoute}/Users/${id}`;
	const groupLocation = (requestUrl: string, id: string) =>
		`${new URL(requestUrl).origin}${scimRoute}/Groups/${id}`;
	const schemasLocation = (requestUrl: string) =>
		`${new URL(requestUrl).origin}${scimRoute}/Schemas`;
	const resourceTypesLocation = (requestUrl: string) =>
		`${new URL(requestUrl).origin}${scimRoute}/ResourceTypes`;
	const usersEndpoint = `${scimRoute}/Users`;
	/* A directory told about groups sends them, and then reports every refusal. */
	const groupsEndpoint =
		onScimGroupCreate === undefined ? undefined : `${scimRoute}/Groups`;

	return (
		new Elysia()
			// Okta / Azure AD send `Content-Type: application/scim+json`, which Elysia does not
			// parse as JSON by default.
			.onParse(async ({ contentType, request }) => {
				if (contentType !== SCIM_CONTENT_TYPE) return undefined;
				const body = await request.text();

				// Some directories name a content type on a DELETE that has no body.
				return body === '' ? {} : JSON.parse(body);
			})
			.onError(({ error }) =>
				isScimConflict(error)
					? scimError(SCIM_CONFLICT, error.message, 'uniqueness')
					: undefined
			)
			.get(spcRoute, async ({ headers, request }) => {
				const organizationId = await resolveScimOrganization(
					scimTokenStore,
					headers.authorization
				);
				if (organizationId === undefined) return unauthorized();

				return scimJson(
					serviceProviderConfig(
						`${new URL(request.url).origin}${spcRoute}`
					),
					SCIM_OK
				);
			})
			.post(usersRoute, async ({ body, headers, request }) => {
				const organizationId = await resolveScimOrganization(
					scimTokenStore,
					headers.authorization
				);
				if (organizationId === undefined) return unauthorized();

				const input = parseUserInput(body, customAttributes);
				if (input === undefined) {
					return scimError(
						SCIM_BAD_REQUEST,
						'Request body is not a valid SCIM User',
						'invalidValue'
					);
				}

				const user = await onScimUserCreate({ input, organizationId });

				return scimJson(
					toUserResource(
						user,
						userLocation(request.url, user.id),
						customAttributes
					),
					SCIM_CREATED
				);
			})
			.get(
				usersRoute,
				{ query: ListQuery },
				async ({ headers, query, request }) => {
					const organizationId = await resolveScimOrganization(
						scimTokenStore,
						headers.authorization
					);
					if (organizationId === undefined) return unauthorized();

					const filter = parseFilter(query.filter);
					if (filter === null) return badFilter();
					const users = await listScimUsers({
						filter,
						organizationId
					});
					const resources = users.map((user) =>
						toUserResource(
							user,
							userLocation(request.url, user.id),
							customAttributes
						)
					);

					return scimJson(listResponse(resources, query), SCIM_OK);
				}
			)
			.get(
				userRoute,
				{ params: t.Object({ id: t.String() }) },
				async ({ headers, params: { id }, request }) => {
					const organizationId = await resolveScimOrganization(
						scimTokenStore,
						headers.authorization
					);
					if (organizationId === undefined) return unauthorized();

					const user = await getScimUser({ id, organizationId });
					if (user === undefined) {
						return scimError(SCIM_NOT_FOUND, 'User not found');
					}

					return scimJson(
						toUserResource(
							user,
							userLocation(request.url, id),
							customAttributes
						),
						SCIM_OK
					);
				}
			)
			.put(
				userRoute,
				{ params: t.Object({ id: t.String() }) },
				async ({ body, headers, params: { id }, request }) => {
					const organizationId = await resolveScimOrganization(
						scimTokenStore,
						headers.authorization
					);
					if (organizationId === undefined) return unauthorized();

					const input = parseUserInput(body, customAttributes);
					if (input === undefined) {
						return scimError(
							SCIM_BAD_REQUEST,
							'Request body is not a valid SCIM User',
							'invalidValue'
						);
					}

					const user = await onScimUserReplace({
						id,
						input,
						organizationId
					});
					if (user === undefined) {
						return scimError(SCIM_NOT_FOUND, 'User not found');
					}

					return scimJson(
						toUserResource(
							user,
							userLocation(request.url, id),
							customAttributes
						),
						SCIM_OK
					);
				}
			)
			.patch(
				userRoute,
				{ params: t.Object({ id: t.String() }) },
				async ({ body, headers, params: { id }, request }) => {
					const organizationId = await resolveScimOrganization(
						scimTokenStore,
						headers.authorization
					);
					if (organizationId === undefined) return unauthorized();

					const current = await getScimUser({ id, organizationId });
					if (current === undefined) {
						return scimError(SCIM_NOT_FOUND, 'User not found');
					}

					const user = await onScimUserReplace({
						id,
						input: applyPatch(current, body),
						organizationId
					});
					if (user === undefined) {
						return scimError(SCIM_NOT_FOUND, 'User not found');
					}

					return scimJson(
						toUserResource(
							user,
							userLocation(request.url, id),
							customAttributes
						),
						SCIM_OK
					);
				}
			)
			.delete(
				userRoute,
				{ params: t.Object({ id: t.String() }) },
				async ({ headers, params: { id } }) => {
					const organizationId = await resolveScimOrganization(
						scimTokenStore,
						headers.authorization
					);
					if (organizationId === undefined) return unauthorized();

					await onScimUserDeactivate({ id, organizationId });

					return new Response(null, { status: SCIM_NO_CONTENT });
				}
			)
			.post(groupsRoute, async ({ body, headers, request }) => {
				const organizationId = await resolveScimOrganization(
					scimTokenStore,
					headers.authorization
				);
				if (organizationId === undefined) return unauthorized();
				if (onScimGroupCreate === undefined) return notImplemented();

				const input = parseGroupInput(body);
				if (input === undefined) {
					return scimError(
						SCIM_BAD_REQUEST,
						'Request body is not a valid SCIM Group',
						'invalidValue'
					);
				}

				const group = await onScimGroupCreate({
					input,
					organizationId
				});

				return scimJson(
					toGroupResource(
						group,
						groupLocation(request.url, group.id)
					),
					SCIM_CREATED
				);
			})
			.get(
				groupsRoute,
				{ query: ListQuery },
				async ({ headers, query, request }) => {
					const organizationId = await resolveScimOrganization(
						scimTokenStore,
						headers.authorization
					);
					if (organizationId === undefined) return unauthorized();
					if (listScimGroups === undefined) return notImplemented();

					const filter = parseFilter(query.filter);
					if (filter === null) return badFilter();
					const groups = await listScimGroups({
						filter,
						organizationId
					});
					const resources = groups.map((group) =>
						toGroupResource(
							group,
							groupLocation(request.url, group.id)
						)
					);

					return scimJson(listResponse(resources, query), SCIM_OK);
				}
			)
			.get(
				groupRoute,
				{ params: t.Object({ id: t.String() }) },
				async ({ headers, params: { id }, request }) => {
					const organizationId = await resolveScimOrganization(
						scimTokenStore,
						headers.authorization
					);
					if (organizationId === undefined) return unauthorized();
					if (getScimGroup === undefined) return notImplemented();

					const group = await getScimGroup({ id, organizationId });
					if (group === undefined) {
						return scimError(SCIM_NOT_FOUND, 'Group not found');
					}

					return scimJson(
						toGroupResource(group, groupLocation(request.url, id)),
						SCIM_OK
					);
				}
			)
			.put(
				groupRoute,
				{ params: t.Object({ id: t.String() }) },
				async ({ body, headers, params: { id }, request }) => {
					const organizationId = await resolveScimOrganization(
						scimTokenStore,
						headers.authorization
					);
					if (organizationId === undefined) return unauthorized();
					if (onScimGroupReplace === undefined)
						return notImplemented();

					const input = parseGroupInput(body);
					if (input === undefined) {
						return scimError(
							SCIM_BAD_REQUEST,
							'Request body is not a valid SCIM Group',
							'invalidValue'
						);
					}

					const group = await onScimGroupReplace({
						id,
						input,
						organizationId
					});
					if (group === undefined) {
						return scimError(SCIM_NOT_FOUND, 'Group not found');
					}

					return scimJson(
						toGroupResource(group, groupLocation(request.url, id)),
						SCIM_OK
					);
				}
			)
			.patch(
				groupRoute,
				{ params: t.Object({ id: t.String() }) },
				async ({ body, headers, params: { id }, request }) => {
					const organizationId = await resolveScimOrganization(
						scimTokenStore,
						headers.authorization
					);
					if (organizationId === undefined) return unauthorized();
					if (
						getScimGroup === undefined ||
						onScimGroupReplace === undefined
					) {
						return notImplemented();
					}

					const current = await getScimGroup({ id, organizationId });
					if (current === undefined) {
						return scimError(SCIM_NOT_FOUND, 'Group not found');
					}

					const group = await onScimGroupReplace({
						id,
						input: applyGroupPatch(current, body),
						organizationId
					});
					if (group === undefined) {
						return scimError(SCIM_NOT_FOUND, 'Group not found');
					}

					return scimJson(
						toGroupResource(group, groupLocation(request.url, id)),
						SCIM_OK
					);
				}
			)
			.delete(
				groupRoute,
				{ params: t.Object({ id: t.String() }) },
				async ({ headers, params: { id } }) => {
					const organizationId = await resolveScimOrganization(
						scimTokenStore,
						headers.authorization
					);
					if (organizationId === undefined) return unauthorized();
					if (onScimGroupDelete === undefined)
						return notImplemented();

					await onScimGroupDelete({ id, organizationId });

					return new Response(null, { status: SCIM_NO_CONTENT });
				}
			)
			// /Schemas + /ResourceTypes are required-but-not-always-shipped pieces of SCIM 2.0
			// discovery. Okta + Azure AD probe them during connection setup; with the core schemas
			// always emitted and the consumer's `customAttributes.schemas` appended, the IdP gets
			// a complete answer instead of the 404/501 we used to return.
			.get(schemasRoute, async ({ headers, request }) => {
				const organizationId = await resolveScimOrganization(
					scimTokenStore,
					headers.authorization
				);
				if (organizationId === undefined) return unauthorized();

				return scimJson(
					schemaList(schemasLocation(request.url), extensionSchemas),
					SCIM_OK
				);
			})
			.get(
				schemaRoute,
				{ params: t.Object({ id: t.String() }) },
				async ({ headers, params: { id }, request }) => {
					const organizationId = await resolveScimOrganization(
						scimTokenStore,
						headers.authorization
					);
					if (organizationId === undefined) return unauthorized();

					const schema = schemaOne(
						`${schemasLocation(request.url)}/${id}`,
						id,
						extensionSchemas
					);
					if (schema === undefined) {
						return scimError(SCIM_NOT_FOUND, 'Schema not found');
					}

					return scimJson(schema, SCIM_OK);
				}
			)
			.get(resourceTypesRoute, async ({ headers, request }) => {
				const organizationId = await resolveScimOrganization(
					scimTokenStore,
					headers.authorization
				);
				if (organizationId === undefined) return unauthorized();

				return scimJson(
					resourceTypeList(
						resourceTypesLocation(request.url),
						usersEndpoint,
						groupsEndpoint,
						extensionSchemas
					),
					SCIM_OK
				);
			})
			.get(
				resourceTypeRoute,
				{ params: t.Object({ id: t.String() }) },
				async ({ headers, params: { id }, request }) => {
					const organizationId = await resolveScimOrganization(
						scimTokenStore,
						headers.authorization
					);
					if (organizationId === undefined) return unauthorized();

					const resourceType = resourceTypeOne(
						`${resourceTypesLocation(request.url)}/${id}`,
						id,
						usersEndpoint,
						groupsEndpoint,
						extensionSchemas
					);
					if (resourceType === undefined) {
						return scimError(
							SCIM_NOT_FOUND,
							'ResourceType not found'
						);
					}

					return scimJson(resourceType, SCIM_OK);
				}
			)
	);
};
