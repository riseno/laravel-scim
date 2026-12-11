# API reference

Every public item of `laravel_scim`, and every endpoint, one line each. `use
laravel_scim::prelude::*;` imports the trait, the models and laravel-organization's
`BelongsToTenant`. Methods return `laravel::Result`; a failure carries an [`Error`](#error) with its
HTTP status.

## Setup

| Item | Signature | Does |
| --- | --- | --- |
| `ScimServiceProvider<U>` | `::<User>::new()` | Registers the endpoints under `SCIM_PREFIX` behind `AuthenticateScim`, the migrations, `scim:token`, and SCIM error bodies; register it after `OrganizationServiceProvider` |
| | `.group_role(group: &str, role: impl Into<Role>)` | Members of the SCIM group named `group` (any case) get laravel-organization's `role`, as `Role::Admin` or `Role::custom("billing")`; the first mapping naming one of a user's groups decides, none gives `member`. With any mapping, groups decide roles; boot fails on a role `OrganizationServiceProvider::roles` doesn't list, or the owner |
| | `.delete_deprovisioned_users()` | Deprovisioning also deletes the account, through the model, when this organization's SCIM made it and it's in no other organization |
| `Provisionable` | `impl Provisionable for User {}` | The user as SCIM provisions it; needs laravel-organization's `HasOrganizations` |
| | `fn scim_columns(user: &ScimUser, columns: Values) -> Values` | The columns written to the account on create and on each change; `columns` holds the defaults: `name`, `first_name`, `last_name`, each when the table has it. The package writes `email` and `email_verified_at` after it, so those set here are ignored; a linked account keeps its address, with a warning, when the new one is off the organization's verified domains or another account's |
| | `.scim_user() -> Option<ScimUser>` | The user's SCIM user in the current organization |
| | `.scim_groups() -> Vec<ScimGroup>` | Their SCIM groups in the current organization |
| `AuthenticateScim` | middleware | On every SCIM route: the bearer token's organization made current with `execute`; `401`, `403` suspended, `429` past `SCIM_RATE_LIMIT` or 30 wrong tokens a minute from one address |
| `ScimConfig` | section | `prefix`, `rate_limit`, `max_results` |

## Tokens

| Item | Signature | Does |
| --- | --- | --- |
| `ScimToken` | `#[model]`, central: `id, organization_id, old_token_expires_at, last_provisioned_at, created_at, updated_at` | `scim_tokens`, unique per organization; keeps the token's SHA-256, and the replaced one's until `old_token_expires_at` |
| | `ScimToken::issue(&organization) -> NewScimToken` | The organization's first token; `TokenExists` when it has one |
| | `ScimToken::rotate(&organization) -> PendingRotation` | `.await` it: a new token in place of the old, which works for another hour; rotating again ends it |
| | `ScimToken::revoke(&organization) -> bool` | Delete it, and the old one; whether there was one |
| | `ScimToken::of(&organization) -> Option<ScimToken>` | The token's dates, never its text |
| `PendingRotation` | `.keep_old_for(length: impl Into<ExactDuration>)` | How long the old token works, as `10.minutes()`; zero stops it at once |
| `NewScimToken` | `token, plain_text_token`; derefs to `ScimToken` | The token just issued, `scim_` and 48 letters and digits; `Debug` shows `[redacted]` |
| `scim:token` | `laravel scim:token <slug> [--rotate [--keep-old-for=<length>] \| --revoke]` | The same from the console; prints the token once and the base URL; `--keep-old-for` takes `10m`, `2h`, `1d` or `0` |

## Stored resources

| Item | Signature | Does |
| --- | --- | --- |
| `ScimUser` | `#[model]`, `#[belongs_to_organization]`: `id: Uuid, organization_id, user_id, user_name, external_id, active, attributes: Value, version, created_at, updated_at` | `scim_users`: the resource as sent (without `id`, `meta`, `schemas`, `password`), linked to an account, none while the address is off the organization's verified domains |
| | `.attribute(path) -> Option<&Value>` | An attribute by RFC 7644 path, case-insensitive: `title`, `name.givenName`, `urn:..:User:department` |
| | `.email()`, `.name()`, `.given_name()`, `.family_name()` | The account's defaults: primary, else work, else first email, else an address `userName`; `displayName`, else formatted name, else parts, else `userName` |
| | `.enterprise() -> EnterpriseUser` | RFC 7643 §4.3, scim_v2's type; each attribute `Asserted`, `.into_option()` |
| | `.groups() -> Vec<ScimGroup>` | The user's groups |
| | `.user::<U>() -> Option<U>` | The account |
| `ScimGroup` | `#[model]`, `#[belongs_to_organization]`: `id: Uuid, organization_id, display_name, external_id, version, created_at, updated_at` | `scim_groups`, `displayName` unique in the organization without case |
| | `.members() -> Vec<ScimUser>` | The group's members, by `userName` |
| `scim_v2` | re-export | The SCIM types crate the package is built on |

## Events

All `Clone`, `Debug`, `Serialize`, `Deserialize` and `Queueable`; dispatched after the write commits.

| Event | Fields | When |
| --- | --- | --- |
| `UserProvisioned` | `organization_id, scim_id, user_id: i64, resource` | A user gains access: created active, reactivated, or given their account once the domain is verified |
| `UserAccountWithheld` | `organization_id, scim_id, email, resource` | A user is created active, or reactivated, with no account, as their address is off the organization's verified domains |
| `UserUpdated` | `organization_id, scim_id, user_id: Option<i64>, resource` | Attributes changed, access didn't; an owner kept on `active=false`, with no admin to take over, too |
| `UserDeprovisioned` | `organization_id, scim_id, user_id: Option<i64>, account_deleted, resource` | `active=false` or `DELETE` |
| `GroupCreated` | `organization_id, group_id, display_name, external_id` | `POST /Groups` |
| `GroupUpdated` | `organization_id, group_id, display_name, external_id` | A new `displayName` or `externalId` |
| `GroupDeleted` | `organization_id, group_id, display_name, external_id` | `DELETE /Groups/{id}` |
| `GroupMembershipChanged` | `organization_id, group_id, display_name, added: Vec<GroupMember>, removed: Vec<GroupMember>` | Members joined or left, by a change of members or a `DELETE` of the group or the member, before its `GroupDeleted` or their `UserDeprovisioned`; never for a no-op |
| `GroupMember` | `scim_id, user_id: Option<i64>` | A member in `GroupMembershipChanged` |

## Endpoints

Under `SCIM_PREFIX`, each behind `AuthenticateScim`, answering `application/scim+json`.

| Method and path | Answers |
| --- | --- |
| `GET /ServiceProviderConfig` | patch, filter (`maxResults`), sort and etag supported; bulk and changePassword not; `oauthbearertoken`; no `documentationUri`, which would be the application's help |
| `GET /ResourceTypes`, `GET /ResourceTypes/{User\|Group}` | Users with the enterprise extension (`required: false`), Groups |
| `GET /Schemas`, `GET /Schemas/{urn}` | RFC 7643's User, Group and enterprise User schemas, each with `schemas: ["urn:..:Schema"]` |
| `GET /Users` | `ListResponse`: `filter`, `startIndex`, `count`, `sortBy`, `sortOrder`, `attributes`, `excludedAttributes` |
| `POST /Users` | `201`, `Location`, `ETag`, with no account while the address is off the verified domains, whether or not one exists; `409 uniqueness` for a taken `userName`, an existing account whose address isn't verified, or one provisioned already |
| `GET /Users/{id}` | `200`; `304` for a matching `If-None-Match`; `404` |
| `PUT /Users/{id}` | `200`; replaces the attributes; `active` left out keeps the user as they were |
| `PATCH /Users/{id}` | `200` with the user; RFC 7644 §3.5.2 |
| `DELETE /Users/{id}` | `204`; deprovisions and forgets the user, who leaves their groups, each a new version |
| `GET /Groups` | `ListResponse`, members unless excluded |
| `POST /Groups` | `201`; `409 uniqueness` for a taken `displayName` |
| `GET /Groups/{id}` | `200` with members unless excluded |
| `PUT /Groups/{id}` | `200`; `members` left out keeps them |
| `PATCH /Groups/{id}` | `204` with `ETag` |
| `DELETE /Groups/{id}` | `204` |
| `/Me`, `/Bulk` | `501`, which says what to send instead |
| Any other path | `404 NoEndpoint`, which lists the endpoints, whatever the request's `Accept` |

Writes take `If-Match` (`W/"n"`, `"n"` or `*`): a stale one is a `412`.

## Filters and sorting

| Resource | Attribute | Operators | Column |
| --- | --- | --- | --- |
| both | `id` | `eq ne pr` | `id` |
| User | `userName` | all, without case | `user_name_key` |
| Group | `displayName` | all, without case | `display_name_key` |
| both | `externalId` | all | `external_id` |
| User | `active` | `eq ne pr`; `"true"` and `"false"` too | `active` |
| User | `emails`, `emails.value`, `emails[type eq ".." and value eq ".."]`, `emails[type eq ".."].value` | `eq pr`, without case | `emails` (`\|type:address\|`) |
| Group | `members`, `members.value`, `members[value eq ".."]` | `eq pr` | `scim_group_members` |
| both | `meta.created`, `meta.lastModified` | `eq ne gt ge lt le pr` | `created_at`, `updated_at` |

`and`, `or`, `not` and parentheses combine them; others are `400 invalidFilter`. `sortBy` takes
`id`, `userName` or `displayName`, `externalId`, `meta.created` and `meta.lastModified`; the
default order is creation.

## PATCH

| Shape | Example |
| --- | --- |
| A path | `{"op": "replace", "path": "name.familyName", "value": "Jensen"}` |
| A value filter, with or without a sub-attribute | `emails[type eq "work"].value`; selecting nothing adds `{"type": "work", "value": ..}` |
| An extension's attribute | `urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department` |
| Entra ID's manager | `manager` or `urn:..:enterprise:2.0:User:manager`, given the manager's id, a list of one `{"value", "$ref"}`, or `{"value"}`; kept as RFC 7643's `{"value": id}`, in bodies too |
| No path | `{"op": "replace", "value": {"active": false}}`; keys may be paths (`"name.givenName"`) or schema URNs holding attributes |
| Members | `add` a list, `remove` by `members[value eq ".."]`, by a `value` list (Entra ID), or all, `replace` the list |
| Ops | `add`, `replace`, `remove`, any case; `replace` with `null` removes |

`id`, `meta`, `schemas`, a user's `groups` and `password` are ignored. Booleans sent as text
(`"True"`, `"False"`) are stored as booleans.

## Configuration

| Variable | Default | Field | |
| --- | --- | --- | --- |
| `SCIM_PREFIX` | `/scim/v2` | `prefix` | Where the endpoints are |
| `SCIM_RATE_LIMIT` | `600` | `rate_limit` | Requests a minute per organization |
| `SCIM_MAX_RESULTS` | `200` | `max_results` | The most resources in a page, and the page size without `count` |

## Tables

| Table | Holds | Unique |
| --- | --- | --- |
| `scim_tokens` | Each organization's token hash, the replaced one's hash and deadline, `last_provisioned_at` | `organization_id`, `token_hash` |
| `scim_users` | SCIM users, their attributes JSON and version | `(organization_id, user_name_key)`, `(organization_id, user_id)` |
| `scim_groups` | SCIM groups and their version | `(organization_id, display_name_key)` |
| `scim_group_members` | Who is in which group | `(scim_group_id, scim_user_id)` |
| `scim_accounts` | The accounts each organization's SCIM linked or made, and which | `(organization_id, user_id)` |

## Error

Each is answered as RFC 7644 §3.12's body: `schemas`, `status`, `scimType` when there is one, and
`detail`, which says what to do next. The framework's errors under the prefix get the same body.
A `500`'s `detail` is only "Server Error: try again later.": its message, which may hold the
database's, goes to the application's log. The `501`'s says what the server doesn't do.

| Variant | Status | `scimType` | When |
| --- | --- | --- | --- |
| `Unauthorized` | 401 | | No token, or one no organization has, or its organization is trashed: ask the application's administrators for the current token; the log names `scim:token --rotate` |
| `Suspended(organization)` | 403 | | The token's organization is suspended |
| `NotFound { resource, id }` | 404 | | No user or group with the id in this organization |
| `NoEndpoint(detail)` | 404 | | No endpoint at the path, or no resource type or schema with the id: which there are |
| `NotImplemented(detail)` | 501 | | `/Me` or `/Bulk` |
| `TooManyRequests(detail)` | 429 | | Past `SCIM_RATE_LIMIT`, or 30 wrong tokens a minute from one address: retry in how many seconds, with `Retry-After` |
| `Uniqueness(detail)` | 409 | `uniqueness` | A taken `userName` or `displayName`, or an account provisioned as another user |
| `AccountExists { email }` | 409 | `uniqueness` | An existing account whose owner hasn't verified its address |
| `PreconditionFailed { resource, expected, current }` | 412 | | A stale `If-Match` |
| `InvalidFilter(detail)` | 400 | `invalidFilter` | A filter that doesn't parse, or an attribute that can't be filtered |
| `InvalidSyntax(detail)` | 400 | `invalidSyntax` | A body that isn't JSON or the resource |
| `InvalidValue(detail)` | 400 | `invalidValue` | A value the schema refuses, a missing `userName`, `displayName` or email, an unknown member |
| `InvalidPath(detail)` | 400 | `invalidPath` | A PATCH path that doesn't parse or can't be patched |
| `NoTarget(detail)` | 400 | `noTarget` | A filtered PATCH path that selects nothing and describes nothing to add |
| `TokenExists(slug)` | 409 | | `issue` for an organization with a token |
| `InvalidConfig(detail)` | 500 | | A setting or `group_role` that can't work, at boot |
| `UserModel(detail)` | 500 | | An account can't be made: a required column SCIM doesn't fill |

`.scim_type()` returns the keyword.
