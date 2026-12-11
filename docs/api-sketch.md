# laravel-scim: API sketch

> **The pre-code design, kept as drafted.** "Changed while building" at the end says what moved
> up to 0.1.0 (for example `group_role` takes a `Role`, and an account is linked only once
> verified). [api.md](api.md) and the README describe the API as shipped.

Drafted before the code, as the owner's rule asks; "Changed while building" at the end says what
moved. The application is the SCIM 2.0 service provider (RFC 7643, RFC 7644): Okta, Microsoft
Entra ID, Google Workspace, OneLogin or JumpCloud provision users and groups into one
laravel-organization `Organization` each, through a bearer token that organization owns.

## Concepts

Four, and one way to do each:

1. **The provider**, `ScimServiceProvider::<User>`, registered after laravel-organization's. It
   routes the SCIM endpoints under `SCIM_PREFIX` (`/scim/v2`), behind `AuthenticateScim`.
2. **The user trait**, `Provisionable`, an empty `impl` for the common case, as laravel-organization's
   `HasOrganizations` is. One hook, `scim_columns`, maps attributes onto the app's own columns.
3. **The token**, `ScimToken`: one per organization, shown once, kept as a SHA-256.
4. **The stored resources**, `ScimUser` and `ScimGroup`: what the identity provider sent, scoped
   to the organization, which the app reads like any scoped model.

## Setup

```rust
// src/app.rs
providers.add(OrganizationServiceProvider::<User>::new());
providers.add(ScimServiceProvider::<User>::new());

// src/models/user.rs
impl laravel_scim::Provisionable for User {}
```

```shell
laravel migrate
laravel scim:token acme          # prints the token once: paste it and the base URL into the IdP
```

The base URL is `APP_URL` + `SCIM_PREFIX`, as `https://app.example.com/scim/v2`.

## Tokens

```rust
let token = ScimToken::issue(&acme).await?;   // NewScimToken; TokenExists when Acme has one
token.plain_text_token;                        // "scim_..." — only here, never again
ScimToken::rotate(&acme).await?;               // a new one; the old one stops working at once
ScimToken::revoke(&acme).await?;               // SCIM requests for Acme get 401 from now on
ScimToken::of(&acme).await?;                   // Option<ScimToken>: created_at, last_provisioned_at
```

```shell
laravel scim:token acme [--rotate | --revoke]
```

- `NewScimToken` derefs to `ScimToken`, like laravel-organization's `NewInvitation` and Sanctum's
  `NewAccessToken`. Its `Debug` shows `[redacted]`; the table keeps `token_hash` only.
- A request's token is hashed and looked up by the hash (unique), so a token names exactly one
  organization; `AuthenticateScim` makes it current with `organization.execute(..)`, so every
  scoped query in the request is that organization's.

## Mapping users

```rust
impl Provisionable for User {
    /// The columns of `users` a SCIM user writes. `columns` holds the defaults: `email`, `name`,
    /// `first_name`, `last_name` and `email_verified_at`, each when the table has it.
    fn scim_columns(user: &ScimUser, columns: Values) -> Values {
        columns
            .set("department", user.enterprise().department.clone())
            .set("title", user.attribute("title").and_then(|title| title.as_str()).map(str::to_owned))
    }
}
```

- `ScimUser` reads the resource: `user_name`, `external_id`, `active`, `email()`, `name()`,
  `given_name()`, `family_name()`, `enterprise()` (RFC 7643 §4.3, scim_v2's `EnterpriseUser`) and
  `attribute(path)` for anything else, custom extensions too (`"urn:...:2.0:User:costCenter"`).
- The local account: found by email. An account that exists is linked only when the email's domain
  is one of the organization's verified laravel-organization domains, or this organization's SCIM
  linked it before (laravel-workos's rule); otherwise `POST /Users` is a `409` that says to verify
  the domain. A new email makes a new account.
- Membership: an active SCIM user is a member of the token's organization; `active=false` and
  `DELETE` remove the membership. `delete_deprovisioned_users()` also deletes the local account,
  and only one that SCIM created.

## Groups

```rust
ScimServiceProvider::<User>::new()
    .group_role("Admins", "admin")     // laravel-workos's vocabulary: the first match decides
    .group_role("Billing", "billing")
    .delete_deprovisioned_users()
```

- Every group is stored (`ScimGroup`, `scim_group_members`), mapped or not:
  `ScimGroup::scoped().get()`, `group.members()`, `dana.scim_groups()`.
- With mappings, the groups decide members' roles (case-insensitive names); without, members join
  as `member` and roles are the app's to change. The owner keeps ownership.
- Membership PATCHes are idempotent: adding a member twice or removing a non-member changes nothing.

## Events

All carry plain data (no models, so a queued listener never reloads a deleted row):

| Event | When |
| --- | --- |
| `UserProvisioned { organization_id, scim_id, user_id, resource }` | A SCIM user gains access: created active, or reactivated |
| `UserUpdated { organization_id, scim_id, user_id, resource }` | Attributes changed, access didn't |
| `UserDeprovisioned { organization_id, scim_id, user_id, account_deleted, resource }` | `active=false` or `DELETE` |
| `GroupCreated`, `GroupUpdated`, `GroupDeleted { organization_id, group_id, display_name, external_id }` | The group itself |
| `GroupMembershipChanged { organization_id, group_id, display_name, added, removed }` | Members added or removed |

Dispatched in the request's transaction, so listeners run after commit; `Queueable`, so
`#[listener(queued)]` works.

## Endpoints

`GET /ServiceProviderConfig`, `GET /ResourceTypes[/{id}]`, `GET /Schemas[/{id}]`,
`GET|POST /Users`, `GET|PUT|PATCH|DELETE /Users/{id}`, the same for `/Groups`. No `/Bulk`
(`bulk.supported=false`), no `/Me`, no `/.search`.

- Filters: `eq ne co sw ew pr gt ge lt le`, `and or not`, on `id`, `userName`, `externalId`,
  `emails` / `emails.value` / `emails[type eq "work"].value`, `active`, `meta.created`,
  `meta.lastModified`; groups on `id`, `displayName`, `externalId`, `members` / `members.value`.
- `startIndex`, `count` (at most `SCIM_MAX_RESULTS`), `sortBy`, `sortOrder`, `attributes`,
  `excludedAttributes`.
- `meta.version` and `ETag` are `W/"<n>"`; `If-Match` on PUT, PATCH and DELETE (`412` when stale),
  `If-None-Match` on GET (`304`).
- Errors are RFC 7644 §3.12 bodies with `scimType`, for the package's errors and the framework's
  (`404`, `413`, `429`, `500`).

## Configuration

| Variable | Default | |
| --- | --- | --- |
| `SCIM_PREFIX` | `/scim/v2` | Where the endpoints are |
| `SCIM_RATE_LIMIT` | `600` | Requests a minute per organization |
| `SCIM_MAX_RESULTS` | `200` | Most resources in one page, and the default `count` |

## Correct across servers

- Each write runs in one transaction that first touches the organization's token row
  (`last_provisioned_at`), so writes for one organization take turns in the database, on any
  number of servers; reads don't wait.
- Versions are conditional updates (`WHERE version = ?`); `userName` and `displayName` are unique
  per organization by index, so two creates at once make one.

## Changed while building

- **The prelude re-exports laravel-organization's `BelongsToTenant`**, since `ScimUser::scoped()`
  comes from it and `use laravel_scim::prelude::*` should be enough to read the stored resources.
- **`scim_columns` receives the defaults** (`columns: Values`) and returns them changed, so an
  app adds a column without restating `email` and `name`. `email_verified_at` is set only when the
  address is on one of the organization's verified domains: the organization can vouch for those
  alone.
- **`delete_deprovisioned_users()` deletes an account only when it's in no other organization**,
  besides being one this organization's SCIM made, so one customer can't delete an account another
  relies on.
- **An owner alone in the organization stays its owner** when deprovisioned, and that's a
  `UserUpdated`, not a `UserDeprovisioned`: they keep access. With other members, the highest role
  takes over, as in laravel-workos.
- **Events are dispatched after the transaction returns**, not from inside it, so a listener that
  fails is reported and the request still succeeds; inside, the after-commit error would have
  turned a committed provisioning into a `500` that the identity provider retries into a `409`.
- **Wrong tokens are counted only when they're wrong**: the first draft refused an address after
  30 wrong tokens, which would have locked out every customer behind the same Okta or Entra ID
  egress address.
- **Entra ID's `emails[type eq "work"].value eq ".."`** isn't in RFC 7644's filter grammar, which
  scim_v2 follows, so the filter text is rewritten into `emails[(type eq "work") and value eq ".."]`
  before parsing.
- **`PATCH /Groups` answers `204`** (Entra ID's documentation asks for it), `PATCH /Users` `200`
  with the user; a PATCH that changes nothing keeps the version.
- **`UserUpdated.user_id` is an `Option`**: an inactive user whose account was deleted can still
  change.
- **Rotation keeps the old token for an hour** (0.1.0 step 1, the owner's decision):
  `ScimToken::rotate(&acme).keep_old_for(..)` and `--keep-old-for`, with zero for at once.
- **A linked account's new address applies only on the verified domains, and only when it's
  free** (0.1.0 step 1, as laravel-workos step 4c): otherwise the account keeps its address.
- **Accounts only on the verified domains, linked only once verified** (0.1.0 step 2, the security
  review, as laravel-workos findings 3 and 4): a user elsewhere is stored with no account, and an
  existing account whose address nobody verified is a `409`. `email` and `email_verified_at` from
  `scim_columns` are ignored.
- **The dogfood's fixes** (0.1.0 step 4): `group_role` takes laravel-organization's `Role`, not
  its name; a user stored without an account is a `UserAccountWithheld`; deleting a group or a
  member sends `GroupMembershipChanged` first; `/Me` and `/Bulk` are a `501` and any other path
  under the prefix a SCIM `404`; `/ServiceProviderConfig` has no `documentationUri`.
- **Only an admin inherits a deprovisioned owner's organization** (0.1.0 step 4b, the owner's
  answer to dogfood finding D3), or a role ranked above `member`, the first to join among equals.
  With only plain members left, the owner stays its owner, as one alone in it does, with the same
  warning: a member the identity provider never made an admin shouldn't get the organization.
