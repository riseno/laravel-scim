# laravel-scim

A SCIM 2.0 server for [Laravel Rust](https://laravel.com/rust): Okta, Microsoft Entra ID, Google
Workspace, OneLogin and JumpCloud provision and deprovision your customers' users and groups
straight into [laravel-organization](https://github.com/riseno/laravel-organization)'s
organizations, each through a token that reaches its own organization alone. No third party sits
in between: your application is the SCIM service provider.

## At a glance

```rust,no_run
# use laravel::event::{Event, listener}; use laravel::db::Values; use laravel_scim::prelude::*;
# #[laravel::model::model] #[derive(laravel::auth::Authenticatable)] pub struct User { pub id: i64, pub name: String, pub email: String, pub department: Option<String>, #[serde(skip)] pub password: Option<laravel::hash::PasswordHash>, #[serde(skip)] pub remember_token: Option<laravel::auth::RememberToken> }
# impl laravel_organization::HasOrganizations for User {}
// Setup, in src/app.rs, after laravel-organization's provider:
//   providers.add(ScimServiceProvider::<User>::new().group_role("Admins", Role::Admin));
impl Provisionable for User {                    // an empty impl works: email, name, ..
    fn scim_columns(user: &ScimUser, columns: Values) -> Values {
        columns.set("department", user.enterprise().department.into_option())
    }
}
# async fn example(acme: laravel_organization::Organization) -> laravel::Result<()> {
// One token per organization, shown once: give it and https://app.example.com/scim/v2 to the IdP.
let token = ScimToken::issue(&acme).await?;     // or `laravel scim:token acme`
ScimToken::rotate(&acme).await?;                 // the old one works an hour more; or revoke
// The IdP now creates, updates, deactivates and deletes users and groups at /scim/v2/Users and
// /scim/v2/Groups: an active user is a member of Acme, with the role their groups map to;
// `active=false` or DELETE takes them out. Accounts are made or linked only on Acme's verified
// domains.
let groups = acme.execute(|| ScimGroup::scoped().get()).await?;   // what the IdP pushed
# Ok(()) }

#[listener(queued)]
pub async fn offboard(event: Event<laravel_scim::UserDeprovisioned>) { /* sign them out .. */ }
// Also UserProvisioned, UserAccountWithheld, UserUpdated, GroupCreated, GroupUpdated,
// GroupDeleted, GroupMembershipChanged.
```

[`docs/api.md`](docs/api.md) lists every endpoint, attribute, setting, event and error.

## Contents

- **Start:** [Installation](#installation) · [Setup](#setup) · [Connecting an identity provider](#connecting-an-identity-provider)
- **Provisioning:** [Users and accounts](#users-and-accounts) · [Deprovisioning](#deprovisioning) · [Groups and roles](#groups-and-roles) · [Reading what was provisioned](#reading-what-was-provisioned) · [Events](#events)
- **Reference:** [What the endpoints support](#what-the-endpoints-support) · [Across servers](#across-servers) · [Security](#security) · [Configuration](#configuration) · [Testing](#testing) · [Limits](#limits)

## Installation

Requires Rust 1.99 or newer, `laravel-rust` 0.7.0 and `laravel-organization` 0.6, on SQLite,
PostgreSQL or MySQL:

```toml
[dependencies]
laravel-scim = "0.4"
```

This release is for Laravel Rust 0.7; laravel-scim 0.3 is for Laravel Rust 0.5 and
laravel-organization 0.5, 0.2 for Laravel Rust 0.4 and laravel-organization 0.3, and 0.1 for Laravel Rust 0.3 and laravel-organization 0.2.

## Setup

Register the provider after laravel-organization's, implement `Provisionable` for your user, and
migrate:

```rust,no_run
# #[laravel::model::model] #[derive(laravel::auth::Authenticatable)] pub struct User { pub id: i64, pub email: String, #[serde(skip)] pub password: Option<laravel::hash::PasswordHash>, #[serde(skip)] pub remember_token: Option<laravel::auth::RememberToken> }
// src/app.rs
use laravel_organization::OrganizationServiceProvider;
use laravel_scim::ScimServiceProvider;

laravel::Application::configure().with_providers(|providers| {
    providers.add(OrganizationServiceProvider::<User>::new());
    providers.add(ScimServiceProvider::<User>::new());
});

// src/models/user.rs
impl laravel_organization::HasOrganizations for User {}
impl laravel_scim::Provisionable for User {}
```

```shell
laravel migrate
laravel scim:token acme
```

- The provider adds the endpoints under `SCIM_PREFIX` (`/scim/v2`), outside the `web` and `api`
  groups, each behind `AuthenticateScim`; the tables `scim_tokens`, `scim_users`, `scim_groups`,
  `scim_group_members` and `scim_accounts`; `scim:token`; and SCIM error bodies for every error
  under the prefix, an unknown path's too, whatever the client accepts, without a session.
- Accounts the identity provider makes have no password, so the `users` table's `password` must
  be nullable, or [`scim_columns`](#users-and-accounts) must set one.

## Connecting an identity provider

Each organization connects its own identity provider with two values: the base URL,
`APP_URL` + `SCIM_PREFIX` (as `https://app.example.com/scim/v2`), and its token, which
`laravel scim:token <slug>` prints once, or your settings page shows from `ScimToken::issue`.

| Identity provider | Where the two values go |
| --- | --- |
| Okta | An app integration's **Provisioning** tab: SCIM connector base URL, unique identifier field `userName`, authentication mode **HTTP Header**, the token as the Bearer token |
| Microsoft Entra ID | An enterprise application's **Provisioning**, mode **Automatic**: **Tenant URL** and **Secret Token**; "Test Connection" queries a random user |
| Google Workspace | The app's **Auto-provisioning** settings, where Google offers SCIM for it: the endpoint URL and the token. Google provisions the apps it supports, so check that yours is eligible |
| OneLogin | An app's **Configuration**: SCIM Base URL, SCIM Bearer Token, SCIM JSON template of version 2.0 |
| JumpCloud | An application's **Identity Management**: Base URL and Token Key |

Entra ID's PATCH requests work with or without its `aadOptscim062020` flag: both shapes, its
`"True"` and `"False"`, `emails[type eq "work"].value` filters, and its manager, sent as the
manager's id or a list of one, are handled.

**Tokens.** One per organization, kept as its SHA-256:

```rust,no_run
# async fn example(acme: laravel_organization::Organization) -> laravel::Result<()> {
use laravel::time::ToSpan;
use laravel_scim::ScimToken;

let token = ScimToken::issue(&acme).await?;    // TokenExists if Acme has one
println!("{}", token.plain_text_token);        // "scim_..": only now, never again
let token = ScimToken::rotate(&acme).await?;   // a new one; the old one works another hour
ScimToken::rotate(&acme).keep_old_for(10.minutes()).await?;   // 0.seconds() stops it at once
ScimToken::revoke(&acme).await?;               // both stop: the IdP's requests get a 401
let issued = ScimToken::of(&acme).await?;      // created_at, old_token_expires_at, ..
# Ok(()) }
```

`laravel scim:token acme [--rotate [--keep-old-for=10m] | --revoke]` does the same from the
console.

- The hour after a rotation is for pasting the new token into the identity provider, which keeps
  provisioning with the old one meanwhile. Rotating because a token leaked, stop the old one at
  once: `keep_old_for(0.seconds())` or `--keep-old-for=0`.
- Rotating again ends the oldest token at once; the one it replaces gets the overlap.

## Users and accounts

A SCIM user is stored as the identity provider sent it, `ScimUser`, and linked to an account of
your `User`, which is a member of the token's organization while the SCIM user is active.

- **Finding the account:** by email: the primary one, else the work one, else the first, else a
  `userName` that is an address, in lower case, compared exactly, accents included, whatever the
  database's collation.
- **Only on the organization's verified domains**, its laravel-organization domains, as
  laravel-workos decides: there a new address makes a new account, verified. A user with an
  address elsewhere is stored with no account (`user_id` is `None`) and a warning, the same way
  whether or not an account has the address, so one customer's identity provider can neither make
  an account for someone else's address nor learn whether one exists. `UserAccountWithheld` tells
  the application, which may invite them another way. Once the organization verifies the domain,
  the user's next update makes or links the account, and `UserProvisioned` follows.
- **Linking an existing account:** only when its owner verified its address
  (`HasOrganizations::email_verified`, `email_verified_at` by default), as someone may have signed
  up with an address that isn't theirs; otherwise `POST /Users` is a `409` that says so. An account
  this organization's SCIM linked or made before links again, whatever its domain.
- **Changing an address:** a linked account is updated through its link. A new address applies
  only when it's on the organization's verified domains and no other account has it; otherwise
  the account keeps its address, the rest of the update applies, and a warning says why. One
  customer's identity provider can't give an account it made someone else's address, whose owner,
  resetting its password, would land in that customer's organization.
- **Columns:** `email`, `name`, `first_name` and `last_name`, when your table has them, and
  `email_verified_at`. The package writes `email` and `email_verified_at` itself, after
  `scim_columns`, so one set there is ignored. Add your own:

```rust,no_run
# #[laravel::model::model] pub struct User { pub id: i64, pub email: String, pub title: Option<String> }
# impl laravel_organization::HasOrganizations for User {}
use laravel::db::Values;
use laravel_scim::{Provisionable, ScimUser};

impl Provisionable for User {
    fn scim_columns(user: &ScimUser, columns: Values) -> Values {
        let title = user.attribute("title").and_then(|title| title.as_str()).map(str::to_owned);
        columns
            .set("title", title)
            .set("cost_center", user.enterprise().cost_center.into_option())
    }
}
```

`attribute` takes any RFC 7644 path, a custom extension's too
(`"urn:ietf:params:scim:schemas:extension:acme:2.0:User:costCenter"`); `enterprise()` is RFC
7643's enterprise extension. The writes go to the table directly and dispatch no model events:
listen for [`UserProvisioned`](#events) instead.

## Deprovisioning

`active=false` (Okta's deactivation, Entra ID's disable) and `DELETE /Users/{id}` take the user's
account out of the organization. Reactivation, `active=true`, puts it back.

```rust,no_run
# #[laravel::model::model] pub struct User { pub id: i64, pub email: String }
# impl laravel_organization::HasOrganizations for User {}
# impl laravel_scim::Provisionable for User {}
laravel_scim::ScimServiceProvider::<User>::new().delete_deprovisioned_users();
```

- Accounts are kept by default. `delete_deprovisioned_users()` deletes one too, through your
  model, when this organization's SCIM made it and it belongs to no other organization; an account
  that existed before SCIM linked it is never deleted.
- A deprovisioned owner hands the organization to the member with the highest role above
  `member` in `OrganizationServiceProvider::roles`, as an admin, the first to join among equals,
  then leaves. A plain member never inherits it: with nobody ranked higher, the owner stays its
  owner, while the SCIM user is still deactivated or deleted. That's a `UserUpdated` whose
  `resource` has `active: false`, not a `UserDeprovisioned`, and a warning naming the organization
  says to transfer ownership or trash it.
- A deactivated user is still returned by `GET`, as Entra ID requires; a deleted one is a `404`.

## Groups and roles

Every group the identity provider pushes is kept. Map the ones that mean a role, with
laravel-workos's vocabulary:

```rust,no_run
# #[laravel::model::model] pub struct User { pub id: i64, pub email: String }
# impl laravel_organization::HasOrganizations for User {}
# impl laravel_scim::Provisionable for User {}
use laravel_organization::Role;

const BILLING: Role = Role::custom("billing");

laravel_scim::ScimServiceProvider::<User>::new()
    .group_role("Admins", Role::Admin)  // the first mapping that names a user's group decides
    .group_role("Billing", BILLING);    // a user in none is a `member`
```

- With mappings, the groups decide members' roles, as they join and leave groups, groups are
  renamed or deleted; names compare without case. Without any, members join as `member` and their
  roles are yours to change.
- A mapping must name a role `OrganizationServiceProvider::roles` lists, and not the owner, or the
  application doesn't boot. The owner keeps ownership whatever their groups.
- Adding a member twice, or removing one who isn't in the group, changes nothing, version
  included. A group's members are users of the same organization; nested groups are refused.

## Reading what was provisioned

`ScimUser` and `ScimGroup` are laravel-organization scoped models, so read them inside the
organization:

```rust,no_run
# #[laravel::model::model] pub struct User { pub id: i64, pub email: String }
# impl laravel_organization::HasOrganizations for User {}
# impl laravel_scim::Provisionable for User {}
use laravel_organization::prelude::*;
use laravel_scim::prelude::*;

# async fn example(acme: Organization, dana: User) -> laravel::Result<()> {
acme.execute(|| async {
    let scim = dana.scim_user().await?;                    // Option<ScimUser>
    let groups = dana.scim_groups().await?;                // Vec<ScimGroup>
    let inactive = ScimUser::scoped().filter(ScimUser::active.eq(false)).get().await?;
    for group in ScimGroup::scoped().get().await? {
        let members = group.members().await?;              // Vec<ScimUser>, each with user_id
    }
    Ok(())
})
.await?;
# Ok(()) }
```

`ScimUser` has `user_name`, `external_id`, `active`, `user_id` and `attributes` (the resource as
sent), and `email()`, `name()`, `given_name()`, `family_name()`, `enterprise()`, `attribute(path)`,
`groups()` and `user::<User>()`.

## Events

Each write dispatches typed events once it's committed:

```rust,no_run
use laravel::event::{Event, listener};
use laravel_scim::{GroupMembershipChanged, UserProvisioned};

#[listener(queued)]
pub async fn welcome(event: Event<UserProvisioned>) {
    tracing::info!(user = event.user_id, organization = event.organization_id, "provisioned");
}

#[listener]
pub async fn members(event: Event<GroupMembershipChanged>) {
    tracing::info!(group = event.display_name, added = event.added.len(), "members changed");
}
```

| Event | When |
| --- | --- |
| `UserProvisioned` | A user gains access: created active, or reactivated, or given their account |
| `UserAccountWithheld` | A user is created active, or reactivated, without an account, as their address is off the verified domains: `email` |
| `UserUpdated` | A user's attributes change, and their access doesn't |
| `UserDeprovisioned` | `active=false` or `DELETE`, with `account_deleted` |
| `GroupCreated`, `GroupUpdated`, `GroupDeleted` | The group itself, renamed or with a new `externalId` for an update |
| `GroupMembershipChanged` | Members joined or left: `added` and `removed`, each with their SCIM id and account; deleting a group, or a member, sends it first |

- They carry plain data, so a queued listener has what it needs after a user or group is deleted,
  and needs no organization to be current.
- A listener that fails is reported, and the request still succeeds: the change is committed, and
  the identity provider would only send it again.
- laravel-organization's `MemberJoined`, `MemberRemoved`, `RoleChanged` and
  `OwnershipTransferred` come with them.

## What the endpoints support

| | |
| --- | --- |
| Endpoints | `/ServiceProviderConfig`, `/ResourceTypes`, `/Schemas`, `/Users` and `/Groups` with `GET`, `POST`, `PUT`, `PATCH` and `DELETE`; `/Bulk` (advertised `bulk.supported=false`) and `/Me` are a `501`; no `/.search` |
| Filters | `eq ne co sw ew pr gt ge lt le`, `and or not`, on `id`, `userName`, `externalId`, `emails` (`emails[type eq "work"].value`), `active` and `meta` dates; groups on `displayName` and `members` |
| Pages | `startIndex`, `count` up to `SCIM_MAX_RESULTS`, `sortBy` and `sortOrder` |
| Attributes | `attributes` and `excludedAttributes`, as Entra ID's `excludedAttributes=members` |
| Versions | `ETag` and `meta.version` as `W/"n"`; `If-Match` on writes (`412`), `If-None-Match` on reads (`304`) |
| PATCH | RFC 7644 §3.5.2 with and without paths, value filters, extensions, Entra ID's and Okta's shapes |
| Errors | RFC 7644 §3.12 bodies with `scimType`, for the framework's errors too (`405`, `413`, `500`), and any other path's `404` |

`PATCH /Users` answers `200` with the user, `PATCH /Groups` `204`, as Entra ID asks. Every
response is `application/scim+json`.

## Across servers

Every write runs in one transaction that first touches the organization's token row, so writes for
one organization take turns in the database, on any number of servers, while reads don't wait.
Versions change by conditional update, and `userName`, a group's `displayName`, a group's members
and an organization's link to an account are unique by index. Two membership PATCHes at once both
land; two writes with one `If-Match` let one through; two creates of one `userName` make one user.
The tests run each of these on two instances of the application sharing one database, on SQLite,
PostgreSQL and MySQL.

## Security

- **Tokens** are 48 random letters and digits after `scim_`, kept as their SHA-256 and looked up
  by it, then compared in constant time; a rotated one's hash is kept with its deadline, never the
  token. `NewScimToken`'s `Debug` shows `[redacted]`, and no error or log line holds one.
- **Accounts** are made, linked and given a new address only on the organization's verified
  domains, an existing one only once its owner verified its address, and a new address only when
  no other account has it. Addresses compare exactly, so MySQL's accent-insensitive collation
  can't stand `ceo@bigcorp.example` in for `ceo@bigcörp.example`.
- **Large requests** take time in proportion to their size: a group's members, tens of thousands
  in one request, are each read once.
- **Tenancy:** `AuthenticateScim` runs each request with the token's organization current, and
  every query of the package's tables goes through laravel-organization's scoping, whose guard
  refuses one that forgets the organization. Another organization's id is a `404` in a URL, matches
  nothing in a filter, and is a `400 invalidValue` as a group's member.
- **Rate limits:** `SCIM_RATE_LIMIT` requests a minute per organization, and 30 wrong tokens a
  minute per address, in the default cache store: give servers a shared one, as `database` or
  `redis`. A wrong token never holds up a right one from the same address, as identity providers
  share addresses between their customers.
- **Suspended** organizations get a `403`, trashed ones a `401`.
- **Passwords** identity providers send are never kept or returned.

## Configuration

| Variable | Default | |
| --- | --- | --- |
| `SCIM_PREFIX` | `/scim/v2` | Where the endpoints are |
| `SCIM_RATE_LIMIT` | `600` | Requests a minute per organization |
| `SCIM_MAX_RESULTS` | `200` | The most resources in a page, and the page size without `count` |

Each is a field of the `ScimConfig` section, which `with_config` can change.

## Testing

Send SCIM requests as an identity provider would, with a token of a test organization:

```rust,no_run
# async fn example(app: laravel::Application, acme: laravel_organization::Organization) -> laravel::Result<()> {
use laravel::testing::prelude::*;

let token = laravel_scim::ScimToken::issue(&acme).await?;
app.post("/scim/v2/Users")
    .token(&token.plain_text_token)
    .header("content-type", "application/scim+json")
    .body(json!({ "userName": "dana@acme.com", "emails": [{ "value": "dana@acme.com" }] }).to_string())
    .await
    .assert_status(201);
# Ok(()) }
```

**Across servers.** `#[laravel::test]` runs each test in a transaction, which would hide one
instance's writes from another, so build two instances of the application on a database of their
own, as `#[tokio::test]`, migrate it, and send both a request at once:

```rust,no_run
# mod app { pub fn configure() -> laravel::foundation::ApplicationBuilder { laravel::Application::configure() } }
# async fn example(token: &str, group: &str, dana: &str, sam: &str) -> laravel::Result<()> {
use laravel::testing::prelude::*;

let servers = [(), ()].map(|_| {
    app::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_env("DATABASE_URL", "postgres://localhost/app_servers")
        .create()
});
servers[0].command("migrate:fresh --force").await.assert_successful();
// .. an organization and its token, a group, and two users ..
let add = |server: usize, member: &str| {
    let patch = json!({ "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
        "Operations": [{ "op": "add", "path": "members", "value": [{ "value": member }] }] });
    servers[server]
        .patch(format!("/scim/v2/Groups/{group}"))
        .token(token)
        .header("content-type", "application/scim+json")
        .body(patch.to_string())
};
let (one, two) = tokio::join!(add(0, dana), add(1, sam));
one.assert_status(204);
two.assert_status(204);
# Ok(()) }
```

The package's own tests replay RFC 7644's examples and the requests Okta's and Entra ID's
documentation shows, in `tests/fixtures`. `cargo test` runs them on SQLite;
`TEST_DATABASE_URL=postgres://..` or `mysql://..` with the `laravel/database-postgres` or
`laravel/database-mysql` feature runs them on a server.

**Against a real identity provider.** Both have free tenants for it: an Okta Integrator Free Plan
org (developer.okta.com) and an Entra ID tenant from the Microsoft 365 Developer Program, or any
tenant with an enterprise application. Serve the application at a public HTTPS URL (a tunnel such
as `cloudflared` works), create an organization and its token, and:

- in Okta, create a SAML or SWA app integration, turn on SCIM provisioning, enter the base URL
  and the token, enable Create, Update and Deactivate Users and Push Groups, then assign a user,
  change them, unassign them, and push a group;
- in Entra ID, add a non-gallery enterprise application, set provisioning to Automatic with the
  Tenant URL and Secret Token, Test Connection, assign a user and a group, and use "Provision on
  demand" for one user; repeat with `?aadOptscim062020` on the Tenant URL;
- or run Microsoft's SCIM Validator against the endpoint.

Check the users, members, roles and events on your side after each step.

## Limits

- **Bulk, `/Me`, `/.search`** and password changes aren't supported, and the server says so in
  `/ServiceProviderConfig`.
- **Filters** cover the attributes identity providers find users and groups by (above); others,
  as `name.familyName`, are a `400 invalidFilter` that lists them. Emails are found by `eq` only.
- **`externalId` compares without case on MySQL**, whose default collation does; RFC 7643 makes it
  case-exact.
- **Groups' members are users**; nested groups are refused.
- **Writes take turns per organization**: a first import of many users at once is as fast as one
  write after another, within the rate limit.
- **Users off the organization's verified domains have no account**, as contractors on
  `gmail.com` don't, until the domain is verified; `UserAccountWithheld` says so, so invite them
  another way.
- **An existing account whose address isn't verified isn't linked** until its owner verifies it,
  and a model without `email_verified_at` (or an `email_verified` of its own) never links one.
- **On MySQL, an address the collation can't tell from another account's**, as
  `ceo@bigcorp.example` from `ceo@bigcörp.example`, gets no account, with a warning: the unique
  index can't hold both.
- **Accounts are written by column**, so your model's events don't run for them.
- **A user's `groups`** attribute isn't returned; identity providers read membership from
  `/Groups`.
- Not yet tested against live Okta or Entra ID tenants: see [Testing](#testing).

## License

MIT
