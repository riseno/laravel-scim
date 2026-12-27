# Changelog

## 0.4.0

2026-12-27

Laravel Rust 0.7.0 support. 0.3 is for Laravel Rust 0.5 and laravel-organization 0.5.

- Builds on `laravel-rust =0.7.0` and `laravel-organization` 0.6. No API or table change.

### Upgrading

Move your app to Laravel Rust 0.7, following its
[upgrade guide](https://github.com/laravel/rust/blob/v0.7.0/docs/upgrade.md) for 0.6 and 0.7, and
to laravel-organization 0.6.

## 0.3.0

2026-12-23

Laravel Rust 0.5.0 support. 0.2 is for Laravel Rust 0.4 and laravel-organization 0.3.

- Builds on `laravel-rust =0.5.0` and `laravel-organization` 0.5. No API change.
- Behaviour change: wrong tokens are now counted per `request.ip_network()`, so every address in
  an IPv6 `/64` shares the 30 a minute, as Laravel Rust 0.5's own login throttle does. IPv4 is
  counted per address, as before. A client that rotates addresses inside its `/64` no longer
  gets a fresh 30 each time. The warning it logs still names the address.
- Laravel Rust 0.5 runs a write outside a transaction again if the connection drops. The package's
  writes outside a transaction are the token's `insert_or_ignore` and `update` in `issue` and
  `rotate`: `issue` repeated after its first run committed finds the row (`organization_id` is
  unique) and returns `TokenExists`, and the caller can `rotate`; `rotate` repeated after its
  first run committed moves the new token into the old slot, so the old token stops working
  at once instead of at its deadline. Both need a connection that drops between the commit and
  the answer.

## 0.2.0

2026-12-20

Laravel Rust 0.4.0 support. 0.1 is for Laravel Rust 0.3 and laravel-organization 0.2.

- Builds on `laravel-rust =0.4.0` and `laravel-organization` 0.3. Forced changes: none; no code
  changed and the public API is the same as 0.1.
- The README installs from crates.io (it still named the git repository).
- The package has no login of its own, so no remembered login signs in again, and no
  `RequestGuard`.
- `ScimToken::issue` and `rotate` write a token's row with `insert_or_ignore`, which on MySQL cuts
  a string past its column and skips a row that breaks a foreign key (a Laravel Rust 0.4.0 bug).
  Neither can happen with the values it writes: the hash is always 64 hex characters, and the
  organization is one that was loaded.

## 0.1.0

The first version: a SCIM 2.0 server for Laravel Rust, on the scim_v2 crate's types and grammar,
provisioning users and groups into laravel-organization's organizations.

- The endpoints under `SCIM_PREFIX` (`/scim/v2`): `ServiceProviderConfig`, `ResourceTypes`,
  `Schemas`, and `Users` and `Groups` with `GET`, `POST`, `PUT`, `PATCH` and `DELETE`; filters,
  pages, sorting, `attributes` and `excludedAttributes`; ETags with `If-Match` and
  `If-None-Match`; RFC 7644 error bodies with `scimType`, for the framework's errors too.
- One token per organization (`ScimToken::issue`, `rotate`, `revoke`, `scim:token`), kept as its
  SHA-256; `AuthenticateScim` makes the token's organization current, so the package's scoped
  models never reach another's rows; rate limits per organization and for wrong tokens.
- `Provisionable` for the application's user, with `scim_columns` for its own columns and the
  enterprise extension. Existing accounts link only on the organization's verified domains, as in
  laravel-workos; `active=false` and `DELETE` take users out of the organization, and
  `delete_deprovisioned_users()` deletes the accounts SCIM made.
- Groups stored as `ScimGroup`, mapped to roles with `group_role`, laravel-workos's vocabulary;
  idempotent membership PATCHes.
- Events: `UserProvisioned`, `UserUpdated`, `UserDeprovisioned`, `GroupCreated`, `GroupUpdated`,
  `GroupDeleted`, `GroupMembershipChanged`, queueable, after commit.
- Okta's and Entra ID's documented requests, with and without Entra ID's `aadOptscim062020`
  flag: `"Replace"`, `"False"`, `members` removed by a value list, path-less replaces of paths,
  `emails[type eq "work"].value` filters.
- Writes for one organization take turns in the database, so it holds on any number of servers;
  tested on two instances at once on SQLite, PostgreSQL 16 and MySQL 8.4.
- A rotated token's predecessor keeps working for an hour, so the identity provider doesn't fail
  while the new one is pasted in: `ScimToken::rotate(&acme).keep_old_for(10.minutes())` changes
  how long, and zero stops it at once, as does `scim:token --rotate --keep-old-for=0`; `revoke`
  ends both. Only the old token's hash is kept, with its deadline, and checked in constant time.
- A linked account takes a new address from its identity provider only on the organization's
  verified domains, and only when no other account has it; otherwise it keeps its address, the
  rest of the update applies, and a warning says why, so one organization's identity provider
  can't rename an account it made to someone else's address.
- A deprovisioned owner hands the organization only to an admin, or a role ranked above `member`,
  the first to join among equals. With only plain members or nobody else in it, the owner stays
  its owner, with a warning that names the organization and the SCIM user.
- Security review: accounts are made only on the organization's verified domains; a user
  elsewhere is stored with no account, answered the same whether or not an account has the
  address, and gets one with the next update once the domain is verified. An existing account is
  linked only once its owner verified its address (`AccountExists` says so). Addresses compare
  exactly, accents included, on MySQL too. `email` and `email_verified_at` set in `scim_columns`
  are ignored, so an application's own mapping can't bypass the address rules. A group's members
  are read in time proportional to their number, and a `500` says nothing of its cause.
- The dogfood test's fixes: Entra ID's manager, sent as the manager's id or as `manager` with a
  list of one, is the enterprise extension's `{"value": id}`; `/Schemas` resources name the Schema
  schema; every path under the prefix answers a SCIM error, whatever the client accepts, without
  the application's web pages or session, and `/Me` and `/Bulk` are a `501`.
- `UserAccountWithheld` for a user stored without an account, with the address they'd have;
  `UserProvisioned` follows once a change gives them one. Deleting a group, or a member, sends
  `GroupMembershipChanged` with who left, and a member's groups get a new version.
- `group_role` takes laravel-organization's `Role` (`Role::Admin`, `Role::custom("billing")`), and
  a mapping to the owner fails the boot with its own message.
- A `401` tells the identity provider's administrator to ask the application's administrators for
  the current token, and the log has `scim:token --rotate`; a `429` names the limit and when to
  retry; an unknown resource type or schema lists those there are; `/ServiceProviderConfig` has no
  `documentationUri`, which is the application's to give; `scim:token --help` prints its examples
  a line each.
