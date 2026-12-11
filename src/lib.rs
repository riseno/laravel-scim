#![doc = include_str!("../README.md")]

mod config;
mod console;
mod error;
mod events;
mod http;
mod models;
mod schema;
mod service_provider;

pub use crate::config::ScimConfig;
pub use crate::error::Error;
pub use crate::events::{
    GroupCreated, GroupDeleted, GroupMember, GroupMembershipChanged, GroupUpdated,
    UserAccountWithheld, UserDeprovisioned, UserProvisioned, UserUpdated,
};
pub use crate::http::AuthenticateScim;
pub use crate::models::scim_group::ScimGroup;
pub use crate::models::scim_user::ScimUser;
pub use crate::models::token::{NewScimToken, PendingRotation, ScimToken};
pub use crate::models::user::Provisionable;
pub use crate::service_provider::ScimServiceProvider;
/// The `scim_v2` crate, which this package is built on: its types appear in
/// [`ScimUser::enterprise`].
///
/// ```
/// let enterprise = laravel_scim::scim_v2::models::enterprise_user::EnterpriseUser::default();
/// ```
pub use scim_v2;

/// The package's trait and common types, for `use laravel_scim::prelude::*;`, with
/// laravel-organization's `BelongsToTenant`, which `ScimUser::scoped()` and `ScimGroup::scoped()`
/// come from.
///
/// ```
/// use laravel_scim::prelude::*;
/// ```
pub mod prelude {
    pub use laravel_organization::BelongsToTenant;

    pub use crate::{Provisionable, ScimGroup, ScimServiceProvider, ScimToken, ScimUser};
}
