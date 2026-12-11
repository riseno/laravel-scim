//! The Laravel events a provisioning request dispatches, from its transaction, so listeners run
//! once the change is committed. They carry plain data rather than models, so a queued listener
//! (`#[listener(queued)]`) has what it needs even after the user or group is deleted, and runs
//! outside the organization without tripping its scoping. laravel-organization's own events,
//! such as `MemberJoined` and `RoleChanged`, come with them.

use std::pin::Pin;

use laravel::event::Event;
use laravel::queue::Queueable;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The events a write dispatches once its transaction has committed. A listener that fails is
/// reported rather than failing the request: the change is made, and the identity provider
/// would only send it again.
#[derive(Default)]
pub(crate) struct Pending(Vec<Pin<Box<dyn Future<Output = laravel::Result<()>> + Send>>>);

impl Pending {
    pub(crate) fn push<E: Send + Sync + 'static>(&mut self, event: E) {
        self.0.push(Box::pin(laravel::event::dispatch(event)));
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) async fn dispatch(self) {
        for event in self.0 {
            if let Err(error) = event.await {
                laravel::report(error);
            }
        }
    }
}

/// A SCIM user gained access: provisioned active, or reactivated. Their account exists and is a
/// member of the organization.
///
/// ```no_run
/// use laravel::event::{Event, listener};
///
/// #[listener(queued)]
/// pub async fn welcome(event: Event<laravel_scim::UserProvisioned>) {
///     tracing::info!(user = event.user_id, organization = event.organization_id, "provisioned");
/// }
/// ```
#[derive(Debug, Clone, Event, Queueable, Serialize, Deserialize)]
pub struct UserProvisioned {
    /// The organization whose identity provider provisioned them.
    pub organization_id: i64,
    /// Their SCIM id.
    pub scim_id: String,
    /// Their account's key.
    pub user_id: i64,
    /// The SCIM User resource, as `GET /Users/{id}` returns it.
    pub resource: Value,
}

/// A SCIM user's attributes changed, and their access didn't.
///
/// ```no_run
/// use laravel::event::{Event, listener};
///
/// #[listener]
/// pub async fn changed(event: Event<laravel_scim::UserUpdated>) {
///     tracing::info!(title = ?event.resource.get("title"), "a SCIM user changed");
/// }
/// ```
#[derive(Debug, Clone, Event, Queueable, Serialize, Deserialize)]
pub struct UserUpdated {
    /// The organization whose identity provider changed them.
    pub organization_id: i64,
    /// Their SCIM id.
    pub scim_id: String,
    /// Their account's key, while they have one.
    pub user_id: Option<i64>,
    /// The SCIM User resource as it is now.
    pub resource: Value,
}

/// A SCIM user lost access: deactivated (`active=false`) or deleted. They're out of the
/// organization, and their account is deleted when `account_deleted` says so.
///
/// ```no_run
/// use laravel::event::{Event, listener};
///
/// #[listener(queued)]
/// pub async fn sign_out(event: Event<laravel_scim::UserDeprovisioned>) {
///     tracing::info!(user = ?event.user_id, deleted = event.account_deleted, "deprovisioned");
/// }
/// ```
#[derive(Debug, Clone, Event, Queueable, Serialize, Deserialize)]
pub struct UserDeprovisioned {
    /// The organization whose identity provider deprovisioned them.
    pub organization_id: i64,
    /// Their SCIM id.
    pub scim_id: String,
    /// Their account's key; it no longer exists when `account_deleted`.
    pub user_id: Option<i64>,
    /// Whether their account was deleted, as `delete_deprovisioned_users()` asks.
    pub account_deleted: bool,
    /// The SCIM User resource as it was last.
    pub resource: Value,
}

/// A group was pushed.
///
/// ```no_run
/// use laravel::event::{Event, listener};
///
/// #[listener]
/// pub async fn created(event: Event<laravel_scim::GroupCreated>) {
///     tracing::info!(group = event.display_name, "a group was pushed");
/// }
/// ```
#[derive(Debug, Clone, Event, Queueable, Serialize, Deserialize)]
pub struct GroupCreated {
    /// The organization whose identity provider pushed it.
    pub organization_id: i64,
    /// Its SCIM id.
    pub group_id: String,
    /// Its `displayName`.
    pub display_name: String,
    /// The identity provider's id for it.
    pub external_id: Option<String>,
}

/// A group's `displayName` or `externalId` changed.
///
/// ```no_run
/// use laravel::event::{Event, listener};
///
/// #[listener]
/// pub async fn renamed(event: Event<laravel_scim::GroupUpdated>) {
///     tracing::info!(group = event.display_name, "a group changed");
/// }
/// ```
#[derive(Debug, Clone, Event, Queueable, Serialize, Deserialize)]
pub struct GroupUpdated {
    /// The organization whose identity provider changed it.
    pub organization_id: i64,
    /// Its SCIM id.
    pub group_id: String,
    /// Its `displayName` now.
    pub display_name: String,
    /// The identity provider's id for it.
    pub external_id: Option<String>,
}

/// A group was deleted. Its members' roles follow the groups they're still in.
///
/// ```no_run
/// use laravel::event::{Event, listener};
///
/// #[listener]
/// pub async fn deleted(event: Event<laravel_scim::GroupDeleted>) {
///     tracing::info!(group = event.display_name, "a group was deleted");
/// }
/// ```
#[derive(Debug, Clone, Event, Queueable, Serialize, Deserialize)]
pub struct GroupDeleted {
    /// The organization whose identity provider deleted it.
    pub organization_id: i64,
    /// Its SCIM id.
    pub group_id: String,
    /// Its `displayName`.
    pub display_name: String,
    /// The identity provider's id for it.
    pub external_id: Option<String>,
}

/// Members joined or left a group. A request that changes nothing, as adding a member twice,
/// dispatches none.
///
/// ```no_run
/// use laravel::event::{Event, listener};
///
/// #[listener]
/// pub async fn members(event: Event<laravel_scim::GroupMembershipChanged>) {
///     tracing::info!(group = event.display_name, added = event.added.len(), removed = event.removed.len(), "members changed");
/// }
/// ```
#[derive(Debug, Clone, Event, Queueable, Serialize, Deserialize)]
pub struct GroupMembershipChanged {
    /// The organization whose identity provider changed it.
    pub organization_id: i64,
    /// The group's SCIM id.
    pub group_id: String,
    /// Its `displayName`.
    pub display_name: String,
    /// Who joined.
    pub added: Vec<GroupMember>,
    /// Who left.
    pub removed: Vec<GroupMember>,
}

/// A member of a group, in a [`GroupMembershipChanged`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMember {
    /// Their SCIM id.
    pub scim_id: String,
    /// Their account's key, while they have one.
    pub user_id: Option<i64>,
}
