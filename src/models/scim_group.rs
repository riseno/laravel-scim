use laravel::model::model;
use laravel::str::Uuid;
use laravel::time::Timestamp;
use laravel_organization::{BelongsToTenant as _, belongs_to_organization};
use serde_json::{Map, Value, json};

use crate::ScimUser;
use crate::models::scim_user::meta;
use crate::schema::{Kind, etag};

/// A group the organization's identity provider pushed. Every group is kept, whether or not a
/// [`group_role`](crate::ScimServiceProvider::group_role) maps it to a role, so the application
/// can read them as any scoped model:
///
/// ```no_run
/// use laravel_organization::prelude::*;
/// use laravel_scim::ScimGroup;
///
/// # async fn example(acme: Organization) -> laravel::Result<()> {
/// acme.execute(|| async {
///     for group in ScimGroup::scoped().get().await? {
///         println!("{}: {} members", group.display_name, group.members().await?.len());
///     }
///     Ok(())
/// })
/// .await?;
/// # Ok(()) }
/// ```
#[belongs_to_organization]
#[model(table = "scim_groups")]
pub struct ScimGroup {
    /// The SCIM `id`, which the identity provider addresses the group by.
    pub id: Uuid,
    /// The organization whose identity provider pushed the group.
    pub organization_id: i64,
    /// The `displayName`, unique in the organization without regard to case.
    pub display_name: String,
    #[serde(skip)]
    pub(crate) display_name_key: String,
    /// The identity provider's own id for the group.
    pub external_id: Option<String>,
    /// The resource's version, which its `ETag` is.
    pub version: i64,
    /// When it was pushed.
    pub created_at: Timestamp,
    /// When it, or its members, last changed.
    pub updated_at: Timestamp,
}

impl ScimGroup {
    /// The group's members, by `userName`.
    ///
    /// ```no_run
    /// # async fn example(group: laravel_scim::ScimGroup) -> laravel::Result<()> {
    /// let local_users: Vec<i64> = group.members().await?.into_iter().filter_map(|member| member.user_id).collect();
    /// # Ok(()) }
    /// ```
    ///
    /// # Errors
    ///
    /// laravel-organization's `NoCurrentOrganization` outside an organization.
    pub async fn members(&self) -> laravel::Result<Vec<ScimUser>> {
        let ids = self.member_ids().await?;
        ScimUser::scoped()
            .filter(ScimUser::id.is_in(&ids))
            .order_by(ScimUser::user_name_key)
            .get()
            .await
    }

    pub(crate) fn etag(&self) -> String {
        etag(self.version)
    }

    pub(crate) async fn member_ids(&self) -> laravel::Result<Vec<Uuid>> {
        ScimGroupMember::scoped()
            .filter(ScimGroupMember::scim_group_id.eq(self.id))
            .pluck(ScimGroupMember::scim_user_id)
            .await
    }

    /// The SCIM resource, with `members` when given; `base` is the SCIM base URL.
    pub(crate) fn resource(&self, base: &str, members: Option<&[ScimUser]>) -> Value {
        let mut resource = Map::new();
        resource.insert("schemas".into(), json!([Kind::Group.core()]));
        resource.insert("id".into(), json!(self.id.to_string()));
        if let Some(external_id) = &self.external_id {
            resource.insert("externalId".into(), json!(external_id));
        }
        resource.insert("displayName".into(), json!(self.display_name));
        if let Some(members) = members {
            let members: Vec<Value> = members
                .iter()
                .map(|member| {
                    json!({
                        "value": member.id.to_string(),
                        "display": member.user_name,
                        "type": "User",
                        "$ref": format!("{base}/Users/{}", member.id),
                    })
                })
                .collect();
            resource.insert("members".into(), Value::Array(members));
        }
        resource.insert(
            "meta".into(),
            meta(
                Kind::Group,
                base,
                &self.id,
                self.created_at,
                self.updated_at,
                self.version,
            ),
        );
        Value::Object(resource)
    }
}

/// One user in one group.
#[belongs_to_organization]
#[model(table = "scim_group_members")]
pub(crate) struct ScimGroupMember {
    pub(crate) id: i64,
    pub(crate) organization_id: i64,
    pub(crate) scim_group_id: Uuid,
    pub(crate) scim_user_id: Uuid,
}
