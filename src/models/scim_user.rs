use laravel::model::model;
use laravel::str::Uuid;
use laravel::time::Timestamp;
use laravel_organization::{BelongsToTenant as _, belongs_to_organization};
use scim_v2::models::enterprise_user::EnterpriseUser;
use serde_json::{Map, Value, json};

use crate::models::scim_group::ScimGroupMember;
use crate::schema::user::schemas;
use crate::schema::{Kind, etag, field};
use crate::{Provisionable, ScimGroup};

/// A user the organization's identity provider provisioned: the SCIM User resource as it was
/// sent, and the local user it's linked to. It belongs to its organization, so read it as any of
/// laravel-organization's scoped models, inside the organization:
///
/// ```no_run
/// use laravel_organization::prelude::*;
/// use laravel_scim::ScimUser;
///
/// # async fn example(acme: Organization) -> laravel::Result<()> {
/// let inactive = acme
///     .execute(|| ScimUser::scoped().filter(ScimUser::active.eq(false)).get())
///     .await?;
/// for user in inactive {
///     println!("{} ({:?}) is deprovisioned", user.user_name, user.email());
/// }
/// # Ok(()) }
/// ```
#[belongs_to_organization]
#[model(table = "scim_users")]
pub struct ScimUser {
    /// The SCIM `id`, which the identity provider addresses the user by.
    pub id: Uuid,
    /// The organization whose identity provider provisioned the user.
    pub organization_id: i64,
    /// The local user's key, while one is linked: an active user has one, unless their address is
    /// off the organization's verified domains, until it verifies the domain.
    pub user_id: Option<i64>,
    /// The `userName`, as sent, unique in the organization without regard to case.
    pub user_name: String,
    #[serde(skip)]
    pub(crate) user_name_key: String,
    /// The identity provider's own id for the user, as Okta's `00u..` or Entra ID's object id.
    pub external_id: Option<String>,
    #[serde(skip)]
    pub(crate) emails: String,
    /// Whether the user is provisioned: an inactive user isn't a member of the organization.
    pub active: bool,
    /// The resource's attributes as the identity provider sent them, without `id`, `meta` and
    /// `schemas`: core attributes by name, extensions under their schema URN.
    pub attributes: Value,
    /// The resource's version, which its `ETag` is.
    pub version: i64,
    /// When it was provisioned.
    pub created_at: Timestamp,
    /// When it last changed.
    pub updated_at: Timestamp,
}

impl ScimUser {
    /// An attribute, by RFC 7644 §3.10 path, without regard to case: `"title"`,
    /// `"name.givenName"`, or an extension's, such as
    /// `"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department"`, a custom one's
    /// too.
    ///
    /// ```no_run
    /// # fn example(user: laravel_scim::ScimUser) {
    /// let title = user.attribute("title").and_then(|title| title.as_str());
    /// let cost_center = user.attribute("urn:acme:params:scim:schemas:extension:acme:2.0:User:costCenter");
    /// # }
    /// ```
    #[must_use]
    pub fn attribute(&self, path: &str) -> Option<&Value> {
        let mut object = self.attributes.as_object()?;
        let mut rest = path;
        if path.starts_with("urn:") {
            let (uri, name) = path.rsplit_once(':')?;
            rest = name;
            if !uri.eq_ignore_ascii_case(Kind::User.core()) {
                object = field(object, uri)?.1.as_object()?;
            }
        }
        let (name, sub) = rest
            .split_once('.')
            .map_or((rest, None), |(name, sub)| (name, Some(sub)));
        let (_, value) = field(object, name)?;
        match sub {
            Some(sub) => field(value.as_object()?, sub).map(|(_, value)| value),
            None => Some(value),
        }
    }

    /// The user's email address: the primary one, else the work one, else the first, else the
    /// `userName` when it's an address.
    ///
    /// ```no_run
    /// # fn example(user: laravel_scim::ScimUser) {
    /// let email = user.email().unwrap_or_default();
    /// # }
    /// ```
    #[must_use]
    pub fn email(&self) -> Option<String> {
        let emails = self.attribute("emails").and_then(Value::as_array);
        let address = |email: &&Value| email.get("value").and_then(Value::as_str).is_some();
        let pick = |test: &dyn Fn(&Value) -> bool| {
            emails.and_then(|emails| emails.iter().filter(address).find(|email| test(email)))
        };
        pick(&|email| email.get("primary") == Some(&Value::Bool(true)))
            .or_else(|| {
                pick(&|email| {
                    email
                        .get("type")
                        .and_then(Value::as_str)
                        .is_some_and(|kind| kind.eq_ignore_ascii_case("work"))
                })
            })
            .or_else(|| pick(&|_| true))
            .and_then(|email| email.get("value").and_then(Value::as_str))
            .map(str::to_owned)
            .or_else(|| self.user_name.contains('@').then(|| self.user_name.clone()))
    }

    /// The user's name as people read it: the `displayName`, else `name.formatted`, else the
    /// given and family names, else the `userName`.
    ///
    /// ```no_run
    /// # fn example(user: laravel_scim::ScimUser) {
    /// println!("Welcome, {}", user.name());
    /// # }
    /// ```
    #[must_use]
    pub fn name(&self) -> String {
        let named = |path: &str| {
            self.attribute(path)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .map(str::to_owned)
        };
        named("displayName")
            .or_else(|| named("name.formatted"))
            .or_else(|| {
                let parts: Vec<String> = [self.given_name(), self.family_name()]
                    .into_iter()
                    .flatten()
                    .collect();
                (!parts.is_empty()).then(|| parts.join(" "))
            })
            .unwrap_or_else(|| self.user_name.clone())
    }

    /// `name.givenName`.
    #[must_use]
    pub fn given_name(&self) -> Option<String> {
        self.attribute("name.givenName")
            .and_then(Value::as_str)
            .map(str::to_owned)
    }

    /// `name.familyName`.
    #[must_use]
    pub fn family_name(&self) -> Option<String> {
        self.attribute("name.familyName")
            .and_then(Value::as_str)
            .map(str::to_owned)
    }

    /// The enterprise extension's attributes (RFC 7643 §4.3): `employee_number`, `cost_center`,
    /// `organization`, `division`, `department` and `manager`, each empty when not sent.
    ///
    /// ```no_run
    /// # fn example(user: laravel_scim::ScimUser) {
    /// let department: Option<String> = user.enterprise().department.into_option();
    /// # }
    /// ```
    #[must_use]
    pub fn enterprise(&self) -> EnterpriseUser {
        self.attributes
            .as_object()
            .and_then(|attributes| field(attributes, scim_v2::schema_urns::ENTERPRISE_USER))
            .map(|(_, extension)| extension)
            .and_then(|extension| serde_json::from_value(extension.clone()).ok())
            .unwrap_or_default()
    }

    /// The SCIM groups the user is in.
    ///
    /// ```no_run
    /// # async fn example(user: laravel_scim::ScimUser) -> laravel::Result<()> {
    /// for group in user.groups().await? {
    ///     println!("{}", group.display_name);
    /// }
    /// # Ok(()) }
    /// ```
    ///
    /// # Errors
    ///
    /// laravel-organization's `NoCurrentOrganization` outside an organization.
    pub async fn groups(&self) -> laravel::Result<Vec<ScimGroup>> {
        let ids = ScimGroupMember::scoped()
            .filter(ScimGroupMember::scim_user_id.eq(self.id))
            .pluck(ScimGroupMember::scim_group_id)
            .await?;
        ScimGroup::scoped()
            .filter(ScimGroup::id.is_in(&ids))
            .order_by(ScimGroup::display_name_key)
            .get()
            .await
    }

    /// The local user, while one is linked.
    ///
    /// ```no_run
    /// # use laravel::model::model;
    /// # #[model] pub struct User { pub id: i64, pub email: String }
    /// # impl laravel_organization::HasOrganizations for User {}
    /// # impl laravel_scim::Provisionable for User {}
    /// # async fn example(scim: laravel_scim::ScimUser) -> laravel::Result<()> {
    /// let user: Option<User> = scim.user().await?;
    /// # Ok(()) }
    /// ```
    ///
    /// # Errors
    ///
    /// Fails when the database does.
    pub async fn user<U: Provisionable>(&self) -> laravel::Result<Option<U>> {
        match self.user_id {
            Some(key) => crate::models::user::find::<U>(key).await,
            None => Ok(None),
        }
    }

    pub(crate) fn attribute_map(&self) -> Map<String, Value> {
        self.attributes.as_object().cloned().unwrap_or_default()
    }

    pub(crate) fn etag(&self) -> String {
        etag(self.version)
    }

    /// The SCIM resource, with its `meta`; `base` is the SCIM base URL.
    pub(crate) fn resource(&self, base: &str) -> Value {
        let attributes = self.attribute_map();
        let mut resource = Map::new();
        resource.insert("schemas".into(), json!(schemas(&attributes)));
        resource.insert("id".into(), json!(self.id.to_string()));
        resource.extend(attributes);
        resource.insert("active".into(), json!(self.active));
        resource.insert(
            "meta".into(),
            meta(
                Kind::User,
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

/// A resource's `meta` (RFC 7643 §3.1).
pub(crate) fn meta(
    kind: Kind,
    base: &str,
    id: &Uuid,
    created: Timestamp,
    updated: Timestamp,
    version: i64,
) -> Value {
    json!({
        "resourceType": kind.name(),
        "created": created.to_string(),
        "lastModified": updated.to_string(),
        "location": format!("{base}/{}s/{id}", kind.name()),
        "version": etag(version),
    })
}
