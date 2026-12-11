//! `/Users` (RFC 7644 §3): list and filter, read, create, replace, patch and delete, each write
//! in one transaction that takes the organization's turn first.

use laravel::db::{self, col};
use laravel::http::{NoContent, Request, Response, StatusCode, header};
use laravel::model::{create, update};
use laravel::routing::Params;
use laravel::str::{Uuid, uuid7};
use laravel_organization::{BelongsToTenant as _, Current, Organization};
use scim_v2::Validate as _;
use scim_v2::models::others::PatchOp;
use serde_json::{Map, Value};

use crate::events::Pending;
use crate::http::{
    base_url, body, check_version, id_of, list, not_modified, page, resource, stale,
};
use crate::models::provisioning::{Access, sync, take_turn};
use crate::schema::list::{ListQuery, project, projection};
use crate::schema::{Kind, etag_matches, filter, patch, user};
use crate::{
    Error, GroupMembershipChanged, Provisionable, ScimConfig, ScimGroup, ScimUser,
    UserAccountWithheld, UserDeprovisioned, UserProvisioned, UserUpdated,
};

/// `GET /Users`: a page of the organization's users, filtered and sorted as asked.
pub async fn index(
    Current(organization): Current<Organization>,
    request: Request,
) -> laravel::Result<Response> {
    let max_results = laravel::config().section::<ScimConfig>().max_results;
    let query = ListQuery::parse(Kind::User, request.uri().query(), max_results)?;
    let users = ScimUser::scoped().filter(
        query
            .filter
            .as_ref()
            .map(|filter| filter::condition(Kind::User, organization.id, filter))
            .transpose()?,
    );
    let (total, page) = page(users, &query).await?;
    let base = base_url();
    let resources = page
        .iter()
        .map(|user| project(Kind::User, user.resource(&base), &query.projection))
        .collect();
    Ok(list(total, query.start_index, resources))
}

/// `GET /Users/{id}`.
pub async fn show(Params(id): Params<String>, request: Request) -> laravel::Result<Response> {
    let user = find(&id).await?;
    if request
        .header(header::IF_NONE_MATCH)
        .is_some_and(|tags| etag_matches(tags, user.version))
    {
        return Ok(not_modified(&user.etag()));
    }
    let projection = projection(request.uri().query());
    Ok(resource(
        StatusCode::OK,
        &project(Kind::User, user.resource(&base_url()), &projection),
        &user.etag(),
    ))
}

/// `POST /Users`: provisions a user, `201` with its resource. A `userName` the organization has
/// is a `409`, so a retried create makes one user.
pub async fn store<U: Provisionable>(
    Current(organization): Current<Organization>,
    request: Request,
) -> laravel::Result<Response> {
    let attributes = user::from_body(Kind::User, body(&request)?)?;
    user::validate(&attributes)?;
    let (user, events) = db::transaction_with_attempts(3, async |_| {
        let mut organization = take_turn(organization.id).await?;
        let user_name = user::user_name(&attributes);
        unique_user_name(&user_name, None).await?;
        let mut user = create!(ScimUser {
            id: uuid7(),
            user_id: None::<i64>,
            user_name_key: user_name.to_lowercase(),
            user_name,
            external_id: user::text(&attributes, "externalId"),
            emails: user::emails_index(&attributes),
            active: user::active(&attributes),
            attributes: Value::Object(attributes.clone()),
            version: 1,
        })
        .await?;
        let access = sync::<U>(&mut organization, &mut user, false).await?;
        if user.user_id.is_some() {
            update!(ScimUser::scoped().filter(ScimUser::id.eq(user.id)) {
                user_id: user.user_id,
                updated_at: user.updated_at,
            })
            .await?;
        }
        let mut events = Pending::default();
        push_event(&mut events, &user, &access, None);
        Ok((user, events))
    })
    .await?;
    events.dispatch().await;
    let body = user.resource(&base_url());
    let location = body["meta"]["location"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    Ok(resource(StatusCode::CREATED, &body, &user.etag()).with_header(header::LOCATION, location))
}

/// `PUT /Users/{id}`: replaces the user's attributes. Without `active`, the user stays as they
/// were, so a body that leaves it out never deprovisions them.
pub async fn replace<U: Provisionable>(
    Current(organization): Current<Organization>,
    Params(id): Params<String>,
    request: Request,
) -> laravel::Result<Response> {
    let attributes = user::from_body(Kind::User, body(&request)?)?;
    let user = write::<U>(&organization, &id, &request, |current| {
        let mut attributes = attributes.clone();
        attributes
            .entry("active")
            .or_insert(Value::Bool(current.active));
        Ok(attributes)
    })
    .await?;
    Ok(resource(
        StatusCode::OK,
        &user.resource(&base_url()),
        &user.etag(),
    ))
}

/// `PATCH /Users/{id}`: RFC 7644 §3.5.2's operations, `200` with the resource.
pub async fn patch<U: Provisionable>(
    Current(organization): Current<Organization>,
    Params(id): Params<String>,
    request: Request,
) -> laravel::Result<Response> {
    let operations = patch_of(&request)?;
    let user = write::<U>(&organization, &id, &request, |current| {
        let mut attributes = current.attribute_map();
        patch::apply(Kind::User, &mut attributes, &operations)?;
        Ok(user::normalized(attributes))
    })
    .await?;
    Ok(resource(
        StatusCode::OK,
        &user.resource(&base_url()),
        &user.etag(),
    ))
}

/// `DELETE /Users/{id}`: deprovisions the user and forgets them, `204`; their id is a `404` from
/// now on. They leave their groups, each a new version.
pub async fn destroy<U: Provisionable>(
    Current(organization): Current<Organization>,
    Params(id): Params<String>,
    request: Request,
) -> laravel::Result<NoContent> {
    let if_match = request.header(header::IF_MATCH).map(str::to_owned);
    let events = db::transaction_with_attempts(3, async |_| {
        let mut organization = take_turn(organization.id).await?;
        let current = find(&id).await?;
        check_version(Kind::User, current.version, if_match.as_deref())?;
        let mut user = current.clone();
        user.active = false;
        let access = sync::<U>(&mut organization, &mut user, current.active).await?;
        let groups = current.groups().await?;
        ScimUser::scoped()
            .filter(ScimUser::id.eq(current.id))
            .delete()
            .await?;
        let ids: Vec<Uuid> = groups.iter().map(|group| group.id).collect();
        if !ids.is_empty() {
            update!(ScimGroup::scoped().filter(ScimGroup::id.is_in(&ids)) { version += 1 }).await?;
        }
        let mut events = Pending::default();
        for group in &groups {
            events.push(GroupMembershipChanged::of(group, &[], &[&current]));
        }
        push_event(&mut events, &user, &access, Some(&current));
        Ok(events)
    })
    .await?;
    events.dispatch().await;
    Ok(NoContent)
}

pub(crate) async fn find(id: &str) -> laravel::Result<ScimUser> {
    let uuid = id_of(Kind::User, id)?;
    Ok(ScimUser::scoped()
        .filter(ScimUser::id.eq(uuid))
        .first()
        .await?
        .ok_or_else(|| Error::NotFound {
            resource: "User",
            id: id.to_owned(),
        })?)
}

/// The PATCH body, parsed and checked.
pub(crate) fn patch_of(request: &Request) -> Result<PatchOp, Error> {
    let operations: PatchOp = serde_json::from_value(body(request)?).map_err(|error| {
        let message = error.to_string();
        if message.contains("SCIM path") {
            Error::InvalidPath(format!("A path doesn't parse: {message}"))
        } else {
            Error::InvalidSyntax(format!("The body isn't a PatchOp: {message}"))
        }
    })?;
    operations
        .validate()
        .map_err(|error| Error::InvalidValue(format!("The PatchOp's {error}")))?;
    Ok(operations)
}

/// Applies a change to the user in the organization's turn: checks `If-Match`, the schema and the
/// `userName`, brings the account and membership in line, and saves it as the next version,
/// unless it changed nothing.
async fn write<U: Provisionable>(
    organization: &Organization,
    id: &str,
    request: &Request,
    change: impl Fn(&ScimUser) -> Result<Map<String, Value>, Error> + Clone,
) -> laravel::Result<ScimUser> {
    let if_match = request.header(header::IF_MATCH).map(str::to_owned);
    let (user, events) = db::transaction_with_attempts(3, async |_| {
        let mut organization = take_turn(organization.id).await?;
        let current = find(id).await?;
        check_version(Kind::User, current.version, if_match.as_deref())?;
        let attributes = change(&current)?;
        user::validate(&attributes)?;
        let mut user = current.clone();
        fill(&mut user, attributes);
        unique_user_name(&user.user_name, Some(current.id)).await?;
        let access = sync::<U>(&mut organization, &mut user, current.active).await?;
        let unchanged = user.attributes == current.attributes && user.user_id == current.user_id;
        if !unchanged {
            let saved = update!(ScimUser::scoped().filter(ScimUser::id.eq(current.id) & ScimUser::version.eq(current.version)) {
                user_id: user.user_id,
                user_name: user.user_name,
                user_name_key: user.user_name_key,
                external_id: user.external_id,
                emails: user.emails,
                active: user.active,
                attributes: user.attributes,
                version += 1,
            })
            .await?;
            if saved == 0 {
                return Err(stale(Kind::User, current.version, "the version it was read at").into());
            }
        }
        // Unchanged, the version stays; the account may still have rejoined.
        let user = if unchanged { current.clone() } else { find(id).await? };
        let mut events = Pending::default();
        push_event(&mut events, &user, &access, Some(&current));
        Ok((user, events))
    })
    .await?;
    events.dispatch().await;
    Ok(user)
}

/// The user's columns, from their attributes.
fn fill(user: &mut ScimUser, attributes: Map<String, Value>) {
    user.user_name = user::user_name(&attributes);
    user.user_name_key = user.user_name.to_lowercase();
    user.external_id = user::text(&attributes, "externalId");
    user.emails = user::emails_index(&attributes);
    user.active = user::active(&attributes);
    user.attributes = Value::Object(attributes);
}

/// `userName` is unique in the organization, without regard to case: a clear `409` before the
/// unique index would refuse it.
async fn unique_user_name(user_name: &str, except: Option<Uuid>) -> laravel::Result<()> {
    let taken = ScimUser::scoped()
        .filter(col("user_name_key").eq(user_name.to_lowercase()))
        .filter(except.map(|id| ScimUser::id.ne(id)))
        .exists()
        .await?;
    if taken {
        return Err(Error::Uniqueness(format!(
            "The userName `{user_name}` is taken in this organization: find the user with filter=userName eq \"{user_name}\""
        ))
        .into());
    }
    Ok(())
}

/// The event a write's change of access, or of attributes, makes.
fn push_event(events: &mut Pending, user: &ScimUser, access: &Access, before: Option<&ScimUser>) {
    let resource = user.resource(&base_url());
    let (organization_id, scim_id) = (user.organization_id, user.id.to_string());
    match (access, user.user_id) {
        (Access::Gained, Some(user_id)) => events.push(UserProvisioned {
            organization_id,
            scim_id,
            user_id,
            resource,
        }),
        (Access::Withheld, _) => events.push(UserAccountWithheld {
            organization_id,
            scim_id,
            email: user.email().unwrap_or_default().to_lowercase(),
            resource,
        }),
        (Access::Lost { account_deleted }, _) => events.push(UserDeprovisioned {
            organization_id,
            scim_id,
            user_id: before.map_or(user.user_id, |before| before.user_id),
            account_deleted: *account_deleted,
            resource,
        }),
        _ if before.is_some_and(|before| before.attributes != user.attributes) => {
            events.push(UserUpdated {
                organization_id,
                scim_id,
                user_id: user.user_id,
                resource,
            })
        }
        _ => {}
    }
}
