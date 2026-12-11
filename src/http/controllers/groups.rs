//! `/Groups` (RFC 7644 §3): list and filter, read, create, replace, patch and delete. A group's
//! members are users of the same organization, and adding or removing one is idempotent: the
//! request says who's in the group, and the rows follow.

use std::collections::{HashMap, HashSet};

use laravel::db::{self, col};
use laravel::http::{IntoResponse as _, NoContent, Request, Response, StatusCode, header};
use laravel::model::{create, update};
use laravel::routing::Params;
use laravel::str::{Uuid, uuid7};
use laravel_organization::{BelongsToTenant as _, Current, Organization};
use serde_json::{Map, Value, json};

use crate::events::{GroupMember, Pending};
use crate::http::controllers::users::patch_of;
use crate::http::{
    base_url, body, check_version, id_of, list, not_modified, page, resource, stale,
};
use crate::models::provisioning::{reassign_roles, take_turn};
use crate::models::scim_group::ScimGroupMember;
use crate::schema::group::GroupAttributes;
use crate::schema::list::{ListQuery, Projection, project, projection, returns};
use crate::schema::{Kind, etag_matches, filter, patch, user};
use crate::{
    Error, GroupCreated, GroupDeleted, GroupMembershipChanged, GroupUpdated, Provisionable,
    ScimConfig, ScimGroup, ScimUser,
};

/// `GET /Groups`: a page of the organization's groups, with their members unless
/// `excludedAttributes=members` leaves them out, as Entra ID asks.
pub async fn index(
    Current(organization): Current<Organization>,
    request: Request,
) -> laravel::Result<Response> {
    let max_results = laravel::config().section::<ScimConfig>().max_results;
    let query = ListQuery::parse(Kind::Group, request.uri().query(), max_results)?;
    let groups = ScimGroup::scoped().filter(
        query
            .filter
            .as_ref()
            .map(|filter| filter::condition(Kind::Group, organization.id, filter))
            .transpose()?,
    );
    let (total, page) = page(groups, &query).await?;
    let resources = resources(&page, &query.projection).await?;
    Ok(list(total, query.start_index, resources))
}

/// `GET /Groups/{id}`, with its members, as Okta needs, unless excluded.
pub async fn show(Params(id): Params<String>, request: Request) -> laravel::Result<Response> {
    let group = find(&id).await?;
    if request
        .header(header::IF_NONE_MATCH)
        .is_some_and(|tags| etag_matches(tags, group.version))
    {
        return Ok(not_modified(&group.etag()));
    }
    let projection = projection(request.uri().query());
    let mut resources = resources(std::slice::from_ref(&group), &projection).await?;
    Ok(resource(
        StatusCode::OK,
        &resources.remove(0),
        &group.etag(),
    ))
}

/// `POST /Groups`: `201` with the group. A `displayName` the organization has is a `409`, as
/// Entra ID expects.
pub async fn store<U: Provisionable>(
    Current(organization): Current<Organization>,
    request: Request,
) -> laravel::Result<Response> {
    let attributes = GroupAttributes::of(&user::from_body(Kind::Group, body(&request)?)?)?;
    let (group, events) = db::transaction_with_attempts(3, async |_| {
        let organization = take_turn(organization.id).await?;
        unique_display_name(&attributes.display_name, None).await?;
        let group = create!(ScimGroup {
            id: uuid7(),
            display_name: attributes.display_name.clone(),
            display_name_key: attributes.display_name.to_lowercase(),
            external_id: attributes.external_id.clone(),
            version: 1,
        })
        .await?;
        let mut events = Pending::default();
        events.push(GroupCreated {
            organization_id: group.organization_id,
            group_id: group.id.to_string(),
            display_name: group.display_name.clone(),
            external_id: group.external_id.clone(),
        });
        set_members::<U>(
            &organization,
            &group,
            attributes.members.as_deref().unwrap_or_default(),
            &mut events,
        )
        .await?;
        Ok((group, events))
    })
    .await?;
    events.dispatch().await;
    let mut resources = resources(std::slice::from_ref(&group), &Projection::All).await?;
    let body = resources.remove(0);
    let location = body["meta"]["location"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    Ok(resource(StatusCode::CREATED, &body, &group.etag()).with_header(header::LOCATION, location))
}

/// `PUT /Groups/{id}`: replaces the name and external id, and the members when the body has
/// `members`; `200` with the group.
pub async fn replace<U: Provisionable>(
    Current(organization): Current<Organization>,
    Params(id): Params<String>,
    request: Request,
) -> laravel::Result<Response> {
    let attributes = user::from_body(Kind::Group, body(&request)?)?;
    let group = write::<U>(&organization, &id, &request, |_| Ok(attributes.clone())).await?;
    let mut resources = resources(std::slice::from_ref(&group), &Projection::All).await?;
    Ok(resource(
        StatusCode::OK,
        &resources.remove(0),
        &group.etag(),
    ))
}

/// `PATCH /Groups/{id}`: `204`, as Entra ID asks, without a member list that may be long.
pub async fn patch<U: Provisionable>(
    Current(organization): Current<Organization>,
    Params(id): Params<String>,
    request: Request,
) -> laravel::Result<Response> {
    let operations = patch_of(&request)?;
    let group = write::<U>(&organization, &id, &request, |mut attributes| {
        patch::apply(Kind::Group, &mut attributes, &operations)?;
        // The patch began from the members; none left is none, where a PUT's silence keeps them.
        attributes.entry("members").or_insert_with(|| json!([]));
        Ok(attributes)
    })
    .await?;
    Ok(NoContent.with_header(header::ETAG, group.etag()))
}

/// `DELETE /Groups/{id}`: `204`; its members' roles follow the groups they're still in.
pub async fn destroy<U: Provisionable>(
    Current(organization): Current<Organization>,
    Params(id): Params<String>,
    request: Request,
) -> laravel::Result<NoContent> {
    let if_match = request.header(header::IF_MATCH).map(str::to_owned);
    let events = db::transaction_with_attempts(3, async |_| {
        let organization = take_turn(organization.id).await?;
        let group = find(&id).await?;
        check_version(Kind::Group, group.version, if_match.as_deref())?;
        let members = group.member_ids().await?;
        ScimGroup::scoped()
            .filter(ScimGroup::id.eq(group.id))
            .delete()
            .await?;
        reassign_roles::<U>(&organization, &members).await?;
        let mut events = Pending::default();
        events.push(GroupDeleted {
            organization_id: group.organization_id,
            group_id: group.id.to_string(),
            display_name: group.display_name,
            external_id: group.external_id,
        });
        Ok(events)
    })
    .await?;
    events.dispatch().await;
    Ok(NoContent)
}

async fn find(id: &str) -> laravel::Result<ScimGroup> {
    let uuid = id_of(Kind::Group, id)?;
    Ok(ScimGroup::scoped()
        .filter(ScimGroup::id.eq(uuid))
        .first()
        .await?
        .ok_or_else(|| Error::NotFound {
            resource: "Group",
            id: id.to_owned(),
        })?)
}

/// The groups' resources, their members read together when the projection returns them.
async fn resources(groups: &[ScimGroup], projection: &Projection) -> laravel::Result<Vec<Value>> {
    let base = base_url();
    let mut members: HashMap<Uuid, Vec<ScimUser>> = HashMap::new();
    if returns(projection, "members") && !groups.is_empty() {
        let ids: Vec<Uuid> = groups.iter().map(|group| group.id).collect();
        let rows = ScimGroupMember::scoped()
            .filter(ScimGroupMember::scim_group_id.is_in(&ids))
            .get()
            .await?;
        let user_ids: Vec<Uuid> = rows.iter().map(|row| row.scim_user_id).collect();
        let users: HashMap<Uuid, ScimUser> = ScimUser::scoped()
            .filter(ScimUser::id.is_in(&user_ids))
            .order_by(ScimUser::user_name_key)
            .get()
            .await?
            .into_iter()
            .map(|user| (user.id, user))
            .collect();
        for row in rows {
            if let Some(user) = users.get(&row.scim_user_id) {
                members
                    .entry(row.scim_group_id)
                    .or_default()
                    .push(user.clone());
            }
        }
    }
    Ok(groups
        .iter()
        .map(|group| {
            let members = returns(projection, "members").then(|| {
                members
                    .get(&group.id)
                    .map(Vec::as_slice)
                    .unwrap_or_default()
            });
            project(Kind::Group, group.resource(&base, members), projection)
        })
        .collect())
}

/// Applies a change to the group in the organization's turn: checks `If-Match`, the name and the
/// members, and saves it as the next version, unless it changed nothing.
async fn write<U: Provisionable>(
    organization: &Organization,
    id: &str,
    request: &Request,
    change: impl Fn(Map<String, Value>) -> Result<Map<String, Value>, Error> + Clone,
) -> laravel::Result<ScimGroup> {
    let if_match = request.header(header::IF_MATCH).map(str::to_owned);
    let (group, events) = db::transaction_with_attempts(3, async |_| {
        let organization = take_turn(organization.id).await?;
        let current = find(id).await?;
        check_version(Kind::Group, current.version, if_match.as_deref())?;
        let members = current.member_ids().await?;
        let mut attributes = Map::new();
        attributes.insert("displayName".into(), json!(current.display_name));
        if let Some(external_id) = &current.external_id {
            attributes.insert("externalId".into(), json!(external_id));
        }
        let listed: Vec<Value> = members.iter().map(|id| json!({ "value": id.to_string() })).collect();
        if !listed.is_empty() {
            attributes.insert("members".into(), Value::Array(listed));
        }
        let changed = GroupAttributes::of(&user::normalized(change(attributes)?))?;
        let mut events = Pending::default();
        let renamed = changed.display_name != current.display_name;
        if renamed || changed.external_id != current.external_id {
            if renamed {
                unique_display_name(&changed.display_name, Some(current.id)).await?;
            }
            events.push(GroupUpdated {
                organization_id: current.organization_id,
                group_id: current.id.to_string(),
                display_name: changed.display_name.clone(),
                external_id: changed.external_id.clone(),
            });
        }
        if let Some(members) = &changed.members {
            set_members::<U>(&organization, &current, members, &mut events).await?;
        }
        if events.is_empty() {
            return Ok((current, events));
        }
        let saved = update!(ScimGroup::scoped().filter(ScimGroup::id.eq(current.id) & ScimGroup::version.eq(current.version)) {
            display_name: changed.display_name.clone(),
            display_name_key: changed.display_name.to_lowercase(),
            external_id: changed.external_id.clone(),
            version += 1,
        })
        .await?;
        if saved == 0 {
            return Err(stale(Kind::Group, current.version, "the version it was read at").into());
        }
        if renamed {
            reassign_roles::<U>(&organization, &current.member_ids().await?).await?;
        }
        Ok((find(id).await?, events))
    })
    .await?;
    events.dispatch().await;
    Ok(group)
}

/// Makes the group's members exactly `members`, SCIM user ids of the organization: adds the
/// missing rows, deletes the others, gives the users the roles their groups now map to, and
/// pushes a `GroupMembershipChanged` when anyone joined or left.
async fn set_members<U: Provisionable>(
    organization: &Organization,
    group: &ScimGroup,
    members: &[String],
    events: &mut Pending,
) -> laravel::Result<()> {
    let wanted: Vec<Uuid> = members
        .iter()
        .filter_map(|id| Uuid::parse_str(id).ok())
        .collect();
    let users = ScimUser::scoped()
        .filter(ScimUser::id.is_in(&wanted))
        .get()
        .await?;
    let found: HashSet<String> = users.iter().map(|user| user.id.to_string()).collect();
    if let Some(unknown) = members.iter().find(|id| !found.contains(*id)) {
        return Err(Error::InvalidValue(format!(
            "No user with id `{unknown}` in this organization to make a member: provision the user first"
        ))
        .into());
    }
    let current: HashSet<Uuid> = group.member_ids().await?.into_iter().collect();
    let wanted: HashSet<Uuid> = wanted.into_iter().collect();
    let added: Vec<&ScimUser> = users
        .iter()
        .filter(|user| !current.contains(&user.id))
        .collect();
    let removed: Vec<Uuid> = current
        .iter()
        .copied()
        .filter(|id| !wanted.contains(id))
        .collect();
    if added.is_empty() && removed.is_empty() {
        return Ok(());
    }
    for user in &added {
        create!(ScimGroupMember {
            scim_group_id: group.id,
            scim_user_id: user.id,
        })
        .await?;
    }
    let removed_users = ScimUser::scoped()
        .filter(ScimUser::id.is_in(&removed))
        .get()
        .await?;
    ScimGroupMember::scoped()
        .filter(
            ScimGroupMember::scim_group_id.eq(group.id)
                & ScimGroupMember::scim_user_id.is_in(&removed),
        )
        .delete()
        .await?;
    let changed: Vec<Uuid> = added
        .iter()
        .map(|user| user.id)
        .chain(removed.iter().copied())
        .collect();
    reassign_roles::<U>(organization, &changed).await?;
    let member = |user: &ScimUser| GroupMember {
        scim_id: user.id.to_string(),
        user_id: user.user_id,
    };
    events.push(GroupMembershipChanged {
        organization_id: group.organization_id,
        group_id: group.id.to_string(),
        display_name: group.display_name.clone(),
        added: added.into_iter().map(member).collect(),
        removed: removed_users.iter().map(member).collect(),
    });
    Ok(())
}

/// A group's `displayName` is unique in the organization, without regard to case.
async fn unique_display_name(name: &str, except: Option<Uuid>) -> laravel::Result<()> {
    let taken = ScimGroup::scoped()
        .filter(col("display_name_key").eq(name.to_lowercase()))
        .filter(except.map(|id| ScimGroup::id.ne(id)))
        .exists()
        .await?;
    if taken {
        return Err(Error::Uniqueness(format!(
            "A group named `{name}` exists in this organization: find it with filter=displayName eq \"{name}\""
        ))
        .into());
    }
    Ok(())
}
