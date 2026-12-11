//! The Group resource (RFC 7643 §4.2): a `displayName`, an `externalId`, and `members`, which
//! here are users, by their SCIM `id`.

use std::collections::HashSet;

use serde_json::{Map, Value};

use crate::Error;
use crate::schema::user::text;

/// A group's attributes as one request leaves them.
pub(crate) struct GroupAttributes {
    pub(crate) display_name: String,
    pub(crate) external_id: Option<String>,
    /// The members' SCIM ids, in the order sent, each once; `None` when the request didn't say,
    /// as a `PUT` without `members` doesn't.
    pub(crate) members: Option<Vec<String>>,
}

impl GroupAttributes {
    /// The attributes, checked: a `displayName`, and members that are users.
    pub(crate) fn of(attributes: &Map<String, Value>) -> Result<Self, Error> {
        let display_name = text(attributes, "displayName")
            .filter(|name| !name.trim().is_empty())
            .ok_or_else(|| Error::InvalidValue("A group needs a displayName".into()))?;
        let members = match attributes.get("members") {
            None => None,
            Some(Value::Null) => Some(Vec::new()),
            Some(Value::Array(members)) => Some(member_ids(members)?),
            Some(_) => {
                return Err(Error::InvalidValue(
                    "members must be a list of {\"value\": id}".into(),
                ));
            }
        };
        Ok(Self {
            display_name,
            external_id: text(attributes, "externalId"),
            members,
        })
    }
}

fn member_ids(members: &[Value]) -> Result<Vec<String>, Error> {
    let mut ids: Vec<String> = Vec::new();
    let mut seen = HashSet::new();
    for member in members {
        let id = member.get("value").and_then(Value::as_str).ok_or_else(|| {
            Error::InvalidValue(format!(
                "A member needs the user's id as its value, not {member}"
            ))
        })?;
        if let Some(kind) = member.get("type").and_then(Value::as_str)
            && !kind.eq_ignore_ascii_case("User")
        {
            return Err(Error::InvalidValue(format!(
                "The member `{id}` is a {kind}: a group's members are users here, as nested groups aren't supported"
            )));
        }
        let id = id.to_lowercase();
        if seen.insert(id.clone()) {
            ids.push(id);
        }
    }
    Ok(ids)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn of(value: Value) -> Result<GroupAttributes, Error> {
        let Value::Object(attributes) = value else {
            unreachable!()
        };
        GroupAttributes::of(&attributes)
    }

    #[test]
    fn members_are_users_each_once() {
        let group = of(json!({ "displayName": "Admins", "members": [
            { "value": "A", "display": "Dana" }, { "value": "a" }, { "value": "b", "type": "User" },
        ] }))
        .unwrap();
        assert_eq!(group.members.unwrap(), ["a", "b"]);
        assert!(
            of(json!({ "displayName": "Admins" }))
                .unwrap()
                .members
                .is_none()
        );
        assert!(of(json!({ "displayName": " " })).is_err());
        assert!(
            of(json!({ "displayName": "A", "members": [{ "value": "g", "type": "Group" }] }))
                .is_err()
        );
    }
}
