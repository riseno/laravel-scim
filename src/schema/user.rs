//! The User resource (RFC 7643 §4.1) and its extensions, kept as the JSON the identity provider
//! sent: what Entra ID asks for ("values sent should be stored in the same format they were
//! sent"), and the way custom extensions survive. scim_v2 checks it against the schema.

use scim_v2::models::user::User;
use scim_v2::{Context, Validate, schema_urns};
use serde_json::{Map, Value, json};

use crate::Error;
use crate::schema::Kind;
use crate::schema::patch::boolean;

/// A request body's attributes, as they're kept: without what the server ignores (`id`, `meta`,
/// `schemas`, `groups`, `password`), core names spelled as RFC 7643 spells them, and Entra ID's
/// `"True"` and `"False"` as booleans.
pub(crate) fn from_body(kind: Kind, body: Value) -> Result<Map<String, Value>, Error> {
    let Value::Object(body) = body else {
        return Err(Error::InvalidSyntax(format!(
            "The body must be a {} resource, a JSON object",
            kind.name()
        )));
    };
    let attributes = body
        .into_iter()
        .filter(|(key, _)| !kind.ignored(key))
        .map(|(key, value)| (kind.canonical(&key).map_or(key, str::to_owned), value))
        .collect();
    Ok(normalized(attributes))
}

/// `active` and every `primary` as booleans, which Entra ID sends as text without its
/// `aadOptscim062020` flag, and the enterprise `manager` as RFC 7643 §4.3's `{"value": id}`,
/// which Entra ID sends as the id, or as a list of one.
pub(crate) fn normalized(mut attributes: Map<String, Value>) -> Map<String, Value> {
    if let Some((_, Value::Object(extension))) = attributes
        .iter_mut()
        .find(|(key, _)| key.eq_ignore_ascii_case(schema_urns::ENTERPRISE_USER))
        && let Some(key) = extension
            .keys()
            .find(|key| key.eq_ignore_ascii_case("manager"))
            .cloned()
    {
        let mut manager = extension.remove(&key);
        if let Some(Value::Array(items)) = manager {
            manager = items.into_iter().next();
        }
        if let Some(Value::String(id)) = manager {
            manager = Some(json!({ "value": id }));
        }
        if let Some(manager) = manager {
            extension.insert(key, manager);
        }
    }
    if let Some(active) = attributes.get_mut("active")
        && let Some(value) = boolean(active)
    {
        *active = Value::Bool(value);
    }
    for value in attributes.values_mut() {
        let Value::Array(items) = value else { continue };
        for item in items {
            if let Some(primary) = item.get_mut("primary")
                && let Some(value) = boolean(primary)
            {
                *primary = Value::Bool(value);
            }
        }
    }
    attributes
}

/// The schemas a user's attributes use: the core one, then each extension it has values of.
pub(crate) fn schemas(attributes: &Map<String, Value>) -> Vec<String> {
    std::iter::once(Kind::User.core().to_owned())
        .chain(
            attributes
                .iter()
                .filter(|(key, value)| key.starts_with("urn:") && value.is_object())
                .map(|(key, _)| key.clone()),
        )
        .collect()
}

/// Checks the attributes against RFC 7643's User schema: a `userName`, one `primary` value at
/// most, and every attribute of the type the schema gives it.
pub(crate) fn validate(attributes: &Map<String, Value>) -> Result<(), Error> {
    let mut resource = attributes.clone();
    resource.insert("schemas".into(), json!(schemas(attributes)));
    resource.insert("id".into(), json!("-"));
    let user: User<String> = serde_json::from_value(Value::Object(resource)).map_err(|error| {
        Error::InvalidValue(format!(
            "The user doesn't fit RFC 7643's User schema: {error}"
        ))
    })?;
    user.validate_as(Context::Response)
        .map_err(|error| Error::InvalidValue(format!("The user's {error}")))
}

/// The `userName`, which [`validate`] has checked is there.
pub(crate) fn user_name(attributes: &Map<String, Value>) -> String {
    text(attributes, "userName").unwrap_or_default()
}

/// A text attribute, by its name.
pub(crate) fn text(attributes: &Map<String, Value>, name: &str) -> Option<String> {
    attributes
        .get(name)
        .and_then(Value::as_str)
        .map(str::to_owned)
}

/// Whether the user is active: RFC 7643 has no default, and every identity provider means
/// "active" when it leaves the attribute out.
pub(crate) fn active(attributes: &Map<String, Value>) -> bool {
    attributes
        .get("active")
        .and_then(Value::as_bool)
        .unwrap_or(true)
}

/// The text the `emails` filters search: each address as `|type:address|`, in lower case.
pub(crate) fn emails_index(attributes: &Map<String, Value>) -> String {
    let mut index = String::from("|");
    for email in attributes
        .get("emails")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(address) = email.get("value").and_then(Value::as_str) else {
            continue;
        };
        let kind = email
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default();
        index.push_str(&format!(
            "{}:{}|",
            kind.to_lowercase(),
            address.to_lowercase()
        ));
    }
    index
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attributes(value: Value) -> Map<String, Value> {
        from_body(Kind::User, value).unwrap()
    }

    #[test]
    fn a_body_keeps_what_the_client_may_set_with_booleans_as_booleans() {
        let user = attributes(json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "id": "ignored",
            "UserName": "bjensen",
            "password": "secret",
            "active": "False",
            "emails": [{ "value": "B@Example.com", "type": "Work", "primary": "True" }],
            "groups": [],
        }));
        assert_eq!(
            Value::Object(user.clone()),
            json!({ "userName": "bjensen", "active": false, "emails": [{ "value": "B@Example.com", "type": "Work", "primary": true }] })
        );
        assert_eq!(emails_index(&user), "|work:b@example.com|");
        assert!(!active(&user));
    }

    #[test]
    fn validation_names_the_attribute_at_fault() {
        let error = validate(&attributes(json!({ "userName": "" }))).unwrap_err();
        assert!(error.to_string().contains("userName"), "{error}");

        let two_primaries = attributes(json!({
            "userName": "b",
            "emails": [{ "value": "a@x.com", "primary": true }, { "value": "b@x.com", "primary": true }],
        }));
        assert!(
            validate(&two_primaries)
                .unwrap_err()
                .to_string()
                .contains("emails")
        );

        let enterprise = attributes(json!({
            "userName": "b",
            "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": { "department": "Tours" },
        }));
        validate(&enterprise).unwrap();
        assert_eq!(schemas(&enterprise).len(), 2);
    }
}
