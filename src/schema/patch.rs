//! RFC 7644 §3.5.2 PATCH, applied to a resource's attributes as JSON. Users and groups share it: a
//! group is patched as `{"displayName", "externalId", "members"}`, then compared with what it was.
//!
//! scim_v2 parses the operations and their paths; this applies them, with the shapes identity
//! providers send: Entra ID's `"Replace"` and `"Remove"`, its `members` removal with a `value`
//! list, its path-less `replace` whose keys are paths (`"name.givenName"`, an extension's
//! `"urn:..:User:employeeNumber"`), and Okta's path-less `replace` that repeats the `id`.

use std::collections::HashSet;

use scim_v2::filter::{AttrExp, CompValue, CompareOp, PatchPath, ValFilter};
use scim_v2::models::others::{OperationTarget, PatchOp, PatchOperation};
use scim_v2::schema_urns;
use serde_json::{Map, Value};

use crate::Error;
use crate::schema::{Kind, field};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Op {
    Add,
    Replace,
    Remove,
}

/// Applies every operation of `patch` to `attributes`, in order. Read-only attributes (`id`,
/// `meta`, `schemas`, a user's `groups`) and `password`, which is never kept, are skipped, as RFC
/// 7644 §3.5.1 says to ignore them.
pub(crate) fn apply(
    kind: Kind,
    attributes: &mut Map<String, Value>,
    patch: &PatchOp,
) -> Result<(), Error> {
    for operation in &patch.operations {
        match operation {
            PatchOperation::Add(target) => apply_target(kind, attributes, Op::Add, target)?,
            PatchOperation::Replace(target) => apply_target(kind, attributes, Op::Replace, target)?,
            PatchOperation::Remove { path, value } => {
                at_path(kind, attributes, Op::Remove, path, value.clone())?;
            }
        }
    }
    Ok(())
}

fn apply_target(
    kind: Kind,
    attributes: &mut Map<String, Value>,
    op: Op,
    target: &OperationTarget,
) -> Result<(), Error> {
    match target {
        OperationTarget::WithPath { path, value } => {
            at_path(kind, attributes, op, path, value.clone())
        }
        OperationTarget::WithoutPath { value } => without_path(kind, attributes, op, value),
    }
}

/// A path-less add or replace, whose value's keys are attribute paths, or schema URNs holding
/// their schema's attributes.
fn without_path(
    kind: Kind,
    attributes: &mut Map<String, Value>,
    op: Op,
    value: &Map<String, Value>,
) -> Result<(), Error> {
    for (key, value) in value {
        match (schema_container(kind, key), value) {
            (Some(None), Value::Object(inner)) => without_path(kind, attributes, op, inner)?,
            (Some(Some(urn)), Value::Object(inner)) => {
                let container = container(kind, attributes, Some(urn), true).expect("made");
                for (name, value) in inner {
                    whole(
                        container,
                        op,
                        &key_for(container, name, None),
                        Some(value.clone()),
                    )?;
                }
            }
            (Some(_), _) => {
                return Err(Error::InvalidValue(format!(
                    "`{key}` must be an object of its schema's attributes"
                )));
            }
            (None, value) => {
                let path: PatchPath = key.parse().map_err(|error| {
                    Error::InvalidPath(format!("`{key}` isn't an attribute path: {error}"))
                })?;
                at_path(kind, attributes, op, &path, Some(value.clone()))?;
            }
        }
    }
    Ok(())
}

/// A path-less value's key that is a schema URN, whose value holds that schema's attributes:
/// `Some(None)` for the core schema, `Some(Some(urn))` for an extension.
fn schema_container(kind: Kind, key: &str) -> Option<Option<&str>> {
    if key.eq_ignore_ascii_case(kind.core()) {
        return Some(None);
    }
    let (_, last) = key.rsplit_once(':')?;
    (key.starts_with("urn:") && last == kind.name()).then_some(Some(key))
}

/// The object a path's attribute lives in: the resource for the core schema, else the
/// extension's object, made when `create` (an add or replace) and missing.
fn container<'a>(
    kind: Kind,
    attributes: &'a mut Map<String, Value>,
    uri: Option<&str>,
    create: bool,
) -> Option<&'a mut Map<String, Value>> {
    let Some(uri) = uri.filter(|uri| !uri.eq_ignore_ascii_case(kind.core())) else {
        return Some(attributes);
    };
    let key = key_for(attributes, uri, None);
    if create && !attributes.get(&key).is_some_and(Value::is_object) {
        attributes.insert(key.clone(), Value::Object(Map::new()));
    }
    attributes.get_mut(&key).and_then(Value::as_object_mut)
}

/// The key `name` has in `object`, compared without case as RFC 7643 §2.1 says; a new one is
/// spelled as `canonical` spells it, else as given.
fn key_for(object: &Map<String, Value>, name: &str, canonical: Option<&str>) -> String {
    field(object, name).map_or_else(
        || canonical.unwrap_or(name).to_owned(),
        |(key, _)| key.clone(),
    )
}

fn at_path(
    kind: Kind,
    attributes: &mut Map<String, Value>,
    op: Op,
    path: &PatchPath,
    value: Option<Value>,
) -> Result<(), Error> {
    let attr = match path {
        PatchPath::Attr(attr) => attr,
        PatchPath::Value(value_path) => &value_path.attr,
    };
    // Entra ID's tutorial patches the enterprise manager as `manager`, which the core schema
    // doesn't have.
    let uri = attr.uri.as_deref().or_else(|| {
        (kind == Kind::User && attr.name.eq_ignore_ascii_case("manager"))
            .then_some(schema_urns::ENTERPRISE_USER)
    });
    let core = uri.is_none_or(|uri| uri.eq_ignore_ascii_case(kind.core()));
    if core && kind.ignored(&attr.name) {
        return Ok(());
    }
    // A replace with `null` clears, as RFC 7644 §3.5.1 lets a client say.
    let (op, value) = match (op, value) {
        (Op::Replace, None | Some(Value::Null)) => (Op::Remove, None),
        (Op::Add, None | Some(Value::Null)) => {
            return Err(Error::InvalidValue(format!(
                "The add of `{path}` needs a value"
            )));
        }
        other => other,
    };
    let Some(container) = container(kind, attributes, uri, op != Op::Remove) else {
        return Ok(());
    };
    let name = key_for(
        container,
        &attr.name,
        if core {
            kind.canonical(&attr.name)
        } else {
            None
        },
    );
    match path {
        PatchPath::Attr(attr) => match &attr.sub_attr {
            None => whole(container, op, &name, value),
            Some(sub) => sub_attribute(container, op, &name, sub, value),
        },
        PatchPath::Value(value_path) => filtered(
            container,
            op,
            &name,
            &value_path.filter,
            value_path.sub_attr.as_deref(),
            value,
        ),
    }
}

/// An operation on a whole attribute: a multi-valued one gains values on `add`, a complex one
/// keeps the sub-attributes the value doesn't name (§3.5.2.1, §3.5.2.3).
fn whole(
    container: &mut Map<String, Value>,
    op: Op,
    name: &str,
    value: Option<Value>,
) -> Result<(), Error> {
    if op == Op::Remove {
        // Entra ID removes members by listing them, as `"path": "members", "value": [..]`.
        match (container.get_mut(name), value) {
            (Some(Value::Array(items)), Some(Value::Array(remove))) => {
                let gone: HashSet<String> = remove.iter().filter_map(reference).collect();
                items.retain(|item| match reference(item) {
                    Some(key) => !gone.contains(&key),
                    None => !remove.contains(item),
                });
                if items.is_empty() {
                    container.remove(name);
                }
            }
            _ => {
                container.remove(name);
            }
        }
        return Ok(());
    }
    let Some(value) = value else { return Ok(()) };
    match (container.get_mut(name), value) {
        (Some(Value::Object(existing)), Value::Object(new)) => existing.extend(new),
        (Some(Value::Array(existing)), new) if op == Op::Add => {
            let mut known: HashSet<String> = existing.iter().filter_map(reference).collect();
            for item in into_items(new) {
                let duplicate = match reference(&item) {
                    Some(key) => !known.insert(key),
                    None => existing.contains(&item),
                };
                if !duplicate {
                    existing.push(item);
                }
            }
        }
        (Some(Value::Array(existing)), new) => *existing = into_items(new),
        (_, new) => {
            container.insert(name.to_owned(), new);
        }
    }
    Ok(())
}

fn into_items(value: Value) -> Vec<Value> {
    match value {
        Value::Array(items) => items,
        item => vec![item],
    }
}

/// What makes a value of a multi-valued attribute the same one as another, when it's a reference
/// such as a group's member: its `value`, without case. Values without one are the same when
/// they're equal.
fn reference(item: &Value) -> Option<String> {
    item.get("value")
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase)
}

fn sub_attribute(
    container: &mut Map<String, Value>,
    op: Op,
    name: &str,
    sub: &str,
    value: Option<Value>,
) -> Result<(), Error> {
    match container.get_mut(name) {
        Some(Value::Array(_)) => Err(Error::InvalidPath(format!(
            "`{name}.{sub}` names a multi-valued attribute: select its values with a filter, as `{name}[type eq \"work\"].{sub}`"
        ))),
        Some(Value::Object(object)) => {
            let key = key_for(object, sub, None);
            match value.filter(|_| op != Op::Remove) {
                Some(value) => object.insert(key, value),
                None => object.remove(&key),
            };
            Ok(())
        }
        _ => {
            if let Some(value) = value.filter(|_| op != Op::Remove) {
                container.insert(
                    name.to_owned(),
                    Value::Object(Map::from_iter([(sub.to_owned(), value)])),
                );
            }
            Ok(())
        }
    }
}

/// An operation on the values of a multi-valued attribute that a filter selects, as
/// `emails[type eq "work"].value` or `members[value eq "2819c223-.."]`. An add or replace that
/// selects nothing adds the value the filter describes, as identity providers expect of
/// `emails[type eq "work"].value` on a user without a work email.
fn filtered(
    container: &mut Map<String, Value>,
    op: Op,
    name: &str,
    filter: &ValFilter,
    sub: Option<&str>,
    value: Option<Value>,
) -> Result<(), Error> {
    let items = match container.get_mut(name) {
        Some(Value::Array(items)) => items,
        Some(_) => {
            return Err(Error::InvalidPath(format!(
                "`{name}` isn't multi-valued, so it takes no filter"
            )));
        }
        None if op == Op::Remove => return Ok(()),
        None => {
            container.insert(name.to_owned(), Value::Array(Vec::new()));
            container
                .get_mut(name)
                .and_then(Value::as_array_mut)
                .expect("inserted")
        }
    };
    let selected: Vec<usize> = (0..items.len())
        .filter(|i| matches(filter, &items[*i]))
        .collect();
    let Some(value) = value.filter(|_| op != Op::Remove) else {
        match sub {
            Some(sub) => {
                for i in selected {
                    if let Some(object) = items[i].as_object_mut() {
                        let key = key_for(object, sub, None);
                        object.remove(&key);
                    }
                }
            }
            None => {
                for i in selected.into_iter().rev() {
                    items.remove(i);
                }
            }
        }
        if items.is_empty() {
            container.remove(name);
        }
        return Ok(());
    };
    if selected.is_empty() {
        let Some(mut item) = described_by(filter) else {
            return Err(Error::NoTarget(format!(
                "`{name}[{filter}]` selects no value to change, and the filter doesn't describe one to add"
            )));
        };
        set_in(&mut item, sub, value, Op::Add)?;
        items.push(Value::Object(item));
        return Ok(());
    }
    for i in selected {
        let Value::Object(item) = &mut items[i] else {
            continue;
        };
        set_in(item, sub, value.clone(), op)?;
    }
    Ok(())
}

fn set_in(
    item: &mut Map<String, Value>,
    sub: Option<&str>,
    value: Value,
    op: Op,
) -> Result<(), Error> {
    match (sub, value) {
        (Some(sub), value) => {
            let key = key_for(item, sub, None);
            item.insert(key, value);
        }
        (None, Value::Object(value)) if op == Op::Replace => *item = value,
        (None, Value::Object(value)) => item.extend(value),
        (None, _) => {
            return Err(Error::InvalidValue(
                "A filtered path without a sub-attribute takes an object of sub-attributes as its value".into(),
            ));
        }
    }
    Ok(())
}

/// The value a filter of equalities describes, as `{"type": "work"}` for `type eq "work"`.
fn described_by(filter: &ValFilter) -> Option<Map<String, Value>> {
    match filter {
        ValFilter::Attr(AttrExp::Comparison(path, CompareOp::Eq, value))
            if path.sub_attr.is_none() =>
        {
            let value = match value {
                CompValue::Str(text) => Value::String(text.clone()),
                CompValue::True => Value::Bool(true),
                CompValue::False => Value::Bool(false),
                CompValue::Number(number) => Value::Number(number.clone()),
                CompValue::Null => return None,
            };
            Some(Map::from_iter([(path.name.clone(), value)]))
        }
        ValFilter::And(operands) => operands.iter().try_fold(Map::new(), |mut item, operand| {
            item.extend(described_by(operand)?);
            Some(item)
        }),
        _ => None,
    }
}

/// Whether a value of a multi-valued attribute, such as one email, matches a filter on its
/// sub-attributes. Text compares without case: types, addresses and member ids alike.
fn matches(filter: &ValFilter, item: &Value) -> bool {
    match filter {
        ValFilter::Attr(AttrExp::Present(path)) => {
            get(item, &path.name).is_some_and(|value| !value.is_null())
        }
        ValFilter::Attr(AttrExp::Comparison(path, op, expected)) => {
            compare(get(item, &path.name), op, expected)
        }
        ValFilter::Not(inner) => !matches(inner, item),
        ValFilter::And(operands) => operands.iter().all(|operand| matches(operand, item)),
        ValFilter::Or(operands) => operands.iter().any(|operand| matches(operand, item)),
    }
}

fn get<'a>(item: &'a Value, name: &str) -> Option<&'a Value> {
    field(item.as_object()?, name).map(|(_, value)| value)
}

fn compare(actual: Option<&Value>, op: &CompareOp, expected: &CompValue) -> bool {
    use std::cmp::Ordering;

    let ordering = match (actual, expected) {
        (None | Some(Value::Null), CompValue::Null) => Some(Ordering::Equal),
        (Some(Value::String(actual)), CompValue::Str(expected)) => {
            let (actual, expected) = (actual.to_lowercase(), expected.to_lowercase());
            match op {
                CompareOp::Co => return actual.contains(&expected),
                CompareOp::Sw => return actual.starts_with(&expected),
                CompareOp::Ew => return actual.ends_with(&expected),
                _ => Some(actual.cmp(&expected)),
            }
        }
        (Some(actual), CompValue::True | CompValue::False) => {
            boolean(actual).map(|actual| actual.cmp(&matches!(expected, CompValue::True)))
        }
        (Some(Value::Number(actual)), CompValue::Number(expected)) => actual
            .as_f64()
            .zip(expected.as_f64())
            .and_then(|(a, b)| a.partial_cmp(&b)),
        _ => None,
    };
    match (op, ordering) {
        (CompareOp::Ne, ordering) => ordering != Some(Ordering::Equal),
        (_, None) => false,
        (CompareOp::Eq, Some(ordering)) => ordering == Ordering::Equal,
        (CompareOp::Gt, Some(ordering)) => ordering == Ordering::Greater,
        (CompareOp::Ge, Some(ordering)) => ordering != Ordering::Less,
        (CompareOp::Lt, Some(ordering)) => ordering == Ordering::Less,
        (CompareOp::Le, Some(ordering)) => ordering != Ordering::Greater,
        (CompareOp::Co | CompareOp::Sw | CompareOp::Ew, _) => false,
    }
}

/// A boolean, or the `"True"` and `"False"` Entra ID sends for one.
pub(crate) fn boolean(value: &Value) -> Option<bool> {
    match value {
        Value::Bool(value) => Some(*value),
        Value::String(text) if text.eq_ignore_ascii_case("true") => Some(true),
        Value::String(text) if text.eq_ignore_ascii_case("false") => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn patched(kind: Kind, attributes: Value, patch: Value) -> Result<Value, Error> {
        let Value::Object(mut attributes) = attributes else {
            unreachable!()
        };
        let patch: PatchOp = serde_json::from_value(patch).expect("a PatchOp");
        apply(kind, &mut attributes, &patch)?;
        Ok(Value::Object(attributes))
    }

    fn ops(operations: Value) -> Value {
        json!({ "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": operations })
    }

    #[test]
    fn a_filtered_path_changes_the_value_it_selects_or_adds_it() {
        let user = json!({ "userName": "bjensen", "emails": [{ "type": "home", "value": "b@home.example" }] });
        let changed = patched(
            Kind::User,
            user,
            ops(json!([{ "op": "Replace", "path": "emails[type eq \"work\"].value", "value": "b@example.com" }])),
        )
        .unwrap();
        assert_eq!(
            changed["emails"][1],
            json!({ "type": "work", "value": "b@example.com" })
        );

        let again = patched(
            Kind::User,
            changed,
            ops(json!([{ "op": "replace", "path": "emails[type eq \"work\"].value", "value": "new@example.com" }])),
        )
        .unwrap();
        assert_eq!(again["emails"].as_array().unwrap().len(), 2);
        assert_eq!(again["emails"][1]["value"], "new@example.com");
    }

    #[test]
    fn a_path_less_replace_takes_paths_and_extensions_as_keys() {
        let enterprise = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
        let changed = patched(
            Kind::User,
            json!({ "userName": "bjensen", "name": { "givenName": "Barbara", "familyName": "Jensen" } }),
            ops(json!([{ "op": "replace", "value": {
                "displayName": "Bjfe",
                "name.givenName": "Kkom",
                format!("{enterprise}:employeeNumber"): "Aklq",
                "id": "ignored",
                "password": "never kept",
            } }])),
        )
        .unwrap();
        assert_eq!(
            changed["name"],
            json!({ "givenName": "Kkom", "familyName": "Jensen" })
        );
        assert_eq!(changed[enterprise]["employeeNumber"], "Aklq");
        assert_eq!(changed["displayName"], "Bjfe");
        assert!(changed.get("id").is_none() && changed.get("password").is_none());
    }

    #[test]
    fn members_are_added_once_and_removed_by_filter_or_by_list() {
        let group = json!({ "displayName": "Admins", "members": [{ "value": "a" }] });
        let added = patched(
            Kind::Group,
            group,
            ops(json!([{ "op": "add", "path": "members", "value": [{ "value": "a" }, { "value": "b", "display": "B" }] }])),
        )
        .unwrap();
        assert_eq!(added["members"].as_array().unwrap().len(), 2);

        let removed = patched(
            Kind::Group,
            added.clone(),
            ops(json!([{ "op": "remove", "path": "members[value eq \"b\"]" }])),
        )
        .unwrap();
        assert_eq!(removed["members"], json!([{ "value": "a" }]));

        let entra = patched(
            Kind::Group,
            added,
            ops(json!([{ "op": "Remove", "path": "members", "value": [{ "$ref": null, "value": "a" }] }])),
        )
        .unwrap();
        assert_eq!(entra["members"], json!([{ "value": "b", "display": "B" }]));

        let missing = patched(
            Kind::Group,
            entra.clone(),
            ops(json!([{ "op": "remove", "path": "members[value eq \"nobody\"]" }])),
        )
        .unwrap();
        assert_eq!(missing, entra);
    }

    #[test]
    fn a_replace_with_null_clears_and_read_only_attributes_are_ignored() {
        let changed = patched(
            Kind::User,
            json!({ "userName": "b", "title": "Tour Guide" }),
            ops(json!([
                { "op": "replace", "path": "title", "value": null },
                { "op": "replace", "path": "id", "value": "x" },
                { "op": "add", "path": "meta.version", "value": "x" },
            ])),
        )
        .unwrap();
        assert_eq!(changed, json!({ "userName": "b" }));
    }

    #[test]
    fn booleans_from_entra_compare_as_booleans() {
        assert_eq!(boolean(&json!("False")), Some(false));
        let filter: ValFilter = match "emails[primary eq true]"
            .parse::<scim_v2::filter::Filter>()
            .unwrap()
        {
            scim_v2::filter::Filter::ValuePath(path) => *path.filter,
            _ => unreachable!(),
        };
        assert!(matches(&filter, &json!({ "primary": "True" })));
        assert!(!matches(&filter, &json!({ "primary": false })));
    }
}
