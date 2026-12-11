//! RFC 7644 §3.4.2's query parameters: `filter`, `startIndex` and `count`, `sortBy` and
//! `sortOrder`, and §3.9's `attributes` and `excludedAttributes`, which `GET` of one resource
//! takes too.

use scim_v2::filter::Filter;
use serde_json::{Map, Value};

use crate::Error;
use crate::schema::{Kind, field};

/// The query of a list request.
pub(crate) struct ListQuery {
    pub(crate) filter: Option<Filter>,
    /// 1-based, as RFC 7644 §3.4.2.4 counts.
    pub(crate) start_index: u64,
    pub(crate) count: u64,
    /// The column to sort by, and whether descending.
    pub(crate) sort: Option<(&'static str, bool)>,
    pub(crate) projection: Projection,
}

/// Which attributes a response returns.
pub(crate) enum Projection {
    All,
    Only(Vec<String>),
    Except(Vec<String>),
}

/// The query parameters, by name without case, decoded.
fn parameters(query: Option<&str>) -> Vec<(String, String)> {
    url::form_urlencoded::parse(query.unwrap_or_default().as_bytes())
        .map(|(name, value)| (name.to_ascii_lowercase(), value.into_owned()))
        .collect()
}

fn parameter<'a>(parameters: &'a [(String, String)], name: &str) -> Option<&'a str> {
    parameters
        .iter()
        .find(|(known, value)| known == name && !value.trim().is_empty())
        .map(|(_, value)| value.as_str())
}

/// The `attributes` or `excludedAttributes` of a request, for one resource or a list.
pub(crate) fn projection(query: Option<&str>) -> Projection {
    let parameters = parameters(query);
    let names = |value: &str| {
        value
            .split(',')
            .map(|name| name.trim().to_owned())
            .filter(|name| !name.is_empty())
            .collect()
    };
    match (
        parameter(&parameters, "attributes"),
        parameter(&parameters, "excludedattributes"),
    ) {
        (Some(only), _) => Projection::Only(names(only)),
        (None, Some(except)) => Projection::Except(names(except)),
        (None, None) => Projection::All,
    }
}

impl ListQuery {
    /// The query of a list request. A `startIndex` below 1 counts as 1 and a `count` past
    /// `max_results` as `max_results`, as §3.4.2.4 lets a server do.
    pub(crate) fn parse(kind: Kind, query: Option<&str>, max_results: u32) -> Result<Self, Error> {
        let parameters = parameters(query);
        let number = |name: &str| {
            parameter(&parameters, name).and_then(|value| value.trim().parse::<i64>().ok())
        };
        let filter = parameter(&parameters, "filter")
            .map(crate::schema::filter::parse)
            .transpose()?;
        let sort = match parameter(&parameters, "sortby") {
            None => None,
            Some(attribute) => {
                let descending = parameter(&parameters, "sortorder")
                    .is_some_and(|order| order.eq_ignore_ascii_case("descending"));
                Some((sort_column(kind, attribute)?, descending))
            }
        };
        Ok(Self {
            filter,
            start_index: number("startindex").map_or(1, |start| start.max(1).cast_unsigned()),
            count: number("count").map_or(u64::from(max_results), |count| {
                count.clamp(0, i64::from(max_results)).cast_unsigned()
            }),
            sort,
            projection: projection(query),
        })
    }
}

fn sort_column(kind: Kind, attribute: &str) -> Result<&'static str, Error> {
    let name = attribute
        .strip_prefix(kind.core())
        .and_then(|name| name.strip_prefix(':'))
        .unwrap_or(attribute)
        .to_ascii_lowercase();
    match (kind, name.as_str()) {
        (_, "id") => Ok("id"),
        (Kind::User, "username") => Ok("user_name_key"),
        (Kind::Group, "displayname") => Ok("display_name_key"),
        (_, "externalid") => Ok("external_id"),
        (_, "meta.created") => Ok("created_at"),
        (_, "meta.lastmodified") => Ok("updated_at"),
        _ => Err(Error::InvalidValue(format!(
            "{}s can't be sorted by `{attribute}`: sort by id, {}, externalId, meta.created or meta.lastModified",
            kind.name(),
            if kind == Kind::User {
                "userName"
            } else {
                "displayName"
            },
        ))),
    }
}

/// Whether a response with this projection returns the attribute `name`, as `members`, so the
/// server can skip reading what it won't return.
pub(crate) fn returns(projection: &Projection, name: &str) -> bool {
    let named = |names: &[String]| {
        names.iter().any(|known| {
            known
                .split('.')
                .next()
                .is_some_and(|top| top.eq_ignore_ascii_case(name))
        })
    };
    match projection {
        Projection::All => true,
        Projection::Only(names) => named(names),
        Projection::Except(names) => !names.iter().any(|known| known.eq_ignore_ascii_case(name)),
    }
}

/// The resource with only the attributes the projection returns; `id` and `schemas` always are.
pub(crate) fn project(kind: Kind, resource: Value, projection: &Projection) -> Value {
    let Value::Object(mut resource) = resource else {
        return resource;
    };
    match projection {
        Projection::All => {}
        Projection::Only(names) => {
            let mut kept = Map::new();
            for always in ["schemas", "id"] {
                if let Some(value) = resource.get(always) {
                    kept.insert(always.to_owned(), value.clone());
                }
            }
            for name in names {
                copy(kind, &resource, &mut kept, name);
            }
            resource = kept;
        }
        Projection::Except(names) => {
            for name in names {
                remove(kind, &mut resource, name);
            }
        }
    }
    Value::Object(resource)
}

/// A path's object key in the resource, its attribute and its sub-attribute: an extension's path
/// is `urn:..:User:department`.
fn parts(kind: Kind, path: &str) -> (Option<&str>, &str, Option<&str>) {
    let (container, rest) = match path.rsplit_once(':') {
        Some((uri, rest)) if path.starts_with("urn:") => (
            Some(uri).filter(|uri| !uri.eq_ignore_ascii_case(kind.core())),
            rest,
        ),
        _ => (None, path),
    };
    match rest.split_once('.') {
        Some((name, sub)) => (container, name, Some(sub)),
        None => (container, rest, None),
    }
}

fn copy(kind: Kind, from: &Map<String, Value>, to: &mut Map<String, Value>, path: &str) {
    let (container, name, sub) = parts(kind, path);
    let (source, target) = match container {
        None => (Some(from), to),
        Some(uri) => {
            let Some((key, Value::Object(source))) = field(from, uri) else {
                return;
            };
            let target = to
                .entry(key.clone())
                .or_insert_with(|| Value::Object(Map::new()))
                .as_object_mut()
                .expect("an object");
            (Some(source), target)
        }
    };
    let Some((key, value)) = source.and_then(|source| field(source, name)) else {
        return;
    };
    let picked = match (sub, value) {
        (None, value) => value.clone(),
        (Some(sub), Value::Object(object)) => {
            let Some((sub_key, value)) = field(object, sub) else {
                return;
            };
            let mut existing = target
                .get(key)
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            existing.insert(sub_key.clone(), value.clone());
            Value::Object(existing)
        }
        (Some(sub), Value::Array(items)) => Value::Array(
            items
                .iter()
                .filter_map(|item| {
                    field(item.as_object()?, sub)
                        .map(|(k, v)| Value::Object(Map::from_iter([(k.clone(), v.clone())])))
                })
                .collect(),
        ),
        (Some(_), _) => return,
    };
    target.insert(key.clone(), picked);
}

fn remove(kind: Kind, resource: &mut Map<String, Value>, path: &str) {
    let (container, name, sub) = parts(kind, path);
    if container.is_none()
        && ["id", "schemas"]
            .iter()
            .any(|always| always.eq_ignore_ascii_case(name))
    {
        return;
    }
    let target = match container {
        None => resource,
        Some(uri) => {
            let Some(key) = field(resource, uri).map(|(key, _)| key.clone()) else {
                return;
            };
            let Some(Value::Object(target)) = resource.get_mut(&key) else {
                return;
            };
            target
        }
    };
    let Some(key) = field(target, name).map(|(key, _)| key.clone()) else {
        return;
    };
    match (sub, target.get_mut(&key)) {
        (None, _) => {
            target.remove(&key);
        }
        (Some(sub), Some(Value::Object(object))) => {
            object.retain(|known, _| !known.eq_ignore_ascii_case(sub));
        }
        (Some(sub), Some(Value::Array(items))) => {
            for item in items.iter_mut().filter_map(Value::as_object_mut) {
                item.retain(|known, _| !known.eq_ignore_ascii_case(sub));
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_query_is_read_without_case_and_kept_in_range() {
        let query = ListQuery::parse(
            Kind::User,
            Some("filter=userName%20eq%20%22bjensen%22&StartIndex=0&count=5000&sortBy=meta.lastModified&sortOrder=descending"),
            200,
        )
        .unwrap();
        assert!(query.filter.is_some());
        assert_eq!((query.start_index, query.count), (1, 200));
        assert_eq!(query.sort, Some(("updated_at", true)));
        assert!(ListQuery::parse(Kind::User, Some("sortBy=title"), 200).is_err());
        assert_eq!(
            ListQuery::parse(Kind::User, Some("filter=userName+garbage"), 200)
                .err()
                .unwrap()
                .scim_type(),
            Some("invalidFilter")
        );
    }

    #[test]
    fn attributes_pick_and_exclude() {
        let enterprise = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
        let resource = json!({
            "schemas": ["s"], "id": "1", "userName": "b", "name": { "givenName": "B", "familyName": "J" },
            "emails": [{ "value": "b@x.com", "type": "work" }],
            enterprise: { "department": "Tours", "costCenter": "4130" },
        });
        let only = Projection::Only(vec![
            "userName".into(),
            "name.givenName".into(),
            "emails.value".into(),
            format!("{enterprise}:department"),
        ]);
        assert_eq!(
            project(Kind::User, resource.clone(), &only),
            json!({
                "schemas": ["s"], "id": "1", "userName": "b", "name": { "givenName": "B" },
                "emails": [{ "value": "b@x.com" }], enterprise: { "department": "Tours" },
            })
        );
        let except = Projection::Except(vec![
            "emails".into(),
            "id".into(),
            format!("{enterprise}:costCenter"),
        ]);
        let projected = project(Kind::User, resource, &except);
        assert!(projected.get("emails").is_none() && projected.get("id").is_some());
        assert_eq!(projected[enterprise], json!({ "department": "Tours" }));

        assert!(!returns(
            &Projection::Except(vec!["members".into()]),
            "members"
        ));
        assert!(!returns(
            &Projection::Only(vec!["displayName".into()]),
            "members"
        ));
        assert!(returns(&Projection::All, "members"));
    }
}
