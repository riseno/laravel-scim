//! The SCIM side: the User and Group resources as JSON, PATCH, filters onto the database, list
//! queries, and the discovery documents. scim_v2 supplies the grammar and the validation.

pub(crate) mod discovery;
pub(crate) mod filter;
pub(crate) mod group;
pub(crate) mod list;
pub(crate) mod patch;
pub(crate) mod user;

use scim_v2::schema_urns;
use serde_json::{Map, Value};

/// Which resource a request is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    User,
    Group,
}

/// The core attributes, spelled as RFC 7643 spells them, so a value sent as `UserName` is kept as
/// `userName`.
const USER_ATTRIBUTES: [&str; 25] = [
    "id",
    "externalId",
    "meta",
    "schemas",
    "userName",
    "name",
    "displayName",
    "nickName",
    "profileUrl",
    "title",
    "userType",
    "preferredLanguage",
    "locale",
    "timezone",
    "active",
    "password",
    "emails",
    "phoneNumbers",
    "ims",
    "photos",
    "addresses",
    "groups",
    "entitlements",
    "roles",
    "x509Certificates",
];

const GROUP_ATTRIBUTES: [&str; 6] = [
    "id",
    "externalId",
    "meta",
    "schemas",
    "displayName",
    "members",
];

impl Kind {
    /// The resource's core schema URN.
    pub(crate) const fn core(self) -> &'static str {
        match self {
            Self::User => schema_urns::USER,
            Self::Group => schema_urns::GROUP,
        }
    }

    /// The resource type's name, as `meta.resourceType` gives it.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::User => "User",
            Self::Group => "Group",
        }
    }

    /// `name` as the core schema spells it, if it's one of its attributes.
    pub(crate) fn canonical(self, name: &str) -> Option<&'static str> {
        let attributes: &[&'static str] = match self {
            Self::User => &USER_ATTRIBUTES,
            Self::Group => &GROUP_ATTRIBUTES,
        };
        attributes
            .iter()
            .copied()
            .find(|known| known.eq_ignore_ascii_case(name))
    }

    /// Whether the server ignores what a client sends for `name`: the read-only attributes, which
    /// RFC 7644 §3.5.1 says to ignore, a user's `groups`, which come from the groups, and their
    /// `password`, which the server never keeps.
    pub(crate) fn ignored(self, name: &str) -> bool {
        let ignored: &[&str] = match self {
            Self::User => &["id", "meta", "schemas", "groups", "password"],
            Self::Group => &["id", "meta", "schemas"],
        };
        ignored.iter().any(|known| known.eq_ignore_ascii_case(name))
    }
}

/// The entry of `object` named `name`, compared without case, as RFC 7643 §2.1 compares
/// attribute names.
pub(crate) fn field<'a>(
    object: &'a Map<String, Value>,
    name: &str,
) -> Option<(&'a String, &'a Value)> {
    object
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
}

/// An `ETag` as the resource's `meta.version` and headers give it.
pub(crate) fn etag(version: i64) -> String {
    format!("W/\"{version}\"")
}

/// Whether an `If-Match` or `If-None-Match` header names the version: `*`, or one of its
/// comma-separated tags, weak or strong.
pub(crate) fn etag_matches(header: &str, version: i64) -> bool {
    let tag = format!("\"{version}\"");
    header
        .split(',')
        .map(str::trim)
        .any(|candidate| candidate == "*" || candidate.trim_start_matches("W/") == tag)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn etags_match_weak_strong_and_any() {
        assert_eq!(etag(3), "W/\"3\"");
        assert!(etag_matches("W/\"3\"", 3));
        assert!(etag_matches("\"3\"", 3));
        assert!(etag_matches("W/\"1\", W/\"3\"", 3));
        assert!(etag_matches("*", 3));
        assert!(!etag_matches("W/\"2\"", 3));
    }
}
