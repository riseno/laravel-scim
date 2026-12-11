//! RFC 7644 §3.4.2.2 filters, as database conditions. scim_v2 parses the filter; this maps the
//! attributes identity providers filter on onto columns, so a filter is one indexed query, never
//! a scan in memory:
//!
//! - Users: `id`, `userName`, `externalId`, `emails` (`emails.value`, `emails[type eq "work"]
//!   .value`, `emails[type eq "work" and value eq ".."]`), `active`, `meta.created` and
//!   `meta.lastModified`.
//! - Groups: `id`, `displayName`, `externalId`, `members` (`members.value`, `members[value eq
//!   ".."]`), `meta.created` and `meta.lastModified`.
//!
//! `userName`, `displayName` and email addresses compare without case, as RFC 7643 makes them
//! `caseExact: false`; they're kept in lower case beside the value as sent.

use laravel::db::{self, Condition, col};
use laravel::str::Uuid;
use laravel::time::Timestamp;
use scim_v2::filter::{AttrExp, AttrPath, CompValue, CompareOp, Filter, ValFilter};

use crate::Error;
use crate::schema::Kind;

/// Parses a `filter` parameter. Entra ID finds users by `emails[type eq "work"].value eq ".."`,
/// which RFC 7644's grammar doesn't have, so a comparison after a value path's `]` is read into
/// it first: `emails[(type eq "work") and value eq ".."]`.
pub(crate) fn parse(filter: &str) -> Result<Filter, Error> {
    value_path_comparisons(filter).parse().map_err(|error| {
        Error::InvalidFilter(format!("The filter `{filter}` doesn't parse: {error}"))
    })
}

fn value_path_comparisons(filter: &str) -> String {
    let chars: Vec<char> = filter.chars().collect();
    let mut out = String::with_capacity(filter.len() + 8);
    let mut opens = Vec::new();
    let mut in_text = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if in_text {
            out.push(c);
            if c == '\\' && i + 1 < chars.len() {
                out.push(chars[i + 1]);
                i += 1;
            } else if c == '"' {
                in_text = false;
            }
        } else if c == ']'
            && let Some(open) = opens.pop()
            && let Some((end, comparison)) = comparison_after(&chars, i + 1)
        {
            let inner = out.split_off(open + 1);
            out.push_str(&format!("({inner}) and {comparison}]"));
            i = end;
            continue;
        } else {
            match c {
                '"' => in_text = true,
                '[' => opens.push(out.len()),
                _ => {}
            }
            out.push(c);
        }
        i += 1;
    }
    out
}

/// A `.sub op value` that starts at `start`: where it ends, and `sub op value`.
fn comparison_after(chars: &[char], start: usize) -> Option<(usize, String)> {
    if chars.get(start) != Some(&'.') {
        return None;
    }
    let take = |from: usize, test: &dyn Fn(char) -> bool| {
        let mut end = from;
        while end < chars.len() && test(chars[end]) {
            end += 1;
        }
        (chars[from..end].iter().collect::<String>(), end)
    };
    let (name, at) = take(start + 1, &|c| {
        c.is_ascii_alphanumeric() || c == '_' || c == '-'
    });
    let (space, at) = take(at, &|c| c == ' ');
    let (op, at) = take(at, &|c| c.is_ascii_alphabetic());
    if name.is_empty() || space.is_empty() {
        return None;
    }
    if op.eq_ignore_ascii_case("pr") {
        return Some((at, format!("{name} pr")));
    }
    let (space, at) = take(at, &|c| c == ' ');
    let known = ["eq", "ne", "co", "sw", "ew", "gt", "ge", "lt", "le"];
    if space.is_empty() || !known.iter().any(|known| op.eq_ignore_ascii_case(known)) {
        return None;
    }
    let mut end = at;
    if chars.get(at) == Some(&'"') {
        end += 1;
        while end < chars.len() && chars[end] != '"' {
            end += if chars[end] == '\\' { 2 } else { 1 };
        }
        end = (end + 1).min(chars.len());
    } else {
        end = take(at, &|c| !c.is_whitespace() && c != ')').1;
    }
    let value: String = chars[at..end].iter().collect();
    Some((end, format!("{name} {op} {value}")))
}

/// The condition a filter makes, within the organization `organization_id`.
pub(crate) fn condition(
    kind: Kind,
    organization_id: i64,
    filter: &Filter,
) -> Result<Condition, Error> {
    Ok(match filter {
        Filter::Attr(expression) => attribute(kind, organization_id, expression)?,
        Filter::ValuePath(value_path) => {
            match (kind, value_path.attr.name.to_ascii_lowercase().as_str()) {
                (Kind::User, "emails") if core(kind, &value_path.attr) => {
                    emails_matching(&value_path.filter)?
                }
                (Kind::Group, "members") if core(kind, &value_path.attr) => {
                    members_matching(organization_id, &value_path.filter)?
                }
                _ => return Err(unsupported(kind, &value_path.attr.to_string())),
            }
        }
        Filter::Not(inner) => !condition(kind, organization_id, inner)?,
        Filter::And(operands) => db::all(conditions(kind, organization_id, operands)?),
        Filter::Or(operands) => db::any(conditions(kind, organization_id, operands)?),
    })
}

fn conditions(
    kind: Kind,
    organization_id: i64,
    filters: &[Filter],
) -> Result<Vec<Condition>, Error> {
    filters
        .iter()
        .map(|filter| condition(kind, organization_id, filter))
        .collect()
}

/// Whether the path is in the resource's core schema, named with its URN or without.
fn core(kind: Kind, path: &AttrPath) -> bool {
    path.uri
        .as_deref()
        .is_none_or(|uri| uri.eq_ignore_ascii_case(kind.core()))
}

fn attribute(kind: Kind, organization_id: i64, expression: &AttrExp) -> Result<Condition, Error> {
    let (path, comparison) = match expression {
        AttrExp::Present(path) => (path, None),
        AttrExp::Comparison(path, op, value) => (path, Some((op, value))),
    };
    if !core(kind, path) {
        return Err(unsupported(kind, &path.to_string()));
    }
    let name = path.name.to_ascii_lowercase();
    let sub = path.sub_attr.as_deref().map(str::to_ascii_lowercase);
    match (kind, name.as_str(), sub.as_deref()) {
        (_, "id", None) => id(comparison),
        (Kind::User, "username", None) => text("user_name_key", comparison, true),
        (Kind::Group, "displayname", None) => text("display_name_key", comparison, true),
        (_, "externalid", None) => text("external_id", comparison, false),
        (Kind::User, "active", None) => active(comparison),
        (Kind::User, "emails", None | Some("value")) => match comparison {
            None => Ok(col("emails").ne("|")),
            Some((CompareOp::Eq, CompValue::Str(address))) => Ok(email(None, address)),
            Some(_) => Err(Error::InvalidFilter(
                "Emails are found by `eq` only, as `emails.value eq \"bjensen@example.com\"`"
                    .into(),
            )),
        },
        (Kind::Group, "members", None | Some("value")) => match comparison {
            None => Ok(has_members(organization_id, None)),
            Some((CompareOp::Eq, CompValue::Str(id))) => Ok(has_member(organization_id, id)),
            Some(_) => Err(Error::InvalidFilter(
                "Members are found by `eq` only, as `members eq \"2819c223-..\"`".into(),
            )),
        },
        (_, "meta", Some("created")) => time("created_at", comparison),
        (_, "meta", Some("lastmodified")) => time("updated_at", comparison),
        _ => Err(unsupported(kind, &path.to_string())),
    }
}

fn unsupported(kind: Kind, path: &str) -> Error {
    let attributes = match kind {
        Kind::User => "id, userName, externalId, emails, active, meta.created or meta.lastModified",
        Kind::Group => "id, displayName, externalId, members, meta.created or meta.lastModified",
    };
    Error::InvalidFilter(format!(
        "{}s can't be filtered by `{path}`: filter by {attributes}",
        kind.name()
    ))
}

fn always() -> Condition {
    db::all(Vec::<Condition>::new())
}

fn never() -> Condition {
    db::any(Vec::<Condition>::new())
}

fn id(comparison: Option<(&CompareOp, &CompValue)>) -> Result<Condition, Error> {
    match comparison {
        None => Ok(always()),
        Some((op @ (CompareOp::Eq | CompareOp::Ne), CompValue::Str(id))) => {
            let matching = Uuid::parse_str(id).map_or_else(|_| never(), |id| col("id").eq(id));
            Ok(if *op == CompareOp::Eq {
                matching
            } else {
                !matching
            })
        }
        Some(_) => Err(Error::InvalidFilter(
            "An id is compared with `eq` or `ne` only".into(),
        )),
    }
}

/// A text column: `key` columns hold the value in lower case, so the comparison ignores case.
fn text(
    column: &str,
    comparison: Option<(&CompareOp, &CompValue)>,
    key: bool,
) -> Result<Condition, Error> {
    let Some((op, value)) = comparison else {
        return Ok(col(column).is_not_null());
    };
    let CompValue::Str(value) = value else {
        return Err(Error::InvalidFilter(format!(
            "`{value}` isn't text, which this attribute is"
        )));
    };
    let value = if key {
        value.to_lowercase()
    } else {
        value.clone()
    };
    Ok(match op {
        CompareOp::Eq => col(column).eq(value),
        CompareOp::Ne => col(column).is_distinct_from(value),
        CompareOp::Co => col(column).contains(value),
        CompareOp::Sw => col(column).starts_with(value),
        CompareOp::Ew => col(column).ends_with(value),
        CompareOp::Gt => col(column).gt(value),
        CompareOp::Ge => col(column).ge(value),
        CompareOp::Lt => col(column).lt(value),
        CompareOp::Le => col(column).le(value),
    })
}

fn active(comparison: Option<(&CompareOp, &CompValue)>) -> Result<Condition, Error> {
    let value = match comparison {
        None => return Ok(always()),
        Some((_, CompValue::True)) => true,
        Some((_, CompValue::False)) => false,
        Some((_, CompValue::Str(text))) if text.eq_ignore_ascii_case("true") => true,
        Some((_, CompValue::Str(text))) if text.eq_ignore_ascii_case("false") => false,
        Some((_, value)) => {
            return Err(Error::InvalidFilter(format!(
                "`active` is true or false, not {value}"
            )));
        }
    };
    match comparison.map(|(op, _)| op) {
        Some(CompareOp::Eq) => Ok(col("active").eq(value)),
        Some(CompareOp::Ne) => Ok(col("active").ne(value)),
        _ => Err(Error::InvalidFilter(
            "`active` is compared with `eq` or `ne` only".into(),
        )),
    }
}

fn time(column: &str, comparison: Option<(&CompareOp, &CompValue)>) -> Result<Condition, Error> {
    let Some((op, value)) = comparison else {
        return Ok(always());
    };
    let at: Timestamp = match value {
        CompValue::Str(text) => text.parse().map_err(|_| {
            Error::InvalidFilter(format!(
                "`{text}` isn't a date and time, as \"2026-12-11T09:30:00Z\""
            ))
        })?,
        value => {
            return Err(Error::InvalidFilter(format!(
                "`{value}` isn't a date and time, as \"2026-12-11T09:30:00Z\""
            )));
        }
    };
    Ok(match op {
        CompareOp::Eq => col(column).eq(at),
        CompareOp::Ne => col(column).ne(at),
        CompareOp::Gt => col(column).gt(at),
        CompareOp::Ge => col(column).ge(at),
        CompareOp::Lt => col(column).lt(at),
        CompareOp::Le => col(column).le(at),
        CompareOp::Co | CompareOp::Sw | CompareOp::Ew => {
            return Err(Error::InvalidFilter(
                "Dates are compared with eq, ne, gt, ge, lt or le".into(),
            ));
        }
    })
}

/// A user with the address, of the type when one is given: the `emails` column holds each as
/// `|type:address|`.
fn email(kind: Option<&str>, address: &str) -> Condition {
    let address = address.to_lowercase();
    match kind {
        Some(kind) => col("emails").contains(format!("|{}:{address}|", kind.to_lowercase())),
        None => col("emails").contains(format!(":{address}|")),
    }
}

/// `emails[..]`: an address, a type, or both of one email.
fn emails_matching(filter: &ValFilter) -> Result<Condition, Error> {
    let mut kind = None;
    let mut address = None;
    let parts: &[ValFilter] = match filter {
        ValFilter::Or(operands) => {
            return Ok(db::any(
                operands
                    .iter()
                    .map(emails_matching)
                    .collect::<Result<Vec<_>, _>>()?,
            ));
        }
        ValFilter::And(operands) => operands,
        single => std::slice::from_ref(single),
    };
    for part in parts {
        match part {
            ValFilter::Attr(AttrExp::Comparison(path, CompareOp::Eq, CompValue::Str(value)))
                if path.name.eq_ignore_ascii_case("type") && kind.is_none() =>
            {
                kind = Some(value.as_str());
            }
            ValFilter::Attr(AttrExp::Comparison(path, CompareOp::Eq, CompValue::Str(value)))
                if path.name.eq_ignore_ascii_case("value") && address.is_none() =>
            {
                address = Some(value.as_str());
            }
            _ => {
                return Err(Error::InvalidFilter(format!(
                    "`emails[{filter}]` isn't supported: find an email by `type eq` and `value eq`, as emails[type eq \"work\" and value eq \"bjensen@example.com\"]"
                )));
            }
        }
    }
    Ok(match (kind, address) {
        (kind, Some(address)) => email(kind, address),
        (Some(kind), None) => col("emails").contains(format!("|{}:", kind.to_lowercase())),
        (None, None) => never(),
    })
}

/// `members[value eq ".."]`, alone or in an `or`.
fn members_matching(organization_id: i64, filter: &ValFilter) -> Result<Condition, Error> {
    match filter {
        ValFilter::Attr(AttrExp::Comparison(path, CompareOp::Eq, CompValue::Str(id)))
            if path.name.eq_ignore_ascii_case("value") =>
        {
            Ok(has_member(organization_id, id))
        }
        ValFilter::Or(operands) => Ok(db::any(
            operands
                .iter()
                .map(|operand| members_matching(organization_id, operand))
                .collect::<Result<Vec<_>, _>>()?,
        )),
        _ => Err(Error::InvalidFilter(format!(
            "`members[{filter}]` isn't supported: find a member by `value eq`, as members[value eq \"2819c223-..\"]"
        ))),
    }
}

fn has_member(organization_id: i64, id: &str) -> Condition {
    match Uuid::parse_str(id) {
        Ok(id) => has_members(organization_id, Some(id)),
        Err(_) => never(),
    }
}

/// Groups with a member, or with the member `id`.
fn has_members(organization_id: i64, id: Option<Uuid>) -> Condition {
    let members = db::table("scim_group_members")
        .select(["scim_group_id"])
        .filter(col("organization_id").eq(organization_id))
        .filter(id.map(|id| col("scim_user_id").eq(id)));
    col("id").is_in(members)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(filter: &str) -> Filter {
        parse(filter).expect("a filter")
    }

    #[test]
    fn a_comparison_after_a_value_path_is_read_into_it() {
        assert_eq!(
            value_path_comparisons(
                r#"emails[type eq "work"].value eq "a]b@x.com" and active eq true"#
            ),
            r#"emails[(type eq "work") and value eq "a]b@x.com"] and active eq true"#
        );
        assert_eq!(
            value_path_comparisons("emails[type eq \"work\"].value pr"),
            "emails[(type eq \"work\") and value pr]"
        );
        assert_eq!(
            value_path_comparisons(r#"members[value eq "x"]"#),
            r#"members[value eq "x"]"#
        );
    }

    #[test]
    fn the_filters_identity_providers_send_are_conditions() {
        for filter in [
            r#"userName eq "Test_User_00aa00aa-bb11-cc22-dd33-44ee44ee44ee""#,
            r#"externalId eq "00ujl29u0le5T6Aj10h7""#,
            r#"emails[type eq "work"].value eq "bjensen@example.com""#,
            r#"emails[type eq "work" and value eq "bjensen@example.com"]"#,
            r#"userName sw "j" and (active eq true or meta.lastModified gt "2026-01-01T00:00:00Z")"#,
            r#"not (title pr)"#,
        ] {
            let result = condition(Kind::User, 1, &parsed(filter));
            assert_eq!(
                result.is_ok(),
                !filter.contains("title"),
                "{filter}: {result:?}"
            );
        }
        for filter in [
            r#"displayName eq "Admins""#,
            r#"id eq "0190a3c2-0000-7000-8000-000000000000" and members eq "0190a3c2-0000-7000-8000-000000000001""#,
            r#"members[value eq "x"]"#,
        ] {
            condition(Kind::Group, 1, &parsed(filter)).unwrap();
        }
    }

    #[test]
    fn an_unsupported_filter_says_what_is() {
        let error =
            condition(Kind::User, 1, &parsed(r#"name.familyName eq "Jensen""#)).unwrap_err();
        assert!(
            error.to_string().contains("filter by id, userName"),
            "{error}"
        );
        assert_eq!(error.scim_type(), Some("invalidFilter"));
    }
}
