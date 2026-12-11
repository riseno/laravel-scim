//! The SCIM endpoints: the routes, `AuthenticateScim`, the controllers, and RFC 7644's response
//! and error bodies.

pub(crate) mod controllers;
mod middleware;
pub(crate) mod routes;

use laravel::axum::body::Body;
use laravel::db::{Builder, col};
use laravel::http::{IntoResponse, Json, Request, Response, StatusCode, header};
use laravel::model::Model;
use laravel::str::Uuid;
use scim_v2::schema_urns;
use serde_json::{Value, json};

pub use self::middleware::AuthenticateScim;
use crate::schema::list::ListQuery;
use crate::schema::{Kind, etag, etag_matches};
use crate::{Error, ScimConfig};

/// The SCIM base URL, as `https://app.example.com/scim/v2`, from the request's host.
pub(crate) fn base_url() -> String {
    laravel::url::to(&laravel::config().section::<ScimConfig>().path())
}

/// A SCIM response: the body as `application/scim+json`.
pub(crate) fn scim(status: StatusCode, body: &Value) -> Response {
    Json(body)
        .with_status(status)
        .with_header(header::CONTENT_TYPE, "application/scim+json")
}

/// A resource, with its `ETag`.
pub(crate) fn resource(status: StatusCode, body: &Value, etag: &str) -> Response {
    scim(status, body).with_header(header::ETAG, etag)
}

/// A `304 Not Modified` for a `GET` whose `If-None-Match` names the version.
pub(crate) fn not_modified(etag: &str) -> Response {
    StatusCode::NOT_MODIFIED
        .into_response()
        .with_header(header::ETAG, etag)
}

/// Refuses a write whose `If-Match` doesn't name the resource's version.
pub(crate) fn check_version(kind: Kind, version: i64, if_match: Option<&str>) -> Result<(), Error> {
    match if_match {
        Some(tags) if !etag_matches(tags, version) => Err(stale(kind, version, tags)),
        _ => Ok(()),
    }
}

/// The `412` for a write that expected another version.
pub(crate) fn stale(kind: Kind, version: i64, expected: &str) -> Error {
    Error::PreconditionFailed {
        resource: kind.name(),
        expected: expected.to_owned(),
        current: etag(version),
    }
}

/// The total of `query`'s rows and the page of them the list query asks for, sorted as it says,
/// else by creation.
pub(crate) async fn page<M: Model>(
    query: Builder<M>,
    list: &ListQuery,
) -> laravel::Result<(u64, Vec<M>)> {
    let total = query.clone().count().await?;
    if list.count == 0 {
        return Ok((total, Vec::new()));
    }
    let (column, descending) = list.sort.unwrap_or(("created_at", false));
    let order = if descending {
        col(column).desc()
    } else {
        col(column).asc()
    };
    let rows = query
        .order_by(order)
        .order_by(col("id").asc())
        .offset(list.start_index - 1)
        .limit(list.count)
        .get()
        .await?;
    Ok((total, rows))
}

/// RFC 7644 §3.4.2's `ListResponse`.
pub(crate) fn list(total: u64, start_index: u64, resources: Vec<Value>) -> Response {
    scim(
        StatusCode::OK,
        &json!({
            "schemas": [schema_urns::LIST_RESPONSE],
            "totalResults": total,
            "startIndex": start_index,
            "itemsPerPage": resources.len(),
            "Resources": resources,
        }),
    )
}

/// The request's JSON body.
pub(crate) fn body(request: &Request) -> Result<Value, Error> {
    let content = request
        .content()
        .map(|content| content.as_ref())
        .unwrap_or_default();
    if content.is_empty() {
        return Err(Error::InvalidSyntax(
            "The request has no body: send the resource as JSON, with Content-Type: application/scim+json".into(),
        ));
    }
    serde_json::from_slice(content)
        .map_err(|error| Error::InvalidSyntax(format!("The body isn't JSON: {error}")))
}

/// The id in a resource's URL; one that isn't a SCIM id of this server's names nothing.
pub(crate) fn id_of(kind: Kind, id: &str) -> Result<Uuid, Error> {
    Uuid::parse_str(id).map_err(|_| Error::NotFound {
        resource: kind.name(),
        id: id.to_owned(),
    })
}

/// Every error under the SCIM prefix, the framework's too (a `405`, a `413` body, a `500`), as RFC
/// 7644 §3.12's error body. Its headers stay, so a `429` keeps its `Retry-After`.
pub(crate) fn error_body(
    mut response: Response,
    error: &laravel::Error,
    request: &Request,
) -> Response {
    let prefix = laravel::config().section::<ScimConfig>().path();
    let path = request.path();
    if path != prefix && !path.starts_with(&format!("{prefix}/")) {
        return response;
    }
    let status = response.status();
    let ours = error.downcast_ref::<Error>();
    // A server error's message is for the application's log: it may hold the database's. A `501`
    // says what the server doesn't do.
    let detail = if status.is_server_error() && status != StatusCode::NOT_IMPLEMENTED {
        "Server Error: try again later.".to_owned()
    } else {
        ours.map_or_else(|| error.to_string(), ToString::to_string)
    };
    let scim_type = ours
        .and_then(Error::scim_type)
        .or_else(|| (status == StatusCode::BAD_REQUEST).then_some("invalidSyntax"));
    let mut body = json!({
        "schemas": [schema_urns::ERROR],
        "status": status.as_u16().to_string(),
        "detail": detail,
    });
    if let Some(scim_type) = scim_type {
        body["scimType"] = json!(scim_type);
    }
    response.headers_mut().remove(header::CONTENT_LENGTH);
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/scim+json"),
    );
    *response.body_mut() = Body::from(body.to_string());
    response
}
