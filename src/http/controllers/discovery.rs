//! `GET /ServiceProviderConfig`, `/ResourceTypes` and `/Schemas` (RFC 7644 §4), and the answers
//! for what the server doesn't have.

use laravel::http::{Request, Response, StatusCode};
use laravel::routing::Params;
use serde_json::Value;

use crate::error::listed;
use crate::http::{base_url, list, scim};
use crate::schema::discovery;
use crate::{Error, ScimConfig};

/// `GET /ServiceProviderConfig`: what the server supports.
pub async fn service_provider_config() -> Response {
    let max_results = laravel::config().section::<ScimConfig>().max_results;
    scim(
        StatusCode::OK,
        &discovery::service_provider_config(&base_url(), max_results),
    )
}

/// `GET /ResourceTypes`.
pub async fn resource_types() -> Response {
    every(discovery::resource_types(&base_url()))
}

/// `GET /ResourceTypes/{id}`: `User` or `Group`.
pub async fn resource_type(Params(id): Params<String>) -> laravel::Result<Response> {
    one(discovery::resource_types(&base_url()), "ResourceType", &id)
}

/// `GET /Schemas`.
pub async fn schemas() -> Response {
    every(discovery::schemas(&base_url()))
}

/// `GET /Schemas/{id}`, by schema URN.
pub async fn schema(Params(id): Params<String>) -> laravel::Result<Response> {
    one(discovery::schemas(&base_url()), "Schema", &id)
}

/// `/Me`, which RFC 7644 §3.11 answers with a `501` on a server without it.
pub async fn me() -> laravel::Result<Response> {
    Err(Error::NotImplemented(
        "This server doesn't support /Me: address each user by their id, at /Users/{id}.".into(),
    )
    .into())
}

/// `/Bulk`, which `/ServiceProviderConfig` says isn't supported.
pub async fn bulk() -> laravel::Result<Response> {
    Err(Error::NotImplemented(
        "This server doesn't support /Bulk, as /ServiceProviderConfig says: send the operations one request each.".into(),
    )
    .into())
}

/// Any other path under the prefix.
pub async fn no_endpoint(request: Request) -> laravel::Result<Response> {
    Err(Error::NoEndpoint(format!(
        "No SCIM endpoint at {}: there are /Users, /Groups, /ServiceProviderConfig, /ResourceTypes and /Schemas, spelled so.",
        request.path()
    ))
    .into())
}

fn every(resources: Vec<Value>) -> Response {
    list(resources.len() as u64, 1, resources)
}

fn one(resources: Vec<Value>, resource: &str, id: &str) -> laravel::Result<Response> {
    let ids: Vec<String> = resources
        .iter()
        .filter_map(|known| known["id"].as_str().map(str::to_owned))
        .collect();
    let found = resources
        .into_iter()
        .find(|known| {
            known["id"]
                .as_str()
                .is_some_and(|known| known.eq_ignore_ascii_case(id))
        })
        .ok_or_else(|| {
            Error::NoEndpoint(format!(
                "No {resource} `{id}`: there are {}.",
                listed(&ids, "and")
            ))
        })?;
    Ok(scim(StatusCode::OK, &found))
}
