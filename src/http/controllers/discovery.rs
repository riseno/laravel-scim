//! `GET /ServiceProviderConfig`, `/ResourceTypes` and `/Schemas` (RFC 7644 §4).

use laravel::http::{Response, StatusCode};
use laravel::routing::Params;
use serde_json::Value;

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
    one(discovery::resource_types(&base_url()), "ResourceType", id)
}

/// `GET /Schemas`.
pub async fn schemas() -> Response {
    every(discovery::schemas(&base_url()))
}

/// `GET /Schemas/{id}`, by schema URN.
pub async fn schema(Params(id): Params<String>) -> laravel::Result<Response> {
    one(discovery::schemas(&base_url()), "Schema", id)
}

fn every(resources: Vec<Value>) -> Response {
    list(resources.len() as u64, 1, resources)
}

fn one(resources: Vec<Value>, resource: &'static str, id: String) -> laravel::Result<Response> {
    let found = resources
        .into_iter()
        .find(|known| {
            known["id"]
                .as_str()
                .is_some_and(|known| known.eq_ignore_ascii_case(&id))
        })
        .ok_or(Error::NotFound { resource, id })?;
    Ok(scim(StatusCode::OK, &found))
}
