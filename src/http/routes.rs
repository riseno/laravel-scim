use laravel::routing::Router;

use crate::Provisionable;
use crate::http::AuthenticateScim;
use crate::http::controllers::{discovery, groups, users};

/// The SCIM endpoints under `prefix`, each behind [`AuthenticateScim`], and a fallback, so every
/// other path under it answers SCIM too, whatever the client accepts, and never reaches the
/// application's web pages or their session.
pub(crate) fn routes<U: Provisionable>(route: &mut Router, prefix: &str) {
    route
        .prefix(prefix)
        .middleware(AuthenticateScim)
        .group(|route| {
            route.get("/ServiceProviderConfig", discovery::service_provider_config);
            route.get("/ResourceTypes", discovery::resource_types);
            route.get("/ResourceTypes/{id}", discovery::resource_type);
            route.get("/Schemas", discovery::schemas);
            route.get("/Schemas/{id}", discovery::schema);

            route.get("/Users", users::index);
            route.post("/Users", users::store::<U>);
            route.get("/Users/{id}", users::show);
            route.put("/Users/{id}", users::replace::<U>);
            route.patch("/Users/{id}", users::patch::<U>);
            route.delete("/Users/{id}", users::destroy::<U>);

            route.get("/Groups", groups::index);
            route.post("/Groups", groups::store::<U>);
            route.get("/Groups/{id}", groups::show);
            route.put("/Groups/{id}", groups::replace::<U>);
            route.patch("/Groups/{id}", groups::patch::<U>);
            route.delete("/Groups/{id}", groups::destroy::<U>);

            route.any("/Me", discovery::me);
            route.any("/Bulk", discovery::bulk);
            route.fallback(discovery::no_endpoint);
        });
}
