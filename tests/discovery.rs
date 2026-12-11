//! RFC 7644 §4's discovery endpoints, behind the token like the rest, and the prefix setting.

mod common;

use common::{assert_scim_error, cluster, cluster_with_env, provider, user_body};
use laravel::testing::prelude::*;
use serde_json::json;

#[tokio::test(flavor = "multi_thread")]
async fn the_server_describes_itself() {
    let cluster = cluster(1).await;
    let (_, token) = cluster.tenant("acme").await;
    let scim = cluster.scim(0, &token);

    let config = scim.get("/ServiceProviderConfig").await;
    config
        .assert_status(200)
        .assert_header_contains("content-type", "application/scim+json");
    let config = config.json();
    assert_eq!(
        config["schemas"],
        json!(["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"])
    );
    assert_eq!(
        (
            config["patch"]["supported"].clone(),
            config["bulk"]["supported"].clone(),
            config["etag"]["supported"].clone()
        ),
        (json!(true), json!(false), json!(true))
    );
    assert_eq!(
        config["authenticationSchemes"][0]["type"],
        "oauthbearertoken"
    );

    let types = scim.get("/ResourceTypes").await.json();
    assert_eq!(types["totalResults"], 2);
    let user = scim.get("/ResourceTypes/User").await.json();
    assert_eq!(user["endpoint"], "/Users");
    assert_eq!(
        user["meta"]["location"],
        "https://app.test/scim/v2/ResourceTypes/User"
    );

    let schemas = scim.get("/Schemas").await.json();
    assert_eq!(schemas["totalResults"], 3);
    let enterprise = scim
        .get("/Schemas/urn:ietf:params:scim:schemas:extension:enterprise:2.0:User")
        .await
        .json();
    assert!(
        enterprise["attributes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|attribute| attribute["name"] == "department")
    );
    assert_scim_error(
        &scim.get("/Schemas/urn:nothing").await,
        404,
        None,
        "No Schema",
    );

    assert_scim_error(
        &cluster.app().get("/scim/v2/ServiceProviderConfig").await,
        401,
        None,
        "token",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_prefix_is_a_setting() {
    let cluster = cluster_with_env(1, |_| provider(), &[("SCIM_PREFIX", "/api/scim/")]).await;
    let (_, token) = cluster.tenant("acme").await;
    let created = cluster
        .app()
        .post("/api/scim/Users")
        .token(&token)
        .header("content-type", "application/scim+json")
        .body(user_body("dana@acme.test", "dana@acme.test").to_string())
        .await;
    created.assert_status(201);
    assert!(
        created.json()["meta"]["location"]
            .as_str()
            .unwrap()
            .starts_with("https://app.test/api/scim/Users/")
    );
    cluster
        .app()
        .get("/scim/v2/Users")
        .token(&token)
        .await
        .assert_status(404);
}
