//! Okta's provisioning, as its SCIM 2.0 reference shows the requests: the user check, create,
//! read, list, a full PUT, deactivation by a path-less PATCH, and group push with its rename and
//! membership PATCHes. Okta never deletes users; it deactivates them.

mod common;

use common::{assert_scim_error, cluster, fixture, user_with_email, verify_domain, with_ids};
use laravel_organization::prelude::*;
use serde_json::json;

#[tokio::test(flavor = "multi_thread")]
async fn okta_provisions_updates_and_deactivates_a_user() {
    let cluster = cluster(1).await;
    let (acme, token) = cluster.tenant("acme").await;
    let scim = cluster.scim(0, &token);
    // The customer verifies its users' domain, as it would before connecting Okta.
    verify_domain(&cluster, &acme, "okta.local").await;

    let check = scim
        .get("/Users?filter=userName%20eq%20%22test.user@okta.local%22&startIndex=1&count=100")
        .await;
    check.assert_status(200);
    assert_eq!(check.json()["totalResults"], 0);
    assert_eq!(check.json()["Resources"], json!([]));

    let created = scim.post("/Users", fixture("okta/create_user")).await;
    created.assert_status(201);
    let user = created.json();
    assert!(user.get("password").is_none() && user.get("groups").is_none());
    assert_eq!(user["locale"], "en-US");
    let id = user["id"].as_str().unwrap().to_owned();
    let account = user_with_email(&cluster, "test.user@okta.local")
        .await
        .unwrap();
    assert_eq!(account.name, "Test User");
    assert!(
        account.password.is_none(),
        "Okta's placeholder password isn't kept"
    );

    let check = scim
        .get("/Users?filter=userName%20eq%20%22test.user@okta.local%22&startIndex=1&count=100")
        .await
        .json();
    assert_eq!(
        (check["totalResults"].clone(), check["itemsPerPage"].clone()),
        (json!(1), json!(1))
    );
    scim.get(&format!("/Users/{id}")).await.assert_status(200);
    let list = scim.get("/Users?startIndex=1&count=100").await.json();
    assert_eq!(list["totalResults"], 1);

    // A profile change is a PUT of the whole user.
    let mut changed = fixture("okta/create_user");
    changed["id"] = json!(id);
    changed["name"]["givenName"] = json!("Another");
    changed["displayName"] = json!("Another User");
    let put = scim.put(&format!("/Users/{id}"), changed.clone()).await;
    put.assert_status(200);
    assert_eq!(put.json()["name"]["givenName"], "Another");
    assert_eq!(
        user_with_email(&cluster, "test.user@okta.local")
            .await
            .unwrap()
            .name,
        "Another User"
    );

    // Deactivation, then reactivation by a PUT with `active`.
    let deactivated = scim
        .patch(&format!("/Users/{id}"), fixture("okta/deactivate_user"))
        .await;
    deactivated.assert_status(200);
    assert_eq!(deactivated.json()["active"], false);
    assert!(
        !cluster
            .run(async || account.is_member_of(&acme).await.unwrap())
            .await
    );
    changed["active"] = json!(true);
    scim.put(&format!("/Users/{id}"), changed)
        .await
        .assert_status(200);
    assert!(
        cluster
            .run(async || account.is_member_of(&acme).await.unwrap())
            .await
    );
    assert_eq!(
        cluster.event_names().await,
        [
            "UserProvisioned",
            "UserUpdated",
            "UserDeprovisioned",
            "UserProvisioned"
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn okta_pushes_a_group_renames_it_and_changes_its_members() {
    let cluster = cluster(1).await;
    let (_, token) = cluster.tenant("acme").await;
    let scim = cluster.scim(0, &token);
    let first = scim.create_user(fixture("okta/create_user")).await;
    let mut second = fixture("okta/create_user");
    second["userName"] = json!("second.user@okta.local");
    second["emails"][0]["value"] = json!("second.user@okta.local");
    let second = scim.create_user(second).await;

    let created = scim.post("/Groups", fixture("okta/create_group")).await;
    created.assert_status(201);
    let id = created.json()["id"].as_str().unwrap().to_owned();
    let found = scim
        .get("/Groups?filter=displayName%20eq%20%22Test%20SCIMv2%22&startIndex=1&count=100")
        .await
        .json();
    assert_eq!(found["Resources"][0]["id"], id);
    let path = format!("/Groups/{id}");

    // Okta's rename repeats the group's id in the value, which is read-only and ignored.
    let rename = with_ids(
        fixture("okta/rename_group"),
        &[
            ("abf4dd94-a4c0-4f67-89c9-76b03340cb9b", "not-the-id"),
            ("Test SCIMv2", "Renamed"),
        ],
    );
    scim.patch(&path, rename).await.assert_status(204);
    assert_eq!(scim.get(&path).await.json()["displayName"], "Renamed");
    assert_eq!(scim.get(&path).await.json()["id"], id);

    // Remove one member by filter and add another, in one request; the GET returns them.
    scim.patch(&path, json!({ "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": [{ "op": "add", "path": "members", "value": [{ "value": second }] }] }))
        .await
        .assert_status(204);
    let membership = with_ids(
        fixture("okta/update_membership"),
        &[
            ("89bb1940-b905-4575-9e7f-6f887cfb368e", second.as_str()),
            ("23a35c27-23d3-4c03-b4c5-6443c09e7173", first.as_str()),
        ],
    );
    scim.patch(&path, membership.clone())
        .await
        .assert_status(204);
    scim.patch(&path, membership)
        .await
        .assert_status(204)
        .assert_header("etag", "W/\"4\"");
    let group = scim.get(&path).await.json();
    assert_eq!(
        group["members"],
        json!([{ "value": first, "display": "test.user@okta.local", "type": "User", "$ref": format!("https://app.test/scim/v2/Users/{first}") }])
    );

    scim.delete(&path).await.assert_status(204);
    assert_scim_error(&scim.delete(&path).await, 404, None, "No Group");
}
