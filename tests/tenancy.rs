//! One organization's token never reaches another's users or groups: not by id, filter, list,
//! member reference or write, and the same userName, email or group name in two organizations
//! are two resources.

mod common;

use common::{assert_scim_error, cluster, patch_op, user_body, user_with_email};
use laravel_organization::prelude::*;
use laravel_scim::ScimUser;
use serde_json::json;

#[tokio::test(flavor = "multi_thread")]
async fn a_token_reaches_its_own_organization_alone() {
    let cluster = cluster(1).await;
    let (acme, acme_token) = cluster.tenant("acme").await;
    let (globex, globex_token) = cluster.tenant("globex").await;
    let (acme_scim, globex_scim) = (cluster.scim(0, &acme_token), cluster.scim(0, &globex_token));

    let dana = acme_scim
        .create_user(user_body("dana@acme.test", "dana@acme.test"))
        .await;
    let admins = acme_scim
        .create_group(json!({ "displayName": "Admins", "members": [{ "value": dana }] }))
        .await;

    // Reads: by id, by filter on id, userName or members, and in lists.
    for path in [format!("/Users/{dana}"), format!("/Groups/{admins}")] {
        assert_scim_error(
            &globex_scim.get(&path).await,
            404,
            None,
            "in this organization",
        );
    }
    for query in [
        format!("/Users?filter=id%20eq%20%22{dana}%22"),
        "/Users?filter=userName%20eq%20%22dana@acme.test%22".to_owned(),
        "/Users".to_owned(),
        format!("/Groups?filter=members%20eq%20%22{dana}%22"),
        "/Groups".to_owned(),
    ] {
        assert_eq!(
            globex_scim.get(&query).await.json()["totalResults"],
            0,
            "{query}"
        );
    }

    // Writes: replace, patch and delete another organization's resources, or make its user a
    // member of a group of one's own.
    let patch = patch_op(json!([{ "op": "replace", "path": "active", "value": false }]));
    assert_scim_error(
        &globex_scim.patch(&format!("/Users/{dana}"), patch).await,
        404,
        None,
        "No User",
    );
    assert_scim_error(
        &globex_scim
            .put(&format!("/Users/{dana}"), user_body("x", "x@globex.test"))
            .await,
        404,
        None,
        "No User",
    );
    assert_scim_error(
        &globex_scim.delete(&format!("/Users/{dana}")).await,
        404,
        None,
        "No User",
    );
    let renamed = patch_op(json!([{ "op": "replace", "path": "displayName", "value": "Taken" }]));
    assert_scim_error(
        &globex_scim
            .patch(&format!("/Groups/{admins}"), renamed)
            .await,
        404,
        None,
        "No Group",
    );
    assert_scim_error(
        &globex_scim.delete(&format!("/Groups/{admins}")).await,
        404,
        None,
        "No Group",
    );
    assert_scim_error(
        &globex_scim
            .post(
                "/Groups",
                json!({ "displayName": "Stolen", "members": [{ "value": dana }] }),
            )
            .await,
        400,
        Some("invalidValue"),
        "No user with id",
    );

    // The same names in Globex are Globex's own, and Dana's account isn't linked to Globex: her
    // email's domain isn't one Globex verified, so Globex's SCIM user has no account.
    globex_scim
        .create_group(json!({ "displayName": "Admins" }))
        .await;
    let globex_dana = globex_scim
        .create_user(user_body("dana@acme.test", "dana@acme.test"))
        .await;

    // Acme's are as they were.
    let account = user_with_email(&cluster, "dana@acme.test").await.unwrap();
    assert!(
        cluster
            .run(async || account.is_member_of(&acme).await.unwrap())
            .await
    );
    assert!(
        !cluster
            .run(async || account.is_member_of(&globex).await.unwrap())
            .await
    );
    assert_eq!(
        acme_scim.get(&format!("/Groups/{admins}")).await.json()["members"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let globex_users = cluster
        .within(&globex, async || ScimUser::scoped().get().await)
        .await;
    assert_eq!(globex_users.len(), 1);
    assert_eq!(globex_users[0].id.to_string(), globex_dana);
    assert_eq!(globex_users[0].user_id, None);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_same_user_name_in_two_organizations_is_two_users() {
    let cluster = cluster(1).await;
    let (_, acme_token) = cluster.tenant("acme").await;
    let (_, globex_token) = cluster.tenant("globex").await;
    let acme = cluster
        .scim(0, &acme_token)
        .create_user(user_body("jsmith", "jsmith@acme.test"))
        .await;
    let globex = cluster
        .scim(0, &globex_token)
        .create_user(user_body("jsmith", "jsmith@globex.test"))
        .await;
    assert_ne!(acme, globex);
}
