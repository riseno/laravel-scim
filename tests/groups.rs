//! `/Groups`: RFC 7644's member PATCHes, idempotent, the roles groups map to, names unique in
//! the organization, and what the application reads back.

mod common;

use common::{
    Cluster, assert_scim_error, cluster, fixture, patch_op, user_body, user_with_email, with_ids,
};
use laravel_organization::prelude::*;
use laravel_scim::{Provisionable as _, ScimGroup};
use serde_json::{Value, json};

/// The RFC fixture with its example member ids, which it sometimes elides, replaced by real ones.
fn rfc(fixture: Value, babs: &str, james: &str) -> Value {
    with_ids(
        fixture,
        &[
            ("2819c223-7f76-453a-919d-413861904646", babs),
            ("2819c223...919d-413861904646", babs),
            ("2819c223-7f76-...413861904646", babs),
            ("2819c223...413861904646", babs),
            ("08e1d05d-121c-4561-8b96-473d93df9210", james),
            ("08e1d05d...473d93df9210", james),
        ],
    )
}

async fn role_of(cluster: &Cluster, organization: &Organization, email: &str) -> Option<Role> {
    let user = user_with_email(cluster, email).await.unwrap();
    cluster
        .run(async || user.role_in(organization).await.unwrap())
        .await
}

#[tokio::test(flavor = "multi_thread")]
async fn the_rfc_member_patches_are_idempotent() {
    let cluster = cluster(1).await;
    let (_, token) = cluster.tenant("acme").await;
    let scim = cluster.scim(0, &token);
    let babs = scim
        .create_user(user_body("bjensen", "bjensen@example.com"))
        .await;
    let james = scim
        .create_user(user_body("jsmith", "jsmith@example.com"))
        .await;
    let group = scim.create_group(json!({ "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"], "displayName": "Tour Guides" })).await;
    let path = format!("/Groups/{group}");
    let members = async || -> Vec<String> {
        let group = scim.get(&path).await.json();
        let mut ids: Vec<String> = group["members"]
            .as_array()
            .unwrap()
            .iter()
            .map(|member| member["value"].as_str().unwrap().to_owned())
            .collect();
        ids.sort();
        ids
    };
    let mut both = vec![babs.clone(), james.clone()];
    both.sort();

    // §3.5.2.1: add Babs, twice; the second changes nothing, not even the version.
    let add = rfc(fixture("rfc7644/s3.5.2.1_add_member"), &babs, &james);
    scim.patch(&path, add.clone())
        .await
        .assert_status(204)
        .assert_header("etag", "W/\"2\"");
    scim.patch(&path, add)
        .await
        .assert_status(204)
        .assert_header("etag", "W/\"2\"");
    assert_eq!(members().await, std::slice::from_ref(&babs));

    // §3.5.2.2: replace everyone with Babs and James, then remove Babs by filter, twice.
    scim.patch(
        &path,
        rfc(
            fixture("rfc7644/s3.5.2.2_replace_all_members"),
            &babs,
            &james,
        ),
    )
    .await
    .assert_status(204);
    assert_eq!(members().await, both);
    let remove = rfc(
        fixture("rfc7644/s3.5.2.2_remove_member_by_filter"),
        &babs,
        &james,
    );
    scim.patch(&path, remove.clone()).await.assert_status(204);
    scim.patch(&path, remove).await.assert_status(204);
    assert_eq!(members().await, std::slice::from_ref(&james));

    // §3.5.2.2: remove Babs and add James, who are out and in already, so nothing changes;
    // §3.5.2.3: replace the members in one operation.
    scim.patch(
        &path,
        rfc(
            fixture("rfc7644/s3.5.2.2_remove_by_filter_then_add_member"),
            &babs,
            &james,
        ),
    )
    .await
    .assert_status(204);
    assert_eq!(members().await, std::slice::from_ref(&james));
    scim.patch(
        &path,
        rfc(
            fixture("rfc7644/s3.5.2.3_replace_members_single_op"),
            &babs,
            &james,
        ),
    )
    .await
    .assert_status(204);
    assert_eq!(members().await, both);

    // §3.5.2.2: remove all.
    scim.patch(&path, fixture("rfc7644/s3.5.2.2_remove_all_members"))
        .await
        .assert_status(204);
    assert!(
        scim.get(&path).await.json()["members"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    let changes: Vec<(usize, usize)> = cluster
        .events()
        .await
        .into_iter()
        .filter(|(name, _)| name == "GroupMembershipChanged")
        .map(|(_, event)| {
            (
                event["added"].as_array().unwrap().len(),
                event["removed"].as_array().unwrap().len(),
            )
        })
        .collect();
    assert_eq!(changes, [(1, 0), (1, 0), (0, 1), (1, 0), (0, 2)]);
}

#[tokio::test(flavor = "multi_thread")]
async fn groups_map_to_roles_and_the_application_reads_them() {
    let cluster = cluster(1).await;
    let (acme, token) = cluster.tenant("acme").await;
    let scim = cluster.scim(0, &token);
    let dana = scim
        .create_user(user_body("dana@acme.test", "dana@acme.test"))
        .await;
    let sam = scim
        .create_user(user_body("sam@acme.test", "sam@acme.test"))
        .await;
    assert_eq!(
        role_of(&cluster, &acme, "dana@acme.test").await,
        Some(Role::Member)
    );

    let billing = scim
        .create_group(
            json!({ "displayName": "billing", "members": [{ "value": dana }, { "value": sam }] }),
        )
        .await;
    assert_eq!(
        role_of(&cluster, &acme, "dana@acme.test").await,
        Some(Role::custom("billing")),
        "names compare without case"
    );
    let admins = scim.create_group(json!({ "displayName": "Admins" })).await;
    scim.patch(
        &format!("/Groups/{admins}"),
        patch_op(json!([{ "op": "Add", "path": "members", "value": [{ "value": dana }] }])),
    )
    .await
    .assert_status(204);
    assert_eq!(
        role_of(&cluster, &acme, "dana@acme.test").await,
        Some(Role::Admin),
        "the first mapping wins"
    );

    // A rename away from a mapping, and a delete, give the roles back.
    scim.patch(
        &format!("/Groups/{admins}"),
        patch_op(json!([{ "op": "replace", "path": "displayName", "value": "Former Admins" }])),
    )
    .await
    .assert_status(204);
    assert_eq!(
        role_of(&cluster, &acme, "dana@acme.test").await,
        Some(Role::custom("billing"))
    );
    scim.delete(&format!("/Groups/{billing}"))
        .await
        .assert_status(204);
    assert_eq!(
        role_of(&cluster, &acme, "sam@acme.test").await,
        Some(Role::Member)
    );
    assert_scim_error(
        &scim.get(&format!("/Groups/{billing}")).await,
        404,
        None,
        "No Group with id",
    );

    // The app reads the stored groups in the organization.
    let user = user_with_email(&cluster, "dana@acme.test").await.unwrap();
    let names: Vec<String> = cluster
        .within(&acme, async || {
            Ok(user
                .scim_groups()
                .await?
                .into_iter()
                .map(|group| group.display_name)
                .collect())
        })
        .await;
    assert_eq!(names, ["Former Admins"]);
    let members = cluster
        .within(&acme, async || {
            let group = ScimGroup::scoped().first().await?.unwrap();
            Ok(group.members().await?.len())
        })
        .await;
    assert_eq!(members, 1);
    assert_eq!(
        cluster
            .event_names()
            .await
            .into_iter()
            .filter(|name| name.starts_with("Group"))
            .collect::<Vec<_>>(),
        [
            "GroupCreated",
            "GroupMembershipChanged",
            "GroupCreated",
            "GroupMembershipChanged",
            "GroupUpdated",
            "GroupMembershipChanged",
            "GroupDeleted"
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn deleting_a_group_or_a_member_says_who_left() {
    let cluster = cluster(1).await;
    let (_, token) = cluster.tenant("acme").await;
    let scim = cluster.scim(0, &token);
    let dana = scim
        .create_user(user_body("dana@acme.test", "dana@acme.test"))
        .await;
    let sam = scim
        .create_user(user_body("sam@acme.test", "sam@acme.test"))
        .await;
    let admins = scim
        .create_group(
            json!({ "displayName": "Admins", "members": [{ "value": dana }, { "value": sam }] }),
        )
        .await;
    let billing = scim
        .create_group(json!({ "displayName": "Billing", "members": [{ "value": dana }] }))
        .await;
    let names = |events: &[(String, Value)]| -> Vec<String> {
        events.iter().map(|(name, _)| name.clone()).collect()
    };

    // A group's members leave it before it goes.
    let seen = cluster.events().await.len();
    scim.delete(&format!("/Groups/{admins}"))
        .await
        .assert_status(204);
    let events = cluster.events().await.split_off(seen);
    assert_eq!(names(&events), ["GroupMembershipChanged", "GroupDeleted"]);
    let left = &events[0].1;
    assert_eq!(
        (&left["group_id"], &left["added"]),
        (&json!(admins), &json!([]))
    );
    let mut removed: Vec<&str> = left["removed"]
        .as_array()
        .unwrap()
        .iter()
        .map(|member| {
            assert!(member["user_id"].is_i64(), "{member}");
            member["scim_id"].as_str().unwrap()
        })
        .collect();
    removed.sort_unstable();
    let mut both = [dana.as_str(), sam.as_str()];
    both.sort_unstable();
    assert_eq!(removed, both);

    // A member leaves their groups before they go, and each group is a new version.
    let path = format!("/Groups/{billing}");
    let version = scim.get(&path).await.json()["meta"]["version"].clone();
    let seen = cluster.events().await.len();
    scim.delete(&format!("/Users/{dana}"))
        .await
        .assert_status(204);
    let events = cluster.events().await.split_off(seen);
    assert_eq!(
        names(&events),
        ["GroupMembershipChanged", "UserDeprovisioned"]
    );
    assert_eq!(events[0].1["group_id"], billing);
    assert_eq!(events[0].1["removed"][0]["scim_id"], dana);
    assert_eq!(events[0].1["removed"][0]["user_id"], events[1].1["user_id"]);
    let group = scim.get(&path).await.json();
    assert_eq!(group["members"], json!([]));
    assert_ne!(group["meta"]["version"], version);
}

#[tokio::test(flavor = "multi_thread")]
async fn without_mappings_roles_are_the_applications() {
    let cluster = common::cluster_with(1, |_| laravel_scim::ScimServiceProvider::new()).await;
    let (acme, token) = cluster.tenant("acme").await;
    let scim = cluster.scim(0, &token);
    let dana = scim
        .create_user(user_body("dana@acme.test", "dana@acme.test"))
        .await;
    let user = user_with_email(&cluster, "dana@acme.test").await.unwrap();
    cluster
        .run(async || acme.update_role(&user, Role::Admin).await.unwrap())
        .await;
    scim.create_group(json!({ "displayName": "Admins", "members": [{ "value": dana }] }))
        .await;
    assert_eq!(
        role_of(&cluster, &acme, "dana@acme.test").await,
        Some(Role::Admin)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn group_reads_filters_and_errors() {
    let cluster = cluster(1).await;
    let (_, token) = cluster.tenant("acme").await;
    let scim = cluster.scim(0, &token);
    let dana = scim
        .create_user(user_body("dana@acme.test", "dana@acme.test"))
        .await;
    let group = scim.create_group(json!({ "displayName": "Engineering", "externalId": "eng-1", "members": [{ "value": dana }] })).await;
    scim.create_group(json!({ "displayName": "Sales" })).await;

    let one = scim.get(&format!("/Groups/{group}")).await.json();
    assert_eq!(
        one["members"][0],
        json!({ "value": dana, "display": "dana@acme.test", "type": "User", "$ref": format!("https://app.test/scim/v2/Users/{dana}") })
    );
    let without = scim
        .get(&format!("/Groups/{group}?excludedAttributes=members"))
        .await
        .json();
    assert!(without.get("members").is_none() && without["displayName"] == "Engineering");

    let found = scim
        .get("/Groups?excludedAttributes=members&filter=displayName%20eq%20%22engineering%22")
        .await
        .json();
    assert_eq!(found["totalResults"], 1);
    assert!(found["Resources"][0].get("members").is_none());
    let with_member = scim
        .get(&format!("/Groups?filter=members%20eq%20%22{dana}%22"))
        .await
        .json();
    assert_eq!(with_member["totalResults"], 1);
    let checked = scim
        .get(&format!(
            "/Groups?filter=id%20eq%20%22{group}%22%20and%20members%5Bvalue%20eq%20%22{dana}%22%5D"
        ))
        .await
        .json();
    assert_eq!(checked["totalResults"], 1);
    let all = scim
        .get("/Groups?sortBy=displayName&sortOrder=descending")
        .await
        .json();
    assert_eq!(all["Resources"][0]["displayName"], "Sales");

    assert_scim_error(
        &scim
            .post("/Groups", json!({ "displayName": "SALES" }))
            .await,
        409,
        Some("uniqueness"),
        "exists in this organization",
    );
    assert_scim_error(
        &scim.post("/Groups", json!({ "members": [] })).await,
        400,
        Some("invalidValue"),
        "needs a displayName",
    );
    assert_scim_error(
        &scim.post("/Groups", json!({ "displayName": "Ghosts", "members": [{ "value": "0190a3c2-0000-7000-8000-000000000000" }] })).await,
        400,
        Some("invalidValue"),
        "provision the user first",
    );
    assert_scim_error(
        &scim.patch(&format!("/Groups/{group}"), patch_op(json!([{ "op": "add", "path": "members", "value": [{ "value": group, "type": "Group" }] }]))).await,
        400,
        Some("invalidValue"),
        "nested groups",
    );
    assert_scim_error(
        &scim
            .patch(
                &format!("/Groups/{group}"),
                patch_op(json!([{ "op": "replace", "path": "displayName", "value": "Sales" }])),
            )
            .await,
        409,
        Some("uniqueness"),
        "exists",
    );

    // A PUT without members keeps them; with them, replaces them.
    let put = scim
        .put(
            &format!("/Groups/{group}"),
            json!({ "id": group, "displayName": "Engineers" }),
        )
        .await;
    put.assert_status(200);
    assert_eq!(put.json()["members"].as_array().unwrap().len(), 1);
    let put = scim
        .put(
            &format!("/Groups/{group}"),
            json!({ "displayName": "Engineers", "members": [] }),
        )
        .await;
    assert!(put.json()["members"].as_array().unwrap().is_empty());
}
