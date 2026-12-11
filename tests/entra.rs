//! Microsoft Entra ID's provisioning, as its documentation shows the requests: Test connection,
//! the user and group lifecycle, and the PATCH shapes it sends with and without the
//! `aadOptscim062020` flag ("Replace", `"False"`, `members` removed by a `value` list, path-less
//! replaces whose keys are paths), and its enterprise manager, as an id or a list of one.

mod common;

use common::{
    assert_scim_error, cluster, fixture, patch_op, user_body, user_with_email, verify_domain,
    with_ids,
};
use laravel_organization::prelude::*;
use laravel_scim::prelude::*;
use serde_json::json;

const ENTERPRISE: &str = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";

#[tokio::test(flavor = "multi_thread")]
async fn entra_provisions_a_user_through_their_lifecycle() {
    let cluster = cluster(1).await;
    let (acme, token) = cluster.tenant("acme").await;
    let scim = cluster.scim(0, &token);
    // The customer verifies its users' domains, as it would before connecting Entra ID.
    verify_domain(&cluster, &acme, "testuser.com").await;

    // Test connection: a random user and group that don't exist, as empty lists.
    let none = scim
        .get("/Users?filter=userName%20eq%20%22b6c5c6d0-6b5c-4a4b-9a9e-0c6f1e2f3a4b%22")
        .await;
    none.assert_status(200);
    assert_eq!(none.json()["totalResults"], 0);
    assert_eq!(none.json()["Resources"], json!([]));
    let none = scim
        .get("/Groups?excludedAttributes=members&filter=displayName%20eq%20%22a1b2%22")
        .await;
    assert_eq!(none.json()["totalResults"], 0);
    assert_scim_error(
        &scim.get("/Users/5171a35d82074e068ce2").await,
        404,
        None,
        "No User",
    );

    // Create User, and Create Duplicate User's 409.
    let created = scim.post("/Users", fixture("entra/create_user")).await;
    created.assert_status(201);
    let user = created.json();
    let id = user["id"].as_str().unwrap().to_owned();
    assert_eq!(user["externalId"], "0a21f0f2-8d2a-4f8e-bf98-7363c4aed4ef");
    assert_eq!(user["roles"], json!([]), "values are kept as sent");
    assert_scim_error(
        &scim.post("/Users", fixture("entra/create_user")).await,
        409,
        Some("uniqueness"),
        "is taken",
    );
    let email = "test_user_11bb11bb-cc22-dd33-ee44-55ff55ff55ff@testuser.com";
    assert!(user_with_email(&cluster, email).await.is_some());

    // Get User, and Get User by query, by userName and by the work email.
    assert_eq!(scim.get(&format!("/Users/{id}")).await.json(), user);
    let by_name = scim
        .get("/Users?filter=userName%20eq%20%22Test_User_00aa00aa-bb11-cc22-dd33-44ee44ee44ee%22")
        .await
        .json();
    assert_eq!(by_name["totalResults"], 1);
    let filter = format!(
        "emails[type eq \"work\"].value eq \"{}\"",
        email.to_uppercase()
    );
    let by_email = scim
        .get(&format!("/Users?filter={}", url_encoded(&filter)))
        .await
        .json();
    assert_eq!(by_email["Resources"][0]["id"], id);
    let by_external_id = scim
        .get("/Users?filter=externalId%20eq%20%220a21f0f2-8d2a-4f8e-bf98-7363c4aed4ef%22")
        .await
        .json();
    assert_eq!(by_external_id["totalResults"], 1);

    // Update User [Multi-valued properties] and [Single-valued properties]. The new addresses are
    // on microsoft.com and test.microsoft.com, which the account takes as the organization
    // verified them.
    for domain in ["microsoft.com", "test.microsoft.com"] {
        verify_domain(&cluster, &acme, domain).await;
    }
    let path = format!("/Users/{id}");
    let updated = scim
        .patch(&path, fixture("entra/update_multi_valued"))
        .await;
    updated.assert_status(200);
    assert_eq!(
        updated.json()["emails"],
        json!([{ "primary": true, "type": "work", "value": "updatedEmail@microsoft.com" }])
    );
    assert_eq!(updated.json()["name"]["familyName"], "updatedFamilyName");
    assert!(
        user_with_email(&cluster, "updatedemail@microsoft.com")
            .await
            .is_some(),
        "the account's email follows"
    );
    scim.patch(&path, fixture("entra/update_single_valued"))
        .await
        .assert_status(200);
    let renamed = scim
        .get(
            "/Users?filter=userName%20eq%20%225b50642d-79fc-4410-9e90-4c077cdd1a59@testuser.com%22",
        )
        .await
        .json();
    assert_eq!(renamed["totalResults"], 1);

    // Without the flag: "Add", "Replace", and an enterprise path.
    let response = scim
        .patch(&path, fixture("entra/legacy_add_attribute"))
        .await;
    assert_eq!(response.json()["nickName"], "Babs");
    let response = scim
        .patch(&path, fixture("entra/legacy_replace_attributes"))
        .await
        .json();
    assert_eq!(
        (
            response["displayName"].clone(),
            response["externalId"].clone()
        ),
        (json!("Pvlo"), json!("Eqpj"))
    );
    assert_eq!(response[ENTERPRISE]["employeeNumber"], "Eqpj");
    assert_eq!(
        response["emails"][0]["value"],
        "TestBcwqnm@test.microsoft.com"
    );
    assert!(
        response["schemas"]
            .as_array()
            .unwrap()
            .contains(&json!(ENTERPRISE))
    );

    // With the flag: a path-less replace whose keys are paths.
    let response = scim
        .patch(&path, fixture("entra/flag_replace_attributes"))
        .await
        .json();
    assert_eq!(
        response["name"],
        json!({ "formatted": "givenName familyName", "familyName": "Unua", "givenName": "Kkom" })
    );
    assert_eq!(response[ENTERPRISE]["employeeNumber"], "Aklq");
    assert_eq!(
        response["emails"].as_array().unwrap().len(),
        1,
        "the work email is replaced, not added"
    );

    // Disable User, as text without the flag; the user is still returned, inactive.
    let member = async || {
        let account = user_with_email(&cluster, "testmhvaes@test.microsoft.com")
            .await
            .unwrap();
        cluster
            .run(async || account.is_member_of(&acme).await.unwrap())
            .await
    };
    assert!(member().await);
    let disabled = scim
        .patch(&path, fixture("entra/legacy_disable_user"))
        .await;
    disabled.assert_status(200);
    assert_eq!(disabled.json()["active"], false);
    assert!(!member().await);
    assert_eq!(
        scim.get(&format!("{path}?attributes=active")).await.json()["active"],
        false
    );
    scim.patch(&path, json!({ "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": [{ "op": "Replace", "path": "active", "value": "True" }] }))
        .await
        .assert_status(200);
    assert!(member().await);
    scim.patch(&path, fixture("entra/flag_disable_user"))
        .await
        .assert_status(200);
    scim.patch(&path, fixture("entra/disable_user"))
        .await
        .assert_status(200);
    assert!(!member().await);

    // Delete User.
    scim.delete(&path).await.assert_status(204);
    assert_scim_error(&scim.get(&path).await, 404, None, "No User");
}

#[tokio::test(flavor = "multi_thread")]
async fn entra_provisions_groups_and_their_members() {
    let cluster = cluster(1).await;
    let (_, token) = cluster.tenant("acme").await;
    let scim = cluster.scim(0, &token);
    let user = scim.create_user(fixture("entra/create_user")).await;

    // Create Group, with Entra ID's extra schema, and its duplicate's 409.
    let created = scim.post("/Groups", fixture("entra/create_group")).await;
    created.assert_status(201);
    let group = created.json();
    assert_eq!(group["members"], json!([]));
    let id = group["id"].as_str().unwrap().to_owned();
    assert_scim_error(
        &scim.post("/Groups", fixture("entra/create_group")).await,
        409,
        Some("uniqueness"),
        "exists",
    );

    // Get Group, and Get Group by displayName, without members.
    let read = scim
        .get(&format!("/Groups/{id}?excludedAttributes=members"))
        .await
        .json();
    assert!(read.get("members").is_none());
    let found = scim
        .get("/Groups?excludedAttributes=members&filter=displayName%20eq%20%22displayName%22")
        .await
        .json();
    assert_eq!(found["Resources"][0]["id"], id);

    // Update Group [Non-member attributes], [Add Members] and [Remove Members], each a 204.
    let path = format!("/Groups/{id}");
    scim.patch(&path, fixture("entra/update_group_name"))
        .await
        .assert_status(204);
    let ids = [
        ("f648f8d5ea4e4cd38e9c", user.as_str()),
        ("7f4bc1a3-285e-48ae-8202-5accb43efb0e", user.as_str()),
    ];
    scim.patch(&path, with_ids(fixture("entra/add_members"), &ids))
        .await
        .assert_status(204);
    let member_filter = format!(
        "/Groups?excludedAttributes=members&filter=id%20eq%20%22{id}%22%20and%20members%20eq%20%22{user}%22"
    );
    assert_eq!(scim.get(&member_filter).await.json()["totalResults"], 1);
    scim.patch(&path, with_ids(fixture("entra/remove_members"), &ids))
        .await
        .assert_status(204);
    assert_eq!(scim.get(&member_filter).await.json()["totalResults"], 0);
    scim.patch(&path, with_ids(fixture("entra/add_members"), &ids))
        .await
        .assert_status(204);
    scim.patch(&path, with_ids(fixture("entra/flag_remove_member"), &ids))
        .await
        .assert_status(204);
    assert_eq!(scim.get(&member_filter).await.json()["totalResults"], 0);
    assert_eq!(
        scim.get(&path).await.json()["displayName"],
        "1879db59-3bdf-4490-ad68-ab880a269474updatedDisplayName"
    );

    // Delete Group.
    scim.delete(&path).await.assert_status(204);
    assert_scim_error(&scim.get(&path).await, 404, None, "No Group");
}

#[tokio::test(flavor = "multi_thread")]
async fn entra_sets_and_clears_a_manager_in_each_shape_it_sends() {
    let cluster = cluster(1).await;
    let (acme, token) = cluster.tenant("acme").await;
    let scim = cluster.scim(0, &token);
    let michael = scim
        .create_user(user_body("michael@acme.test", "michael@acme.test"))
        .await;
    let manager = json!({ "value": michael });

    // The tutorial's user: the enterprise manager as the manager's id.
    let mut erin = user_body("erin@acme.test", "erin@acme.test");
    erin["schemas"] = json!(["urn:ietf:params:scim:schemas:core:2.0:User", ENTERPRISE]);
    erin[ENTERPRISE] = json!({ "manager": michael });
    let created = scim.post("/Users", erin).await;
    created.assert_status(201);
    assert_eq!(created.json()[ENTERPRISE]["manager"], manager);
    let path = format!("/Users/{}", created.json()["id"].as_str().unwrap());

    // The attribute mapping's `urn:..:User:manager`, given the id, by a path or without one.
    let urn = format!("{ENTERPRISE}:manager");
    for operation in [
        json!({ "op": "Add", "path": urn, "value": michael }),
        json!({ "op": "replace", "value": { urn.clone(): michael } }),
        json!({ "op": "replace", "path": urn, "value": { "value": michael } }),
    ] {
        let patched = scim.patch(&path, patch_op(json!([operation]))).await;
        patched.assert_status(200);
        assert_eq!(
            patched.json()[ENTERPRISE]["manager"],
            manager,
            "{operation}"
        );
    }

    // The tutorial's "Add Manager": `manager`, a list of one with its `$ref`.
    let added = scim
        .patch(
            &path,
            with_ids(
                fixture("entra/add_manager"),
                &[("00aa00aa-bb11-cc22-dd33-44ee44ee44ee", &michael)],
            ),
        )
        .await;
    added.assert_status(200);
    let added = added.json();
    assert_eq!(added[ENTERPRISE]["manager"]["value"], michael);
    assert!(added.get("manager").is_none(), "{added}");
    let id: laravel::str::Uuid = added["id"].as_str().unwrap().parse().unwrap();
    let stored = cluster
        .within(&acme, async || {
            ScimUser::scoped().filter(ScimUser::id.eq(id)).first().await
        })
        .await
        .unwrap();
    assert_eq!(
        stored
            .enterprise()
            .manager
            .into_option()
            .unwrap()
            .value
            .into_option(),
        Some(michael.clone())
    );

    // And a remove of `manager` clears it.
    let removed = scim
        .patch(
            &path,
            patch_op(json!([{ "op": "Remove", "path": "manager" }])),
        )
        .await;
    removed.assert_status(200);
    assert!(
        removed.json()[ENTERPRISE].get("manager").is_none(),
        "{}",
        removed.text()
    );
}

fn url_encoded(text: &str) -> String {
    url::form_urlencoded::byte_serialize(text.as_bytes()).collect()
}
