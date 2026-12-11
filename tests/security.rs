//! The 0.1.0 security review's attacks, each as the request a hostile identity provider, or the
//! person behind an account, would send. A customer's directory is hostile toward every other
//! customer: it may send any user, address, group, filter or PATCH.

mod common;

use std::time::Instant;

use common::{
    assert_scim_error, cluster, cluster_with, patch_op, provider, user_body, user_with_email,
    verify_domain,
};
use laravel::model::create;
use laravel_organization::prelude::*;
use laravel_scim::ScimUser;
use serde_json::{Value, json};

/// A local account someone registered themselves, as the application's sign-up makes one.
async fn registered(cluster: &common::Cluster, email: &str, verified: bool) -> common::User {
    let email = email.to_owned();
    cluster
        .run(async || {
            let verified_at = verified.then(|| laravel::now().timestamp());
            create!(common::User {
                name: "Registered",
                email: email.as_str(),
                email_verified_at: verified_at,
            })
            .await
            .unwrap()
        })
        .await
}

async fn is_member(cluster: &common::Cluster, user: &common::User, of: &Organization) -> bool {
    cluster
        .run(async || user.is_member_of(of).await.unwrap())
        .await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_scim_link_doesnt_take_an_account_whose_email_nobody_verified() {
    let cluster = cluster(1).await;
    let (acme, token) = cluster.tenant("acme").await;
    verify_domain(&cluster, &acme, "acme.test").await;
    // Mallory signs up as dana@acme.test before Dana is provisioned, and never verifies it.
    let mallory = registered(&cluster, "dana@acme.test", false).await;

    let response = cluster
        .scim(0, &token)
        .post("/Users", user_body("dana@acme.test", "dana@acme.test"))
        .await;
    assert_scim_error(
        &response,
        409,
        Some("uniqueness"),
        "its address isn't verified",
    );
    let account = user_with_email(&cluster, "dana@acme.test").await.unwrap();
    assert_eq!(account.name, "Registered");
    assert!(account.email_verified_at.is_none());
    assert!(!is_member(&cluster, &mallory, &acme).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_identity_provider_makes_no_account_outside_its_verified_domains() {
    let cluster = cluster(1).await;
    let (evil, token) = cluster.tenant("evil").await;
    verify_domain(&cluster, &evil, "evil.test").await;
    let ceo = registered(&cluster, "ceo@bigcorp.test", true).await;
    let scim = cluster.scim(0, &token);

    // Evil's directory pre-creates an account for BigCorp's CFO, whose own sign-up, or password
    // reset, would land in Evil's organization: the SCIM user is kept, with no account.
    let answer = async |email: &str| -> Value {
        let response = scim.post("/Users", user_body(email, email)).await;
        response.assert_status(201);
        let mut body = response.json();
        let id: laravel::str::Uuid = body["id"].as_str().unwrap().parse().unwrap();
        let scim_user = cluster
            .within(&evil, async || {
                ScimUser::scoped().filter(ScimUser::id.eq(id)).first().await
            })
            .await
            .unwrap();
        assert_eq!(scim_user.user_id, None, "{email}");
        body.as_object_mut()
            .unwrap()
            .retain(|key, _| key != "id" && key != "meta");
        serde_json::from_str(&body.to_string().replace(email, "someone")).unwrap()
    };
    let new = answer("cfo@bigcorp.test").await;
    assert!(
        user_with_email(&cluster, "cfo@bigcorp.test")
            .await
            .is_none()
    );

    // And whether the CEO has an account here is none of Evil's business: the answer is the same.
    assert_eq!(answer("ceo@bigcorp.test").await, new);
    assert!(!is_member(&cluster, &ceo, &evil).await);
    assert_eq!(
        user_with_email(&cluster, "ceo@bigcorp.test")
            .await
            .unwrap()
            .name,
        "Registered"
    );

    // An address on a domain the organization verifies later gets its account with the next
    // change, and its own domain works at once.
    let sam = scim
        .create_user(user_body("sam@partner.test", "sam@partner.test"))
        .await;
    assert!(
        user_with_email(&cluster, "sam@partner.test")
            .await
            .is_none()
    );
    verify_domain(&cluster, &evil, "partner.test").await;
    scim.patch(
        &format!("/Users/{sam}"),
        patch_op(json!([{ "op": "replace", "path": "title", "value": "Partner" }])),
    )
    .await
    .assert_status(200);
    let account = user_with_email(&cluster, "sam@partner.test").await.unwrap();
    assert!(is_member(&cluster, &account, &evil).await);
    scim.create_user(user_body("eve@evil.test", "eve@evil.test"))
        .await;
    assert!(user_with_email(&cluster, "eve@evil.test").await.is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_applications_own_address_mapping_cant_move_an_account_off_the_verified_domains() {
    let cluster = cluster(1).await;
    let (evil, token) = cluster.tenant("evil").await;
    verify_domain(&cluster, &evil, "evil.test").await;
    let scim = cluster.scim(0, &token);
    let eve = scim
        .create_user(user_body("eve@evil.test", "eve@evil.test"))
        .await;
    let account = user_with_email(&cluster, "eve@evil.test").await.unwrap();

    // The application's `scim_columns` takes the address from a custom attribute.
    scim.patch(
        &format!("/Users/{eve}"),
        patch_op(json!([{ "op": "add", "path": common::MAIL, "value": "ceo@bigcorp.test" }])),
    )
    .await
    .assert_status(200);
    assert!(
        user_with_email(&cluster, "ceo@bigcorp.test")
            .await
            .is_none()
    );
    assert_eq!(
        user_with_email(&cluster, "eve@evil.test").await.unwrap().id,
        account.id
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_address_that_differs_by_an_accent_is_someone_else() {
    let cluster = cluster(1).await;
    let (evil, token) = cluster.tenant("evil").await;
    // Evil verifies bigcorp.test; the victim's address is at bigcörp.test, which MySQL's default
    // collation can't tell apart from it.
    verify_domain(&cluster, &evil, "bigcorp.test").await;
    let victim = registered(&cluster, "ceo@bigcörp.test", true).await;

    // SQLite and PostgreSQL compare exactly, so the user gets an account of their own; on MySQL,
    // whose unique index can't hold both addresses, none, and the answer doesn't say why.
    let id: laravel::str::Uuid = cluster
        .scim(0, &token)
        .create_user(user_body("ceo@bigcorp.test", "ceo@bigcorp.test"))
        .await
        .parse()
        .unwrap();
    let scim_user = cluster
        .within(&evil, async || {
            ScimUser::scoped().filter(ScimUser::id.eq(id)).first().await
        })
        .await
        .unwrap();
    assert_ne!(scim_user.user_id, Some(victim.id));
    assert!(!is_member(&cluster, &victim, &evil).await);
    let victim = cluster
        .run(async || common::User::find(victim.id).await.unwrap().expect("kept"))
        .await;
    assert_eq!(
        (victim.name.as_str(), victim.email.as_str()),
        ("Registered", "ceo@bigcörp.test")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_huge_member_list_takes_linear_time() {
    let cluster = cluster(1).await;
    let (_, token) = cluster.tenant("acme").await;
    let scim = cluster.scim(0, &token);
    let ids = |n: usize| -> Value {
        (0..n)
            .map(|_| json!({ "value": laravel::str::uuid7().to_string() }))
            .collect()
    };
    let group = scim
        .create_group(json!({ "displayName": "Everyone" }))
        .await;

    // One request's members, and a PATCH whose operations add to and remove from many: each once
    // through the list, as a request that holds a server's thread for a minute is a denial of
    // service, which a timeout can't stop while it computes.
    let started = Instant::now();
    let created = scim
        .post(
            "/Groups",
            json!({ "displayName": "All", "members": ids(30_000) }),
        )
        .await;
    assert_scim_error(&created, 400, Some("invalidValue"), "No user with id");
    let patched = scim
        .patch(
            &format!("/Groups/{group}"),
            patch_op(json!([
                { "op": "add", "path": "members", "value": ids(10_000) },
                { "op": "add", "path": "members", "value": ids(10_000) },
                { "op": "remove", "path": "members", "value": ids(10_000) },
            ])),
        )
        .await;
    assert_scim_error(&patched, 400, Some("invalidValue"), "No user with id");
    let took = started.elapsed();
    assert!(took.as_secs() < 5, "{took:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_error_says_nothing_of_the_database() {
    let cluster = cluster(1).await;
    let (acme, token) = cluster.tenant("acme").await;
    verify_domain(&cluster, &acme, "acme.test").await;
    // PostgreSQL and MySQL refuse a name past the `users.name` column's 255 characters; SQLite
    // keeps it.
    let mut body = user_body("long@acme.test", "long@acme.test");
    body["displayName"] = json!("x".repeat(300));
    let response = cluster.scim(0, &token).post("/Users", body).await;
    if response.status().is_server_error() {
        assert_scim_error(&response, 500, None, "");
        assert_eq!(response.json()["detail"], "Server Error: try again later.");
    } else {
        response.assert_status(201);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_patch_writes_no_column_or_role_it_shouldnt() {
    let cluster = cluster(1).await;
    let (acme, token) = cluster.tenant("acme").await;
    let scim = cluster.scim(0, &token);
    let id = scim
        .create_user(user_body("bob@acme.test", "bob@acme.test"))
        .await;
    let before = user_with_email(&cluster, "bob@acme.test").await.unwrap();

    // Entra ID's path-less replace, whose keys are paths, and paths of their own: the account's
    // role, verification, password and the organization's owner stay as they were.
    let response = scim
        .patch(
            &format!("/Users/{id}"),
            patch_op(json!([
                { "op": "Replace", "value": {
                    "roles": [{ "value": "owner", "primary": "True" }],
                    "email_verified_at": "2026-01-01T00:00:00Z",
                    "password": "hunter2",
                    "owner_id": 1,
                    "urn:ietf:params:scim:schemas:core:2.0:User:groups": [{ "value": "Admins" }],
                    "urn:ietf:params:scim:schemas:core:2.0:User": { "meta": { "version": "W/\"9\"" } },
                } },
                { "op": "add", "path": "entitlements", "value": [{ "value": "admin" }] },
                { "op": "add", "path": "urn:ietf:params:scim:schemas:core:2.0:User:password", "value": "x" },
            ])),
        )
        .await;
    response.assert_status(200);
    let body = response.json();
    assert!(body.get("password").is_none() && body.get("groups").is_none());
    assert_eq!(body["meta"]["version"], "W/\"2\"");
    let bob = user_with_email(&cluster, "bob@acme.test").await.unwrap();
    assert_eq!(bob.email_verified_at, before.email_verified_at);
    assert!(bob.password.is_none());
    let (role, owner) = cluster
        .run(async || {
            let acme = Organization::find_or_fail(acme.id).await.unwrap();
            (bob.role_in(&acme).await.unwrap(), acme.owner_id)
        })
        .await;
    assert_eq!(role, Some(Role::Member));
    assert_eq!(owner, acme.owner_id);
}

#[tokio::test(flavor = "multi_thread")]
async fn filters_are_values_never_sql() {
    let cluster = cluster(1).await;
    let (_, token) = cluster.tenant("acme").await;
    let scim = cluster.scim(0, &token);
    scim.create_user(user_body("bjensen", "bjensen@example.test"))
        .await;
    let total = async |filter: &str| -> Value {
        let query = url::form_urlencoded::byte_serialize(filter.as_bytes()).collect::<String>();
        let response = scim.get(&format!("/Users?filter={query}")).await;
        response.assert_status(200);
        response.json()["totalResults"].clone()
    };
    for filter in [
        r#"userName eq "x' OR '1'='1""#,
        r#"userName eq "bjensen\" or userName pr""#,
        r#"userName co "%""#,
        r#"userName sw "_""#,
        r#"externalId eq "1); DROP TABLE scim_users; --""#,
        r#"emails.value eq "%@example.test""#,
        r#"emails[type eq "%"].value eq "bjensen@example.test""#,
    ] {
        assert_eq!(total(filter).await, 0, "{filter}");
    }
    assert_eq!(total(r#"userName eq "BJENSEN""#).await, 1);

    // Deep and long filters are refused before they reach the database.
    let deep = format!("{}userName pr{}", "(".repeat(500), ")".repeat(500));
    let long = vec![r#"userName eq "x""#; 2000].join(" or ");
    for filter in [deep, long] {
        let query = url::form_urlencoded::byte_serialize(filter.as_bytes()).collect::<String>();
        assert_scim_error(
            &scim.get(&format!("/Users?filter={query}")).await,
            400,
            Some("invalidFilter"),
            "",
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn group_members_and_filters_reach_no_other_organization() {
    let cluster = cluster(1).await;
    let (_, acme_token) = cluster.tenant("acme").await;
    let (_, globex_token) = cluster.tenant("globex").await;
    let (acme, globex) = (cluster.scim(0, &acme_token), cluster.scim(0, &globex_token));
    let dana = acme.create_user(user_body("dana", "dana@acme.test")).await;
    let sam = globex
        .create_user(user_body("sam", "sam@globex.test"))
        .await;
    let group = globex
        .create_group(json!({ "displayName": "Admins", "members": [{ "value": sam }] }))
        .await;
    let path = format!("/Groups/{group}");

    for (op, path_of, value) in [
        ("add", "members", json!([{ "value": dana }])),
        (
            "replace",
            "members",
            json!([{ "value": dana.to_uppercase() }]),
        ),
        (
            "add",
            "members",
            json!([{ "value": format!("urn:uuid:{dana}") }]),
        ),
    ] {
        let patch = patch_op(json!([{ "op": op, "path": path_of, "value": value }]));
        assert_scim_error(
            &globex.patch(&path, patch).await,
            400,
            Some("invalidValue"),
            "No user with id",
        );
    }
    let put = globex
        .put(
            &path,
            json!({ "displayName": "Admins", "members": [{ "value": dana }] }),
        )
        .await;
    assert_scim_error(&put, 400, Some("invalidValue"), "No user with id");
    let filter = format!("/Groups?filter=members%5Bvalue%20eq%20%22{dana}%22%5D");
    assert_eq!(globex.get(&filter).await.json()["totalResults"], 0);
    let members = globex.get(&path).await.json()["members"].clone();
    assert_eq!(members.as_array().unwrap().len(), 1, "{members}");
}

#[tokio::test(flavor = "multi_thread")]
async fn deprovisioning_never_reaches_another_organization() {
    let cluster = cluster_with(1, |_| provider().delete_deprovisioned_users()).await;
    let (acme, token) = cluster.tenant("acme").await;
    let (globex, _) = cluster.tenant("globex").await;
    verify_domain(&cluster, &acme, "acme.test").await;
    let scim = cluster.scim(0, &token);
    let dana_id = scim
        .create_user(user_body("dana@acme.test", "dana@acme.test"))
        .await;
    let dana = user_with_email(&cluster, "dana@acme.test").await.unwrap();
    // Dana joins Globex, and owns a side project, outside SCIM.
    let side = cluster
        .run(async || {
            globex.add_member(&dana, Role::Member).await.unwrap();
            create!(Organization {
                name: "Side project",
                owner_id: dana.id,
            })
            .await
            .unwrap()
        })
        .await;

    scim.delete(&format!("/Users/{dana_id}"))
        .await
        .assert_status(204);
    let kept = user_with_email(&cluster, "dana@acme.test")
        .await
        .expect("Dana's account is in Globex, so it's kept");
    assert!(!is_member(&cluster, &kept, &acme).await);
    assert!(is_member(&cluster, &kept, &globex).await);
    let side = cluster
        .run(async || Organization::find_or_fail(side.id).await.unwrap())
        .await;
    assert!(!side.trashed());
}

#[tokio::test(flavor = "multi_thread")]
async fn no_group_mapping_makes_an_owner() {
    let boot = async |role: Role| {
        let app =
            common::configure("sqlite::memory:", provider().group_role("Everyone", role)).create();
        app.boot().await.unwrap_err().to_string()
    };
    for owner in [Role::Owner, Role::custom("owner")] {
        let error = boot(owner).await;
        assert!(error.contains("transfer_ownership"), "{error}");
        assert!(
            !error.contains("OrganizationServiceProvider::roles"),
            "{error}"
        );
    }
    let error = boot(Role::custom("superadmin")).await;
    assert!(
        error.contains("OrganizationServiceProvider::roles doesn't list")
            && error.contains("admin, billing or member"),
        "{error}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn tokens_stay_out_of_answers_and_logs() {
    let cluster = cluster(1).await;
    let (_, token) = cluster.tenant("acme").await;
    let wrong = format!("{token}x");
    for token in [&token, &wrong] {
        let scim = cluster.scim(0, token);
        // A warning, a 400, a 404 and a 401.
        let answers = [
            scim.post("/Users", user_body("sam@partner.test", "sam@partner.test"))
                .await,
            scim.get("/Users?filter=title%20eq%20%22x%22").await,
            scim.get("/Users/nobody").await,
        ];
        for answer in answers {
            assert!(!answer.text().contains(&token[5..]), "{}", answer.text());
        }
    }
    assert_eq!(common::warnings_about(&token[5..]), Vec::<String>::new());
}
