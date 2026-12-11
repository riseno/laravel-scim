//! `/Users` against RFC 7644's own examples: create, read, replace, patch, delete, filters,
//! pagination, sorting, attribute selection, ETags and the error body.

mod common;

use common::{
    assert_scim_error, cluster, fixture, patch_op, user_body, user_with_email, verify_domain,
    warnings_about,
};
use laravel::http::Method;
use laravel::testing::MakesHttpRequests as _;
use laravel_organization::{HasOrganizations as _, Organization};
use serde_json::json;

#[tokio::test(flavor = "multi_thread")]
async fn the_rfc_user_is_created_read_and_replaced() {
    let cluster = cluster(1).await;
    let (acme, token) = cluster.tenant("acme").await;
    let scim = cluster.scim(0, &token);
    verify_domain(&cluster, &acme, "example.com").await;

    // RFC 7644 §3.3's create, with an email so the account has one.
    let mut body = fixture("rfc7644/s3.3_user_create_request");
    body["emails"] = json!([{ "value": "bjensen@example.com", "type": "work" }]);
    let created = scim.post("/Users", body).await;
    created.assert_status(201);
    created.assert_header_contains("content-type", "application/scim+json");
    let user = created.json();
    let id = user["id"].as_str().unwrap().to_owned();
    assert_eq!(user["userName"], "bjensen");
    assert_eq!(user["meta"]["resourceType"], "User");
    assert_eq!(user["meta"]["version"], "W/\"1\"");
    assert_eq!(
        user["meta"]["location"],
        format!("https://app.test/scim/v2/Users/{id}")
    );
    created.assert_header("location", &format!("https://app.test/scim/v2/Users/{id}"));
    created.assert_header("etag", "W/\"1\"");
    assert!(user["meta"]["created"].as_str().is_some());

    let read = scim.get(&format!("/Users/{id}")).await;
    read.assert_status(200);
    assert_eq!(read.json(), user);

    // RFC 7644 §3.5.1's replace: its `id` is ignored, `middleName` and a second email arrive.
    let replaced = scim
        .put(
            &format!("/Users/{id}"),
            fixture("rfc7644/s3.5.1_user_put_request"),
        )
        .await;
    replaced.assert_status(200);
    let replaced = replaced.json();
    assert_eq!(replaced["id"], id);
    assert_eq!(replaced["name"]["middleName"], "Jane");
    assert_eq!(replaced["emails"].as_array().unwrap().len(), 2);
    assert_eq!(replaced["meta"]["version"], "W/\"2\"");
    assert_eq!(
        replaced["active"], true,
        "a PUT without active leaves the user active"
    );

    let account = user_with_email(&cluster, "bjensen@example.com")
        .await
        .expect("an account");
    assert_eq!(account.name, "Ms. Barbara J Jensen III");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_rfc_patches_change_a_user() {
    let cluster = cluster(1).await;
    let (_, token) = cluster.tenant("acme").await;
    let scim = cluster.scim(0, &token);
    let mut body = user_body("bjensen", "bjensen@example.com");
    body["emails"] = json!([
        { "value": "bjensen@example.com", "type": "work", "primary": true },
        { "value": "babs@jensen.org", "type": "home" },
    ]);
    body["addresses"] = json!([{ "type": "work", "streetAddress": "100 Universal City Plaza" }]);
    let id = scim.create_user(body).await;
    let path = format!("/Users/{id}");

    // §3.5.2.3: replace the work address by filter.
    let response = scim
        .patch(&path, fixture("rfc7644/s3.5.2.3_replace_work_address"))
        .await;
    response.assert_status(200);
    assert_eq!(
        response.json()["addresses"][0]["streetAddress"],
        "911 Universal City Plaza"
    );
    assert_eq!(response.json()["addresses"].as_array().unwrap().len(), 1);

    // §3.5.2.3: a sub-attribute of the filtered value.
    let response = scim
        .patch(
            &path,
            fixture("rfc7644/s3.5.2.3_replace_street_address_via_filter"),
        )
        .await;
    response.assert_status(200);
    assert_eq!(
        response.json()["addresses"][0]["streetAddress"],
        "1010 Broadway Ave"
    );

    // §3.5.2.3: several attributes without a path; `nickname` keeps RFC 7643's spelling.
    let response = scim
        .patch(
            &path,
            fixture("rfc7644/s3.5.2.3_replace_multiple_attributes"),
        )
        .await;
    response.assert_status(200);
    let user = response.json();
    assert_eq!(user["nickName"], "Babs");
    assert_eq!(user["emails"][1]["type"], "home");

    // §3.5.2.1: add attributes without a path.
    let response = scim
        .patch(&path, fixture("rfc7644/s3.5.2.1_add_user_attributes"))
        .await;
    response.assert_status(200);
    let user = response.json();
    assert_eq!(user["nickName"], "Babs");
    assert!(
        user["emails"]
            .as_array()
            .unwrap()
            .iter()
            .any(|email| email["value"] == "babs@jensen.org")
    );

    // §3.5.2.2: remove the work email that ends with example.com.
    let response = scim
        .patch(&path, fixture("rfc7644/s3.5.2.2_remove_complex_attribute"))
        .await;
    response.assert_status(200);
    let emails = response.json()["emails"].clone();
    assert!(
        emails
            .as_array()
            .unwrap()
            .iter()
            .all(|email| email["type"] != "work"),
        "{emails}"
    );
    assert_eq!(response.json()["meta"]["version"], "W/\"5\"");
}

#[tokio::test(flavor = "multi_thread")]
async fn filters_pages_sorting_and_attribute_selection() {
    let cluster = cluster(1).await;
    let (_, token) = cluster.tenant("acme").await;
    let scim = cluster.scim(0, &token);
    for name in ["carol", "alice", "bob", "dave", "erin"] {
        let mut body = user_body(&format!("{name}@acme.test"), &format!("{name}@acme.test"));
        body["externalId"] = json!(format!("ext-{name}"));
        scim.create_user(body).await;
    }

    let found = scim
        .get("/Users?filter=userName%20eq%20%22BOB@ACME.TEST%22")
        .await
        .json();
    assert_eq!(found["totalResults"], 1, "userName compares without case");
    assert_eq!(found["Resources"][0]["userName"], "bob@acme.test");
    assert_eq!(
        found["schemas"][0],
        "urn:ietf:params:scim:api:messages:2.0:ListResponse"
    );

    let found = scim
        .get("/Users?filter=emails%5Btype%20eq%20%22work%22%5D.value%20eq%20%22carol@acme.test%22")
        .await
        .json();
    assert_eq!(found["totalResults"], 1);
    let found = scim
        .get("/Users?filter=externalId%20eq%20%22ext-dave%22%20or%20userName%20sw%20%22e%22")
        .await
        .json();
    assert_eq!(found["totalResults"], 2);
    let found = scim
        .get("/Users?filter=userName%20co%20%22o%22%20and%20not%20(userName%20sw%20%22b%22)")
        .await
        .json();
    assert_eq!(found["totalResults"], 1, "carol: {found}");

    let page = scim
        .get("/Users?sortBy=userName&startIndex=2&count=2")
        .await
        .json();
    assert_eq!(
        (
            page["totalResults"].clone(),
            page["startIndex"].clone(),
            page["itemsPerPage"].clone()
        ),
        (json!(5), json!(2), json!(2))
    );
    let names: Vec<&str> = page["Resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|user| user["userName"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["bob@acme.test", "carol@acme.test"]);
    let last = scim
        .get("/Users?sortBy=userName&sortOrder=descending&count=1")
        .await
        .json();
    assert_eq!(last["Resources"][0]["userName"], "erin@acme.test");
    let none = scim.get("/Users?count=0").await.json();
    assert_eq!(
        (none["totalResults"].clone(), none["Resources"].clone()),
        (json!(5), json!([]))
    );

    let only = scim
        .get("/Users?attributes=userName&filter=userName%20eq%20%22bob@acme.test%22")
        .await
        .json();
    let resource = only["Resources"][0].as_object().unwrap();
    let mut keys: Vec<&str> = resource.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["id", "schemas", "userName"]);
    let without = scim
        .get("/Users?excludedAttributes=emails,name")
        .await
        .json();
    assert!(
        without["Resources"][0].get("emails").is_none()
            && without["Resources"][0].get("userName").is_some()
    );

    assert_scim_error(
        &scim.get("/Users?filter=userName%20garbage").await,
        400,
        Some("invalidFilter"),
        "doesn't parse",
    );
    assert_scim_error(
        &scim.get("/Users?filter=title%20pr").await,
        400,
        Some("invalidFilter"),
        "filter by id, userName",
    );
    assert_scim_error(
        &scim.get("/Users?sortBy=title").await,
        400,
        Some("invalidValue"),
        "sort by id",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn etags_guard_writes_and_spare_reads() {
    let cluster = cluster(1).await;
    let (_, token) = cluster.tenant("acme").await;
    let scim = cluster.scim(0, &token);
    let id = scim
        .create_user(user_body("bjensen", "bjensen@example.com"))
        .await;
    let path = format!("/Users/{id}");

    scim.send(Method::GET, &path, None, &[("if-none-match", "W/\"1\"")])
        .await
        .assert_status(304);
    scim.send(Method::GET, &path, None, &[("if-none-match", "W/\"0\"")])
        .await
        .assert_status(200);

    let title = patch_op(json!([{ "op": "replace", "path": "title", "value": "Tour Guide" }]));
    let stale = scim
        .send(
            Method::PATCH,
            &path,
            Some(&title),
            &[("if-match", "W/\"7\"")],
        )
        .await;
    assert_scim_error(&stale, 412, None, "Read it again and retry");
    let fresh = scim
        .send(
            Method::PATCH,
            &path,
            Some(&title),
            &[("if-match", "W/\"1\"")],
        )
        .await;
    fresh.assert_status(200).assert_header("etag", "W/\"2\"");

    // The same PATCH again changes nothing, so the version stays.
    scim.patch(&path, title)
        .await
        .assert_status(200)
        .assert_header("etag", "W/\"2\"");
    assert_scim_error(
        &scim
            .send(Method::DELETE, &path, None, &[("if-match", "W/\"1\"")])
            .await,
        412,
        None,
        "changed since it was read",
    );
    scim.send(Method::DELETE, &path, None, &[("if-match", "W/\"2\"")])
        .await
        .assert_status(204);
    assert_scim_error(&scim.get(&path).await, 404, None, "No User with id");
    assert_scim_error(&scim.delete(&path).await, 404, None, "No User with id");
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_requests_get_scim_errors_that_say_what_to_do() {
    let cluster = cluster(1).await;
    let (_, token) = cluster.tenant("acme").await;
    let scim = cluster.scim(0, &token);
    let id = scim
        .create_user(user_body("bjensen", "bjensen@example.com"))
        .await;

    assert_scim_error(
        &scim
            .post("/Users", user_body("BJensen", "other@example.com"))
            .await,
        409,
        Some("uniqueness"),
        "is taken",
    );
    assert_scim_error(
        &scim
            .post(
                "/Users",
                json!({ "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"] }),
            )
            .await,
        400,
        Some("invalidValue"),
        "userName",
    );
    assert_scim_error(
        &scim.post("/Users", json!({ "userName": "nobody" })).await,
        400,
        Some("invalidValue"),
        "needs an email address",
    );
    assert_scim_error(
        &scim.post("/Users", json!([])).await,
        400,
        Some("invalidSyntax"),
        "JSON object",
    );
    assert_scim_error(
        &scim.get("/Users/not-a-scim-id").await,
        404,
        None,
        "No User with id `not-a-scim-id`",
    );
    assert_scim_error(
        &scim
            .patch(
                &format!("/Users/{id}"),
                patch_op(json!([{ "op": "replace", "path": "emails[type eq", "value": "x" }])),
            )
            .await,
        400,
        Some("invalidPath"),
        "doesn't parse",
    );
    assert_scim_error(
        &scim
            .patch(
                &format!("/Users/{id}"),
                patch_op(json!([{ "op": "replace", "path": "emails.value", "value": "x" }])),
            )
            .await,
        400,
        Some("invalidPath"),
        "emails[type eq",
    );
    assert_scim_error(&scim.get("/Nowhere").await, 404, None, "");
    assert_scim_error(
        &cluster.scim(0, "scim_wrong").get("/Users").await,
        401,
        None,
        "ask the application's administrators",
    );
    assert_scim_error(
        &cluster.app().get("/scim/v2/Users").await,
        401,
        None,
        "SCIM token is missing",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_enterprise_extension_and_custom_attributes_reach_the_account() {
    let cluster = cluster(1).await;
    let (acme, token) = cluster.tenant("acme").await;
    let scim = cluster.scim(0, &token);
    verify_domain(&cluster, &acme, "example.com").await;
    let enterprise = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
    let custom = "urn:ietf:params:scim:schemas:extension:acme:2.0:User";
    let mut body = user_body("bjensen", "bjensen@example.com");
    body["schemas"] = json!([
        "urn:ietf:params:scim:schemas:core:2.0:User",
        enterprise,
        custom
    ]);
    body[enterprise] = json!({ "department": "Tour Operations", "manager": { "value": "26118915-6090-4610-87e4-49d8ca9f808d" } });
    body[custom] = json!({ "costCenter": "4130", "badges": ["a", "b"] });
    let created = scim.post("/Users", body).await.json();
    assert_eq!(created["schemas"].as_array().unwrap().len(), 3);
    assert_eq!(
        created[custom]["badges"],
        json!(["a", "b"]),
        "a custom extension is kept as sent"
    );
    let id = created["id"].as_str().unwrap();

    let account = user_with_email(&cluster, "bjensen@example.com")
        .await
        .unwrap();
    assert_eq!(account.department.as_deref(), Some("Tour Operations"));

    let path = format!("{enterprise}:department");
    let response = scim
        .patch(
            &format!("/Users/{id}"),
            patch_op(json!([{ "op": "replace", "path": path, "value": "Finance" }])),
        )
        .await;
    response.assert_status(200);
    assert_eq!(
        response.json()[enterprise]["manager"]["value"],
        "26118915-6090-4610-87e4-49d8ca9f808d"
    );
    let account = user_with_email(&cluster, "bjensen@example.com")
        .await
        .unwrap();
    assert_eq!(account.department.as_deref(), Some("Finance"));

    let only = scim
        .get(&format!("/Users/{id}?attributes={custom}:costCenter"))
        .await
        .json();
    assert_eq!(only[custom], json!({ "costCenter": "4130" }));
    let passwordless = scim
        .patch(
            &format!("/Users/{id}"),
            patch_op(json!([{ "op": "replace", "path": "password", "value": "hunter2" }])),
        )
        .await
        .json();
    assert!(
        passwordless.get("password").is_none(),
        "a password is never kept or returned"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn deprovisioning_removes_membership_and_reactivating_restores_it() {
    let cluster = cluster(1).await;
    let (acme, token) = cluster.tenant("acme").await;
    let scim = cluster.scim(0, &token);
    let id = scim
        .create_user(user_body("dana@acme.test", "dana@acme.test"))
        .await;
    let member = async || {
        let dana = user_with_email(&cluster, "dana@acme.test").await.unwrap();
        cluster
            .run(async || dana.role_in(&acme).await.unwrap())
            .await
    };
    assert_eq!(member().await, Some(laravel_organization::Role::Member));

    let off = patch_op(json!([{ "op": "replace", "path": "active", "value": false }]));
    let response = scim.patch(&format!("/Users/{id}"), off.clone()).await;
    response.assert_status(200);
    assert_eq!(response.json()["active"], false);
    assert_eq!(member().await, None);
    let inactive = scim.get("/Users?filter=active%20eq%20false").await.json();
    assert_eq!(
        inactive["totalResults"], 1,
        "a deactivated user is still returned"
    );
    scim.patch(&format!("/Users/{id}"), off)
        .await
        .assert_status(200);

    scim.patch(
        &format!("/Users/{id}"),
        patch_op(json!([{ "op": "replace", "value": { "active": true } }])),
    )
    .await
    .assert_status(200);
    assert_eq!(member().await, Some(laravel_organization::Role::Member));

    scim.delete(&format!("/Users/{id}"))
        .await
        .assert_status(204);
    assert_eq!(member().await, None);
    assert!(
        user_with_email(&cluster, "dana@acme.test").await.is_some(),
        "the account is kept by default"
    );
    assert_eq!(
        cluster.event_names().await,
        [
            "UserProvisioned",
            "UserDeprovisioned",
            "UserProvisioned",
            "UserDeprovisioned"
        ]
    );
    let (_, provisioned) = cluster.events().await.remove(0);
    assert_eq!(provisioned["scim_id"], id);
    assert_eq!(provisioned["organization_id"], acme.id);
}

#[tokio::test(flavor = "multi_thread")]
async fn existing_accounts_are_linked_only_on_verified_domains() {
    let cluster = cluster(1).await;
    let (acme, token) = cluster.tenant("acme").await;
    let scim = cluster.scim(0, &token);
    for email in ["dana@acme.com", "eve@elsewhere.com"] {
        let email = email.to_owned();
        cluster
            .run(async || {
                laravel::model::create!(common::User {
                    name: "Existing",
                    email: email.as_str(),
                    email_verified_at: laravel::now().timestamp(),
                })
                .await
                .unwrap()
            })
            .await;
    }
    verify_domain(&cluster, &acme, "acme.com").await;

    // On Acme's verified domain: linked.
    let id = scim
        .create_user(user_body("dana@acme.com", "Dana@Acme.com"))
        .await;
    let dana = user_with_email(&cluster, "dana@acme.com").await.unwrap();
    assert!(dana.email_verified_at.is_some());
    assert_eq!(dana.name, "Test User");

    // Elsewhere: the SCIM user has no account, and the existing one is left alone.
    let eve = scim
        .create_user(user_body("eve@elsewhere.com", "eve@elsewhere.com"))
        .await;
    assert_eq!(
        user_with_email(&cluster, "eve@elsewhere.com")
            .await
            .unwrap()
            .name,
        "Existing"
    );
    let warned = warnings_about(&eve);
    assert!(
        warned
            .iter()
            .any(|line| line.contains("verifies the domain")),
        "{warned:?}"
    );

    // A new address on Acme's domain makes a new account, verified, which Acme links again after
    // a DELETE.
    let id_two = scim
        .create_user(user_body("sam@acme.com", "sam@acme.com"))
        .await;
    let sam = user_with_email(&cluster, "sam@acme.com").await.unwrap();
    assert!(sam.email_verified_at.is_some(), "Acme vouches for acme.com");
    scim.delete(&format!("/Users/{id_two}"))
        .await
        .assert_status(204);
    scim.create_user(user_body("sam@acme.com", "sam@acme.com"))
        .await;
    assert_eq!(
        user_with_email(&cluster, "sam@acme.com").await.unwrap().id,
        sam.id
    );

    // One account is one SCIM user in an organization.
    let twice = scim
        .post("/Users", user_body("dana-two", "dana@acme.com"))
        .await;
    assert_scim_error(&twice, 409, Some("uniqueness"), "already provisioned");
    let _ = id;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_user_without_an_account_is_announced_and_again_once_they_have_one() {
    let cluster = cluster(1).await;
    let (acme, token) = cluster.tenant("acme").await;
    let scim = cluster.scim(0, &token);
    let since = async |seen: &mut usize| {
        let events = cluster.events().await;
        let new = events[*seen..].to_vec();
        *seen = events.len();
        new
    };
    let mut seen = 0;

    // Created, or activated, off Acme's verified domains: stored, and announced, once.
    let sam = scim
        .create_user(user_body("sam@partner.test", "Sam@Partner.test"))
        .await;
    let events = since(&mut seen).await;
    assert_eq!(events.len(), 1, "{events:?}");
    let (name, withheld) = &events[0];
    assert_eq!(name, "UserAccountWithheld");
    assert_eq!(
        (
            &withheld["scim_id"],
            &withheld["email"],
            &withheld["organization_id"]
        ),
        (&json!(sam), &json!("sam@partner.test"), &json!(acme.id))
    );
    assert_eq!(withheld["resource"]["userName"], "sam@partner.test");
    let mut inactive = user_body("lee@partner.test", "lee@partner.test");
    inactive["active"] = json!(false);
    let lee = scim.create_user(inactive).await;
    assert_eq!(since(&mut seen).await, []);
    scim.patch(
        &format!("/Users/{lee}"),
        patch_op(json!([{ "op": "replace", "path": "active", "value": true }])),
    )
    .await
    .assert_status(200);
    let events = since(&mut seen).await;
    assert_eq!(
        (events.len(), events[0].0.as_str(), &events[0].1["scim_id"]),
        (1, "UserAccountWithheld", &json!(lee))
    );

    // A change that leaves Sam without one is an update.
    let title =
        |title: &str| patch_op(json!([{ "op": "replace", "path": "title", "value": title }]));
    scim.patch(&format!("/Users/{sam}"), title("Partner"))
        .await
        .assert_status(200);
    let events = since(&mut seen).await;
    assert_eq!(events.len(), 1);
    assert_eq!(
        (events[0].0.as_str(), &events[0].1["user_id"]),
        ("UserUpdated", &json!(null))
    );

    // Once Acme verifies the domain, the next change gives Sam an account: provisioned.
    verify_domain(&cluster, &acme, "partner.test").await;
    scim.patch(&format!("/Users/{sam}"), title("Lead"))
        .await
        .assert_status(200);
    let account = user_with_email(&cluster, "sam@partner.test").await.unwrap();
    let events = since(&mut seen).await;
    assert_eq!(events.len(), 1);
    assert_eq!(
        (events[0].0.as_str(), &events[0].1["user_id"]),
        ("UserProvisioned", &json!(account.id))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_linked_account_takes_a_new_address_only_on_a_verified_domain_and_free() {
    let cluster = cluster(1).await;
    let (acme, token) = cluster.tenant("acme").await;
    let scim = cluster.scim(0, &token);
    verify_domain(&cluster, &acme, "acme.test").await;
    cluster
        .run(async || {
            laravel::model::create!(common::User {
                name: "Taken",
                email: "taken@acme.test"
            })
            .await
            .unwrap()
        })
        .await;
    let change = |email: &str, family: &str| {
        patch_op(json!([
            { "op": "replace", "path": "emails[type eq \"work\"].value", "value": email },
            { "op": "replace", "path": "name.familyName", "value": family },
        ]))
    };

    // Acme's identity provider can't give Eve's account the address of someone at another company,
    // who would reset its password into Acme.
    let eve = scim
        .create_user(user_body("eve@acme.test", "eve@acme.test"))
        .await;
    let response = scim
        .patch(&format!("/Users/{eve}"), change("ceo@bigcorp.test", "Ceo"))
        .await;
    response.assert_status(200);
    assert_eq!(
        response.json()["emails"][0]["value"],
        "ceo@bigcorp.test",
        "the SCIM user is kept as sent"
    );
    let account = user_with_email(&cluster, "eve@acme.test").await.unwrap();
    assert_eq!(account.name, "Test Ceo", "the rest of the change applies");
    assert!(
        user_with_email(&cluster, "ceo@bigcorp.test")
            .await
            .is_none()
    );
    let warned = warnings_about(&eve);
    assert!(
        warned.iter().any(|line| line.contains("verify the domain")),
        "{warned:?}"
    );

    // Dana's on Acme's domain, but the address she's given is another account's.
    let dana = scim
        .create_user(user_body("dana@acme.test", "dana@acme.test"))
        .await;
    scim.patch(
        &format!("/Users/{dana}"),
        change("taken@acme.test", "Jensen"),
    )
    .await
    .assert_status(200);
    let account = user_with_email(&cluster, "dana@acme.test").await.unwrap();
    assert_eq!(account.name, "Test Jensen");
    assert_eq!(
        user_with_email(&cluster, "taken@acme.test")
            .await
            .unwrap()
            .name,
        "Taken"
    );
    let warned = warnings_about(&dana);
    assert!(
        warned.iter().any(|line| line.contains("another account")),
        "{warned:?}"
    );

    // A free address on the verified domain applies, verified; and once Acme verifies
    // bigcorp.test, Eve's next change takes the address she was sent.
    scim.patch(
        &format!("/Users/{dana}"),
        change("dana.jensen@acme.test", "Jensen"),
    )
    .await
    .assert_status(200);
    let moved = user_with_email(&cluster, "dana.jensen@acme.test")
        .await
        .unwrap();
    assert_eq!(moved.id, account.id);
    assert!(moved.email_verified_at.is_some());
    verify_domain(&cluster, &acme, "bigcorp.test").await;
    scim.patch(
        &format!("/Users/{eve}"),
        patch_op(json!([{ "op": "replace", "path": "title", "value": "CEO" }])),
    )
    .await
    .assert_status(200);
    assert!(
        user_with_email(&cluster, "ceo@bigcorp.test")
            .await
            .is_some()
    );

    // No address at all leaves the account's.
    let sam = scim.create_user(user_body("sam", "sam@acme.test")).await;
    scim.patch(
        &format!("/Users/{sam}"),
        patch_op(json!([{ "op": "remove", "path": "emails" }])),
    )
    .await
    .assert_status(200);
    assert!(user_with_email(&cluster, "sam@acme.test").await.is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn deleting_accounts_deletes_only_those_scim_made_and_owners_hand_over() {
    let cluster =
        common::cluster_with(1, |_| common::provider().delete_deprovisioned_users()).await;
    let (acme, token) = cluster.tenant("acme").await;
    let scim = cluster.scim(0, &token);
    verify_domain(&cluster, &acme, "acme.test").await;

    // The owner's own account is linked on the verified domain, so it stays.
    let owner_id = scim
        .create_user(user_body("owner@acme.test", "owner@acme.test"))
        .await;
    let made = scim
        .create_user(user_body("new@acme.test", "new@acme.test"))
        .await;
    scim.create_user(user_body("member@acme.test", "member@acme.test"))
        .await;
    let admin = scim
        .create_user(user_body("admin@acme.test", "admin@acme.test"))
        .await;
    let admins = scim
        .create_group(json!({ "displayName": "Admins", "members": [{ "value": admin }] }))
        .await;
    let _ = admins;

    scim.delete(&format!("/Users/{made}"))
        .await
        .assert_status(204);
    assert!(
        user_with_email(&cluster, "new@acme.test").await.is_none(),
        "SCIM made it, so it's deleted"
    );
    let (_, deprovisioned) = cluster
        .events()
        .await
        .into_iter()
        .rev()
        .find(|(name, _)| name == "UserDeprovisioned")
        .unwrap();
    assert_eq!(deprovisioned["account_deleted"], true);

    // The owner is deprovisioned: the admin takes the organization over, not the member who joined
    // first, and the owner's account, which existed before SCIM, is kept.
    scim.patch(
        &format!("/Users/{owner_id}"),
        patch_op(json!([{ "op": "replace", "path": "active", "value": false }])),
    )
    .await
    .assert_status(200);
    let owner = user_with_email(&cluster, "owner@acme.test")
        .await
        .expect("kept");
    let admin_user = user_with_email(&cluster, "admin@acme.test").await.unwrap();
    let organization: Organization = cluster
        .run(async || Organization::find_or_fail(acme.id).await.unwrap())
        .await;
    assert_eq!(organization.owner_id, admin_user.id);
    assert_eq!(
        cluster
            .run(async || owner.role_in(&organization).await.unwrap())
            .await,
        None
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_alone_in_the_organization_stays_its_owner() {
    let cluster = cluster(1).await;
    let (acme, token) = cluster.tenant("acme").await;
    let scim = cluster.scim(0, &token);
    verify_domain(&cluster, &acme, "acme.test").await;
    let owner = scim
        .create_user(user_body("owner@acme.test", "owner@acme.test"))
        .await;

    let off = patch_op(json!([{ "op": "replace", "path": "active", "value": false }]));
    let response = scim.patch(&format!("/Users/{owner}"), off).await;
    response.assert_status(200);
    assert_eq!(response.json()["active"], false);
    let organization: Organization = cluster
        .run(async || Organization::find_or_fail(acme.id).await.unwrap())
        .await;
    assert_eq!(organization.owner_id, acme.owner_id);
    assert_eq!(
        cluster.event_names().await,
        ["UserProvisioned", "UserUpdated"],
        "the owner keeps access, so it isn't a deprovisioning"
    );
    let warned = warnings_about(&owner);
    assert!(
        warned
            .iter()
            .any(|line| line.contains("they stay its owner: transfer ownership")),
        "{warned:?}"
    );

    // Reactivated, then deleted: the SCIM user is gone, and the owner still owns Acme.
    scim.patch(
        &format!("/Users/{owner}"),
        patch_op(json!([{ "op": "replace", "path": "active", "value": true }])),
    )
    .await
    .assert_status(200);
    scim.delete(&format!("/Users/{owner}"))
        .await
        .assert_status(204);
    scim.get(&format!("/Users/{owner}"))
        .await
        .assert_status(404);
    let organization: Organization = cluster
        .run(async || Organization::find_or_fail(acme.id).await.unwrap())
        .await;
    assert_eq!(organization.owner_id, acme.owner_id);
    assert_eq!(warnings_about(&owner).len(), 2, "warned again");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_with_only_plain_members_stays_its_owner() {
    let cluster = cluster(1).await;
    let (acme, token) = cluster.tenant("acme").await;
    let scim = cluster.scim(0, &token);
    verify_domain(&cluster, &acme, "acme.test").await;
    let owner = scim
        .create_user(user_body("owner@acme.test", "owner@acme.test"))
        .await;
    scim.create_user(user_body("sam@acme.test", "sam@acme.test"))
        .await;

    let off = patch_op(json!([{ "op": "replace", "path": "active", "value": false }]));
    let response = scim.patch(&format!("/Users/{owner}"), off).await;
    response.assert_status(200);
    assert_eq!(response.json()["active"], false);
    let organization: Organization = cluster
        .run(async || Organization::find_or_fail(acme.id).await.unwrap())
        .await;
    assert_eq!(
        organization.owner_id, acme.owner_id,
        "a member can't inherit"
    );
    let sam = user_with_email(&cluster, "sam@acme.test").await.unwrap();
    assert_eq!(
        cluster
            .run(async || sam.role_in(&organization).await.unwrap())
            .await,
        Some(laravel_organization::Role::Member)
    );
    assert_eq!(
        cluster.event_names().await,
        ["UserProvisioned", "UserProvisioned", "UserUpdated"]
    );
    let warned = warnings_about(&owner);
    assert!(
        warned
            .iter()
            .any(|line| line.contains("nobody else in it is an admin")
                && line.contains(&format!("organization={}", acme.id))),
        "{warned:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failing_listener_doesnt_fail_the_provisioning() {
    let cluster = cluster(1).await;
    let (_, token) = cluster.tenant("acme").await;
    let scim = cluster.scim(0, &token);
    let email = common::FAILING_LISTENER;
    scim.post("/Users", user_body(email, email))
        .await
        .assert_status(201);
    assert!(user_with_email(&cluster, email).await.is_some());
    assert_eq!(
        cluster.event_names().await,
        ["UserProvisioned"],
        "the other listeners ran"
    );
}
