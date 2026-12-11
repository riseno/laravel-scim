//! Tokens: issued once, kept as a hash, rotated and revoked, by the API and `scim:token`, out of
//! `Debug`; and what `AuthenticateScim` refuses: wrong tokens, suspended and trashed
//! organizations, and more requests than the rate limit.

mod common;

use common::{assert_scim_error, cluster, cluster_with_env, provider, user_body};
use laravel::db;
use laravel::testing::prelude::*;
use laravel_scim::ScimToken;

#[tokio::test(flavor = "multi_thread")]
async fn tokens_are_issued_once_rotated_and_revoked() {
    let cluster = cluster(1).await;
    let (acme, first) = cluster.tenant("acme").await;
    cluster
        .scim(0, &first)
        .get("/Users")
        .await
        .assert_status(200);

    let (again, stored) = cluster
        .run(async || {
            let again = ScimToken::issue(&acme).await.unwrap_err();
            let stored: String = db::table("scim_tokens")
                .value("token_hash")
                .await
                .unwrap()
                .unwrap();
            (again.to_string(), stored)
        })
        .await;
    assert!(again.contains("scim:token acme --rotate"), "{again}");
    assert!(first.starts_with("scim_") && first.len() == 53);
    assert_ne!(stored, first, "the table keeps a hash");
    assert!(!stored.contains(&first[5..]));

    let rotated = cluster
        .run(async || ScimToken::rotate(&acme).await.unwrap())
        .await;
    let debug = format!("{rotated:?}");
    assert!(
        debug.contains("[redacted]") && !debug.contains(&rotated.plain_text_token),
        "{debug}"
    );
    assert_scim_error(
        &cluster.scim(0, &first).get("/Users").await,
        401,
        None,
        "revoked or wrong",
    );
    cluster
        .scim(0, &rotated.plain_text_token)
        .get("/Users")
        .await
        .assert_status(200);

    // A write records when the identity provider last provisioned.
    assert!(
        cluster
            .run(async || ScimToken::of(&acme)
                .await
                .unwrap()
                .unwrap()
                .last_provisioned_at)
            .await
            .is_none()
    );
    cluster
        .scim(0, &rotated.plain_text_token)
        .create_user(user_body("dana@acme.test", "dana@acme.test"))
        .await;
    assert!(
        cluster
            .run(async || ScimToken::of(&acme)
                .await
                .unwrap()
                .unwrap()
                .last_provisioned_at)
            .await
            .is_some()
    );

    assert!(
        cluster
            .run(async || ScimToken::revoke(&acme).await.unwrap())
            .await
    );
    assert_scim_error(
        &cluster
            .scim(0, &rotated.plain_text_token)
            .get("/Users")
            .await,
        401,
        None,
        "revoked",
    );
    assert!(
        cluster
            .run(async || ScimToken::of(&acme).await.unwrap())
            .await
            .is_none()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_command_issues_rotates_and_revokes() {
    let cluster = cluster(1).await;
    let (acme, _) = cluster.tenant("acme").await;
    cluster
        .run(async || ScimToken::revoke(&acme).await.unwrap())
        .await;
    let app = cluster.app();

    let issued = app.command("scim:token acme").await;
    issued
        .assert_successful()
        .assert_error_output_contains("shown this once")
        .assert_output_contains("https://app.test/scim/v2");
    let token = issued
        .output()
        .lines()
        .find(|line| line.trim().starts_with("scim_"))
        .unwrap()
        .trim()
        .to_owned();
    cluster
        .scim(0, &token)
        .get("/ServiceProviderConfig")
        .await
        .assert_status(200);

    app.command("scim:token acme").await.assert_failed();
    app.command("scim:token acme --rotate")
        .await
        .assert_successful();
    assert_scim_error(&cluster.scim(0, &token).get("/Users").await, 401, None, "");
    app.command("scim:token acme --revoke")
        .await
        .assert_successful()
        .assert_error_output_contains("revoked");
    app.command("scim:token nobody")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("organization:list");
}

#[tokio::test(flavor = "multi_thread")]
async fn suspended_and_trashed_organizations_are_refused() {
    let cluster = cluster(1).await;
    let (mut acme, token) = cluster.tenant("acme").await;
    let scim = cluster.scim(0, &token);

    cluster.run(async || acme.suspend().await.unwrap()).await;
    assert_scim_error(&scim.get("/Users").await, 403, None, "is suspended");
    cluster.run(async || acme.unsuspend().await.unwrap()).await;
    scim.get("/Users").await.assert_status(200);
    cluster.run(async || acme.trash().await.unwrap()).await;
    assert_scim_error(&scim.get("/Users").await, 401, None, "");
}

#[tokio::test(flavor = "multi_thread")]
async fn each_organization_has_its_rate_limit() {
    let cluster = cluster_with_env(1, |_| provider(), &[("SCIM_RATE_LIMIT", "3")]).await;
    let (_, acme) = cluster.tenant("acme").await;
    let (_, globex) = cluster.tenant("globex").await;
    for _ in 0..3 {
        cluster
            .scim(0, &acme)
            .get("/Users")
            .await
            .assert_status(200);
    }
    let limited = cluster.scim(0, &acme).get("/Users").await;
    assert_scim_error(&limited, 429, None, "");
    limited.assert_header_present("retry-after");
    cluster
        .scim(0, &globex)
        .get("/Users")
        .await
        .assert_status(200);

    // Wrong tokens from one address get a 429 after 30; a right one from it still works.
    for _ in 0..30 {
        cluster
            .scim(0, "scim_guess")
            .get("/Users")
            .await
            .assert_status(401);
    }
    assert_scim_error(
        &cluster.scim(0, "scim_guess").get("/Users").await,
        429,
        None,
        "",
    );
    cluster
        .scim(0, &globex)
        .get("/Users")
        .await
        .assert_status(200);
}
