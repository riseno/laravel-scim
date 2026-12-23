//! Tokens: issued once, kept as a hash, rotated with the old one working until its deadline, and
//! revoked, by the API and `scim:token`, out of `Debug`; and what `AuthenticateScim` refuses:
//! wrong tokens, suspended and trashed organizations, and more requests than the rate limit.

mod common;

use std::time::Duration;

use common::{assert_scim_error, cluster, cluster_with_env, provider, user_body};
use laravel::db;
use laravel::http::Method;
use laravel::testing::prelude::*;
use laravel::time::ToSpan;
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

    cluster.app().freeze_second();
    let rotated = cluster
        .run(async || ScimToken::rotate(&acme).await.unwrap())
        .await;
    let debug = format!("{rotated:?}");
    assert!(
        debug.contains("[redacted]") && !debug.contains(&rotated.plain_text_token),
        "{debug}"
    );
    // The old one works for another hour, beside the new one.
    let in_an_hour = cluster
        .run(async || laravel::now().timestamp() + 1.hour())
        .await;
    assert_eq!(rotated.old_token_expires_at, Some(in_an_hour));
    for token in [&first, &rotated.plain_text_token] {
        cluster
            .scim(0, token)
            .get("/Users")
            .await
            .assert_status(200);
    }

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

    // Zero stops the token it replaces at once, and the first with it.
    let at_once = cluster
        .run(async || {
            ScimToken::rotate(&acme)
                .keep_old_for(Duration::ZERO)
                .await
                .unwrap()
        })
        .await;
    assert_eq!(at_once.old_token_expires_at, None);
    for token in [&first, &rotated.plain_text_token] {
        assert_scim_error(
            &cluster.scim(0, token).get("/Users").await,
            401,
            None,
            "revoked or wrong",
        );
    }
    cluster
        .scim(0, &at_once.plain_text_token)
        .get("/Users")
        .await
        .assert_status(200);

    // Revoking ends the token and the old one still working.
    let overlapping = cluster
        .run(async || ScimToken::rotate(&acme).await.unwrap())
        .await;
    assert!(
        cluster
            .run(async || ScimToken::revoke(&acme).await.unwrap())
            .await
    );
    for token in [&at_once.plain_text_token, &overlapping.plain_text_token] {
        assert_scim_error(
            &cluster.scim(0, token).get("/Users").await,
            401,
            None,
            "revoked",
        );
    }
    assert!(
        cluster
            .run(async || ScimToken::of(&acme).await.unwrap())
            .await
            .is_none()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rotated_token_works_until_its_deadline() {
    let cluster = cluster(1).await;
    let (acme, old) = cluster.tenant("acme").await;
    let app = cluster.app();
    app.freeze_second();
    let new = cluster
        .run(async || {
            ScimToken::rotate(&acme)
                .keep_old_for(10.minutes())
                .await
                .unwrap()
        })
        .await;

    app.travel(599.seconds());
    cluster.scim(0, &old).get("/Users").await.assert_status(200);
    app.travel(1.second());
    assert_scim_error(
        &cluster.scim(0, &old).get("/Users").await,
        401,
        None,
        "revoked or wrong",
    );
    cluster
        .scim(0, &new.plain_text_token)
        .get("/Users")
        .await
        .assert_status(200);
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
        .assert_successful()
        .assert_error_output_contains("The old token works until");
    cluster
        .scim(0, &token)
        .get("/Users")
        .await
        .assert_status(200);
    app.command("scim:token acme --rotate --keep-old-for=0")
        .await
        .assert_successful()
        .assert_error_output_contains("The old token stopped working");
    assert_scim_error(&cluster.scim(0, &token).get("/Users").await, 401, None, "");
    app.command("scim:token acme --rotate --keep-old-for=10m")
        .await
        .assert_successful();
    app.command("scim:token acme --rotate --keep-old-for=soon")
        .await
        .assert_failed()
        .assert_error_output_contains("10m, 2h or 1d");
    app.command("scim:token acme --keep-old-for=10m")
        .await
        .assert_failed();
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
async fn a_refused_token_tells_the_identity_providers_admin_whom_to_ask() {
    let cluster = cluster(1).await;
    let refused = cluster.scim(0, "scim_stale").get("/Users").await;
    assert_scim_error(
        &refused,
        401,
        None,
        "ask the application's administrators for the organization's current SCIM token",
    );
    assert!(!refused.text().contains("laravel"), "{}", refused.text());
    // The developer's next step goes to the log.
    assert!(!common::warnings_about("laravel scim:token <organization> --rotate").is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_command_explains_itself_on_its_own_lines() {
    let cluster = cluster(1).await;
    let help = cluster.app().command("scim:token --help").await;
    help.assert_successful();
    let text = help.output();
    assert!(!text.contains("```"), "{text}");
    assert!(
        text.lines()
            .any(|line| line.trim() == "laravel scim:token acme --revoke"),
        "{text}"
    );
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
    let wait = limited
        .header("retry-after")
        .expect("a Retry-After")
        .to_owned();
    assert_scim_error(
        &limited,
        429,
        None,
        &format!("3 requests a minute for this organization: retry in {wait} second"),
    );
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
    let refused = cluster.scim(0, "scim_guess").get("/Users").await;
    let wait = refused
        .header("retry-after")
        .expect("a Retry-After")
        .to_owned();
    assert_scim_error(
        &refused,
        429,
        None,
        &format!("30 requests a minute with a wrong token: retry in {wait} second"),
    );
    cluster
        .scim(0, &globex)
        .get("/Users")
        .await
        .assert_status(200);
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_tokens_from_one_ipv6_network_share_a_limit() {
    use std::net::Ipv6Addr;

    let cluster = cluster(1).await;
    let wrong = |address: &str| {
        cluster
            .app()
            .request(Method::GET, "/scim/v2/Users")
            .token("scim_guess")
            .header("accept", "application/scim+json")
            .with_ip(address.parse::<Ipv6Addr>().unwrap())
    };
    // 30 addresses in one /64, one try each, then a 31st: all count against the network.
    for host in 0..30 {
        wrong(&format!("2001:db8:1:2::{host:x}"))
            .await
            .assert_status(401);
    }
    wrong("2001:db8:1:2:ffff::1").await.assert_status(429);
    wrong("2001:db8:1:3::1").await.assert_status(401);
}
