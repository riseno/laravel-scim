//! Several servers on one database, each request at the same moment on another: two membership
//! PATCHes to one group both land, two PATCHes with one `If-Match` let exactly one through, two
//! PATCHes of one user's attributes keep both, and two creates of one `userName` make one user.

mod common;

use common::{Cluster, cluster, patch_op, user_body};
use laravel::db::{self, col};
use laravel::http::Method;
use serde_json::{Value, json};

const ROUNDS: usize = 10;

async fn users(cluster: &Cluster, token: &str, prefix: &str, n: usize) -> Vec<String> {
    let scim = cluster.scim(0, token);
    let mut ids = Vec::new();
    for i in 0..n {
        let email = format!("{prefix}{i}@acme.test");
        ids.push(scim.create_user(user_body(&email, &email)).await);
    }
    ids
}

fn add(member: &str) -> Value {
    patch_op(json!([{ "op": "add", "path": "members", "value": [{ "value": member }] }]))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn two_membership_patches_to_one_group_on_two_servers_both_land() {
    let cluster = cluster(2).await;
    let (_, token) = cluster.tenant("acme").await;
    let ids = users(&cluster, &token, "member", ROUNDS * 2).await;
    let group = cluster
        .scim(0, &token)
        .create_group(json!({ "displayName": "Admins" }))
        .await;
    let path = format!("/Groups/{group}");
    let (first, second) = (cluster.scim(0, &token), cluster.scim(1, &token));

    for round in 0..ROUNDS {
        let (a, b) = tokio::join!(
            first.patch(&path, add(&ids[round * 2])),
            second.patch(&path, add(&ids[round * 2 + 1])),
        );
        a.assert_status(204);
        b.assert_status(204);
    }
    let group = first.get(&path).await.json();
    assert_eq!(group["members"].as_array().unwrap().len(), ROUNDS * 2);
    assert_eq!(
        group["meta"]["version"],
        format!("W/\"{}\"", ROUNDS * 2 + 1)
    );
    let changes = cluster
        .event_names()
        .await
        .into_iter()
        .filter(|name| name == "GroupMembershipChanged")
        .count();
    assert_eq!(changes, ROUNDS * 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn two_patches_with_one_etag_on_two_servers_let_one_through() {
    let cluster = cluster(2).await;
    let (_, token) = cluster.tenant("acme").await;
    let ids = users(&cluster, &token, "member", ROUNDS).await;
    let group = cluster
        .scim(0, &token)
        .create_group(json!({ "displayName": "Admins" }))
        .await;
    let path = format!("/Groups/{group}");
    let (first, second) = (cluster.scim(0, &token), cluster.scim(1, &token));

    for (round, id) in ids.iter().enumerate() {
        let version = first.get(&path).await.json()["meta"]["version"]
            .as_str()
            .unwrap()
            .to_owned();
        let headers = [("if-match", version.as_str())];
        let (added, renamed) = (
            add(id),
            patch_op(
                json!([{ "op": "replace", "path": "displayName", "value": format!("Admins {round}") }]),
            ),
        );
        let (a, b) = tokio::join!(
            first.send(Method::PATCH, &path, Some(&added), &headers),
            second.send(Method::PATCH, &path, Some(&renamed), &headers),
        );
        let mut statuses = [a.status().as_u16(), b.status().as_u16()];
        statuses.sort_unstable();
        assert_eq!(statuses, [204, 412], "round {round}");
    }

    // A user PATCH and PUT with the same stale ETag: one wins, one is told to read again.
    let user = cluster
        .scim(0, &token)
        .create_user(user_body("dana@acme.test", "dana@acme.test"))
        .await;
    let path = format!("/Users/{user}");
    for round in 0..ROUNDS {
        let version = first.get(&path).await.json()["meta"]["version"]
            .as_str()
            .unwrap()
            .to_owned();
        let headers = [("if-match", version.as_str())];
        let title = |who: &str| {
            patch_op(
                json!([{ "op": "replace", "path": "title", "value": format!("{who} {round}") }]),
            )
        };
        let (one, other) = (title("first"), title("second"));
        let (a, b) = tokio::join!(
            first.send(Method::PATCH, &path, Some(&one), &headers),
            second.send(Method::PATCH, &path, Some(&other), &headers),
        );
        let mut statuses = [a.status().as_u16(), b.status().as_u16()];
        statuses.sort_unstable();
        assert_eq!(statuses, [200, 412], "round {round}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn two_patches_of_one_user_on_two_servers_keep_both_changes() {
    let cluster = cluster(2).await;
    let (_, token) = cluster.tenant("acme").await;
    let user = cluster
        .scim(0, &token)
        .create_user(user_body("dana@acme.test", "dana@acme.test"))
        .await;
    let path = format!("/Users/{user}");
    let (first, second) = (cluster.scim(0, &token), cluster.scim(1, &token));

    for round in 0..ROUNDS {
        let (a, b) = tokio::join!(
            first.patch(&path, patch_op(json!([{ "op": "replace", "path": "title", "value": format!("Title {round}") }]))),
            second.patch(&path, patch_op(json!([{ "op": "replace", "path": "nickName", "value": format!("Nick {round}") }]))),
        );
        a.assert_status(200);
        b.assert_status(200);
        let user = first.get(&path).await.json();
        assert_eq!(
            (user["title"].clone(), user["nickName"].clone()),
            (
                json!(format!("Title {round}")),
                json!(format!("Nick {round}"))
            )
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn two_creates_of_one_user_on_two_servers_make_one() {
    let cluster = cluster(2).await;
    let (_, token) = cluster.tenant("acme").await;
    let (first, second) = (cluster.scim(0, &token), cluster.scim(1, &token));

    for round in 0..ROUNDS {
        let email = format!("person{round}@acme.test");
        let (a, b) = tokio::join!(
            first.post("/Users", user_body(&email, &email)),
            second.post("/Users", user_body(&email, &email))
        );
        let mut statuses = [a.status().as_u16(), b.status().as_u16()];
        statuses.sort_unstable();
        assert_eq!(statuses, [201, 409], "round {round}");
        let (scim_users, accounts) = cluster
            .run(async || {
                // Every organization's, on purpose: the scoping guard refuses the query otherwise.
                let scim_users = laravel_organization::without_organization_scope(async {
                    db::table("scim_users")
                        .filter(col("user_name_key").eq(email.as_str()))
                        .count()
                        .await
                })
                .await
                .unwrap();
                let accounts = db::table("users")
                    .filter(col("email").eq(email.as_str()))
                    .count()
                    .await
                    .unwrap();
                (scim_users, accounts)
            })
            .await;
        assert_eq!((scim_users, accounts), (1, 1), "round {round}");
    }
}
