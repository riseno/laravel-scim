//! Several servers on one database, each request at the same moment on another: two membership
//! PATCHes to one group both land, two PATCHes with one `If-Match` let exactly one through, two
//! PATCHes of one user's attributes keep both, two creates of one `userName` make one user, two
//! users given one address leave it to one account, two token rotations keep both new tokens, and
//! a member deleted on one server while another removes them from their group leaves it once.

mod common;

use common::{Cluster, cluster, patch_op, user_body, user_with_email, verify_domain};
use laravel::db::{self, col};
use laravel::http::Method;
use laravel_scim::ScimToken;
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
async fn a_member_deleted_on_one_server_and_removed_on_another_leaves_once() {
    let cluster = cluster(2).await;
    let (_, token) = cluster.tenant("acme").await;
    let ids = users(&cluster, &token, "member", ROUNDS).await;
    let members: Vec<Value> = ids.iter().map(|id| json!({ "value": id })).collect();
    let group = cluster
        .scim(0, &token)
        .create_group(json!({ "displayName": "Admins", "members": members }))
        .await;
    let path = format!("/Groups/{group}");
    let (first, second) = (cluster.scim(0, &token), cluster.scim(1, &token));

    for id in &ids {
        let removal =
            patch_op(json!([{ "op": "remove", "path": format!("members[value eq \"{id}\"]") }]));
        let user = format!("/Users/{id}");
        let (a, b) = tokio::join!(first.delete(&user), second.patch(&path, removal));
        a.assert_status(204);
        b.assert_status(204);
    }
    let group = first.get(&path).await.json();
    assert_eq!(group["members"], json!([]));
    assert_eq!(group["meta"]["version"], format!("W/\"{}\"", ROUNDS + 1));
    let events = cluster.events().await;
    for id in &ids {
        let left = events
            .iter()
            .filter(|(name, event)| {
                name == "GroupMembershipChanged"
                    && event["removed"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|member| member["scim_id"] == *id)
            })
            .count();
        assert_eq!(left, 1, "{id}");
    }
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

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn two_users_given_one_address_on_two_servers_leave_it_to_one_account() {
    let cluster = cluster(2).await;
    let (acme, token) = cluster.tenant("acme").await;
    verify_domain(&cluster, &acme, "acme.test").await;
    let firsts = users(&cluster, &token, "first", ROUNDS).await;
    let seconds = users(&cluster, &token, "second", ROUNDS).await;
    let (first, second) = (cluster.scim(0, &token), cluster.scim(1, &token));

    for round in 0..ROUNDS {
        let address = format!("shared{round}@acme.test");
        let change = patch_op(
            json!([{ "op": "replace", "path": "emails[type eq \"work\"].value", "value": address }]),
        );
        let paths = [
            format!("/Users/{}", firsts[round]),
            format!("/Users/{}", seconds[round]),
        ];
        let (a, b) = tokio::join!(
            first.patch(&paths[0], change.clone()),
            second.patch(&paths[1], change),
        );
        a.assert_status(200);
        b.assert_status(200);
        let kept = [
            user_with_email(&cluster, &format!("first{round}@acme.test")).await,
            user_with_email(&cluster, &format!("second{round}@acme.test")).await,
        ];
        assert!(
            user_with_email(&cluster, &address).await.is_some(),
            "round {round}"
        );
        assert_eq!(
            kept.iter().filter(|kept| kept.is_some()).count(),
            1,
            "round {round}: the other account keeps its address"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn two_rotations_on_two_servers_keep_both_new_tokens_until_a_revocation() {
    let cluster = cluster(2).await;
    let (acme, first) = cluster.tenant("acme").await;
    let mut before = vec![first];

    for round in 0..ROUNDS {
        let (a, b) = tokio::join!(
            cluster.on(0, async || ScimToken::rotate(&acme).await.unwrap()),
            cluster.on(1, async || ScimToken::rotate(&acme).await.unwrap()),
        );
        // Each kept the token it replaced: one of the two, which works beside the other on either
        // server, and the tokens before them work nowhere.
        let tokens = [a.plain_text_token.clone(), b.plain_text_token.clone()];
        for token in &tokens {
            for server in 0..2 {
                cluster
                    .scim(server, token)
                    .get("/Users")
                    .await
                    .assert_status(200);
            }
        }
        for token in &before {
            cluster
                .scim(round % 2, token)
                .get("/Users")
                .await
                .assert_status(401);
        }
        before = tokens.to_vec();
    }

    cluster
        .on(1, async || ScimToken::revoke(&acme).await.unwrap())
        .await;
    for token in &before {
        for server in 0..2 {
            cluster
                .scim(server, token)
                .get("/Users")
                .await
                .assert_status(401);
        }
    }
}
