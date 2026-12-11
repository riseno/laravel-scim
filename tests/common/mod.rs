//! The tests' application: a user model with `Provisionable` (and a `department` column the
//! enterprise extension fills), laravel-organization's organizations, a listener that records
//! every laravel-scim event, and a web page for every path no route has, as an Inertia
//! application's error page. Several instances share one database the way separate servers do:
//! each `Application` has its own pool, container and cache, and the database is the only thing
//! they share. Every test gets a database of its own, migrated for real: SQLite in a file, or one
//! on the server `TEST_DATABASE_URL` names, as CI's PostgreSQL and MySQL jobs do, created for the
//! test and dropped afterwards.

#![allow(dead_code, reason = "each test file uses some of these")]

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use laravel::auth::{Authenticatable, RememberToken};
use laravel::db::{self, Values, values};
use laravel::event::Event;
use laravel::foundation::ApplicationBuilder;
use laravel::hash::PasswordHash;
use laravel::http::{IntoResponse as _, Method, Request, StatusCode};
use laravel::model::{create, model};
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use laravel::view::Html;
use laravel_organization::Role;
use laravel_organization::{HasOrganizations, Organization, OrganizationServiceProvider};
use laravel_scim::{
    GroupCreated, GroupDeleted, GroupMembershipChanged, GroupUpdated, Provisionable,
    ScimServiceProvider, ScimToken, ScimUser, UserAccountWithheld, UserDeprovisioned,
    UserProvisioned, UserUpdated,
};
use serde_json::Value;

laravel::db::migrations!(fn migrations = "tests/migrations");

/// A user of this `userName` reaches a `UserProvisioned` listener that fails.
pub const FAILING_LISTENER: &str = "listener-fails@acme.test";

#[model]
#[derive(Authenticatable)]
pub struct User {
    pub id: i64,
    pub name: String,
    pub email: String,
    pub email_verified_at: Option<Timestamp>,
    #[serde(skip)]
    pub password: Option<PasswordHash>,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
    pub department: Option<String>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl HasOrganizations for User {}

/// A custom attribute the tests' application takes its users' address from, as an application
/// with its own mapping would.
pub const MAIL: &str = "urn:ietf:params:scim:schemas:extension:test:2.0:User:mail";

impl Provisionable for User {
    fn scim_columns(user: &ScimUser, columns: Values) -> Values {
        let columns = columns.set("department", user.enterprise().department.into_option());
        match user.attribute(MAIL).and_then(Value::as_str) {
            Some(mail) => columns.set("email", mail.to_owned()),
            None => columns,
        }
    }
}

/// Several instances of one application on one database.
pub struct Cluster {
    pub apps: Vec<Application>,
    database: Database,
}

enum Database {
    File(String),
    /// The server's URL and the database's name.
    Server(String, String),
}

impl Cluster {
    pub fn app(&self) -> &Application {
        &self.apps[0]
    }

    /// Runs `work` on instance `i`, as a command on that server would.
    pub async fn on<T>(&self, i: usize, work: impl AsyncFnOnce() -> T) -> T {
        self.apps[i % self.apps.len()].scope(work).await
    }

    /// Runs `work` on the first instance.
    pub async fn run<T>(&self, work: impl AsyncFnOnce() -> T) -> T {
        self.on(0, work).await
    }

    /// Runs `work` in the organization, on the first instance.
    pub async fn within<T>(
        &self,
        organization: &Organization,
        work: impl AsyncFnOnce() -> laravel::Result<T>,
    ) -> T {
        self.run(async || {
            organization
                .execute(|| work())
                .await
                .expect("the work succeeds")
        })
        .await
    }

    /// A SCIM client of instance `i` with the token.
    pub fn scim<'a>(&'a self, i: usize, token: &str) -> Scim<'a> {
        Scim {
            app: &self.apps[i % self.apps.len()],
            token: token.to_owned(),
        }
    }

    /// A new organization with `{slug}.test` verified, owned by a new user whose address there is
    /// verified, and its SCIM token.
    pub async fn tenant(&self, slug: &str) -> (Organization, String) {
        let tenant = self
            .run(async || {
                let owner = create!(User {
                    name: format!("{slug} owner"),
                    email: format!("owner@{slug}.test"),
                    email_verified_at: laravel::now().timestamp(),
                })
                .await
                .expect("an owner");
                let organization = create!(Organization {
                    name: slug,
                    owner_id: owner.user_id(),
                })
                .await
                .expect("an organization");
                let token = ScimToken::issue(&organization).await.expect("a token");
                (organization, token.plain_text_token.clone())
            })
            .await;
        verify_domain(self, &tenant.0, &format!("{slug}.test")).await;
        tenant
    }

    /// The events laravel-scim dispatched, as `(event, payload)`, oldest first.
    pub async fn events(&self) -> Vec<(String, Value)> {
        self.run(async || {
            let rows: Vec<(String, String)> = db::table("recorded_events")
                .select(["event", "payload"])
                .order_by("id")
                .get()
                .await
                .expect("the events");
            rows.into_iter()
                .map(|(event, payload)| (event, serde_json::from_str(&payload).expect("JSON")))
                .collect()
        })
        .await
    }

    /// The names of the events dispatched, oldest first.
    pub async fn event_names(&self) -> Vec<String> {
        self.events()
            .await
            .into_iter()
            .map(|(event, _)| event)
            .collect()
    }
}

/// A SCIM client: requests under `/scim/v2` with the token.
pub struct Scim<'a> {
    pub app: &'a Application,
    pub token: String,
}

impl Scim<'_> {
    /// A request with headers, and a JSON body when given.
    pub async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        headers: &[(&str, &str)],
    ) -> TestResponse {
        let mut request = self
            .app
            .request(method, format!("/scim/v2{path}"))
            .token(&self.token)
            .header("accept", "application/scim+json");
        for (name, value) in headers {
            request = request.header(name, value);
        }
        if let Some(body) = body {
            request = request
                .header("content-type", "application/scim+json; charset=utf-8")
                .body(body.to_string());
        }
        request.await
    }

    pub async fn get(&self, path: &str) -> TestResponse {
        self.send(Method::GET, path, None, &[]).await
    }

    pub async fn post(&self, path: &str, body: Value) -> TestResponse {
        self.send(Method::POST, path, Some(&body), &[]).await
    }

    pub async fn put(&self, path: &str, body: Value) -> TestResponse {
        self.send(Method::PUT, path, Some(&body), &[]).await
    }

    pub async fn patch(&self, path: &str, body: Value) -> TestResponse {
        self.send(Method::PATCH, path, Some(&body), &[]).await
    }

    pub async fn delete(&self, path: &str) -> TestResponse {
        self.send(Method::DELETE, path, None, &[]).await
    }

    /// Creates a user from the body; their SCIM id.
    pub async fn create_user(&self, body: Value) -> String {
        let response = self.post("/Users", body).await;
        response.assert_status(201);
        response.json()["id"].as_str().expect("an id").to_owned()
    }

    /// Creates a group from the body; its SCIM id.
    pub async fn create_group(&self, body: Value) -> String {
        let response = self.post("/Groups", body).await;
        response.assert_status(201);
        response.json()["id"].as_str().expect("an id").to_owned()
    }
}

/// A SCIM error body's `status`, `scimType` and whether `detail` holds `detail`.
pub fn assert_scim_error(
    response: &TestResponse,
    status: u16,
    scim_type: Option<&str>,
    detail: &str,
) {
    response.assert_status(status);
    response.assert_header_contains("content-type", "application/scim+json");
    let body = response.json();
    assert_eq!(
        body["schemas"][0], "urn:ietf:params:scim:api:messages:2.0:Error",
        "{body}"
    );
    assert_eq!(body["status"], status.to_string(), "{body}");
    assert_eq!(body["scimType"].as_str(), scim_type, "{body}");
    let text = body["detail"].as_str().unwrap_or_default();
    assert!(text.contains(detail), "{text:?} doesn't say {detail:?}");
}

/// A user's body as Okta and Entra ID send it.
pub fn user_body(user_name: &str, email: &str) -> Value {
    json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "userName": user_name,
        "name": { "givenName": "Test", "familyName": "User" },
        "emails": [{ "primary": true, "value": email, "type": "work" }],
        "active": true,
    })
}

/// A PatchOp of the operations.
pub fn patch_op(operations: Value) -> Value {
    json!({ "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": operations })
}

/// The JSON fixture `tests/fixtures/{name}.json`.
pub fn fixture(name: &str) -> Value {
    let path = format!("{}/tests/fixtures/{name}.json", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|_| panic!("no fixture at {path}"));
    serde_json::from_str(&text).expect("a fixture is JSON")
}

/// The fixture with each example id replaced by a real one.
pub fn with_ids(fixture: Value, ids: &[(&str, &str)]) -> Value {
    let mut text = fixture.to_string();
    for (example, id) in ids {
        text = text.replace(example, id);
    }
    serde_json::from_str(&text).expect("still JSON")
}

impl Drop for Cluster {
    fn drop(&mut self) {
        match &self.database {
            Database::File(file) => {
                for suffix in ["", "-wal", "-shm"] {
                    let _ = std::fs::remove_file(format!("{file}{suffix}"));
                }
            }
            // On a runtime of its own, as `Drop` can't await, connected to the server's own
            // database, as a database can't be dropped from inside it.
            Database::Server(server, name) => {
                let (server, name) = (server.clone(), name.clone());
                let dropped = std::thread::spawn(move || {
                    let (maintenance, sql) = if server.starts_with("postgres") {
                        (
                            "postgres",
                            format!("DROP DATABASE IF EXISTS \"{name}\" WITH (FORCE)"),
                        )
                    } else {
                        ("mysql", format!("DROP DATABASE IF EXISTS `{name}`"))
                    };
                    let app = Application::configure()
                        .for_testing(env!("CARGO_MANIFEST_DIR"))
                        .with_env("DATABASE_URL", format!("{server}/{maintenance}"))
                        .create();
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .expect("a runtime to drop the database");
                    runtime.block_on(app.scope(async || {
                        db::default_connection()?
                            .query(db::AssertSqlSafe(sql))
                            .statement()
                            .await
                    }))
                });
                if let Ok(Err(error)) = dropped.join() {
                    eprintln!("couldn't drop the test database: {error}");
                }
            }
        }
    }
}

static DATABASES: AtomicU64 = AtomicU64::new(0);

/// A new database's URL: a file for SQLite, or a database on `TEST_DATABASE_URL`'s server.
fn new_database() -> (String, Database) {
    let name = format!(
        "scim_{}_{}",
        std::process::id(),
        DATABASES.fetch_add(1, Ordering::Relaxed)
    );
    match std::env::var("TEST_DATABASE_URL") {
        Ok(url) => {
            let (server, _) = url
                .rsplit_once('/')
                .expect("TEST_DATABASE_URL names a database");
            (
                format!("{server}/{name}"),
                Database::Server(server.to_owned(), name),
            )
        }
        Err(_) => {
            let file = std::env::temp_dir().join(format!("{name}.sqlite"));
            let file = file.to_string_lossy().into_owned();
            (
                format!("sqlite://{file}?mode=rwc&journal_mode=wal&busy_timeout=20000"),
                Database::File(file),
            )
        }
    }
}

/// The tests' own role, between admin and member.
pub const BILLING: Role = Role::custom("billing");

/// The provider as most tests register it: groups `Admins` and `Billing` give `admin` and
/// `billing`.
pub fn provider() -> ScimServiceProvider<User> {
    ScimServiceProvider::<User>::new()
        .group_role("Admins", Role::Admin)
        .group_role("Billing", BILLING)
}

/// Records each event in `recorded_events`.
macro_rules! record {
    ($events:ident, $($event:ident),+) => {$(
        $events.listen(async |event: Event<$event>| {
            db::table("recorded_events")
                .insert(values! { event: stringify!($event), payload: serde_json::to_string(&*event)? })
                .await?;
            Ok::<_, laravel::Error>(())
        });
    )+};
}

/// An instance's configuration, on `url`, with `provider`.
pub fn configure(url: &str, provider: ScimServiceProvider<User>) -> ApplicationBuilder {
    let provider = std::sync::Mutex::new(Some(provider));
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("DATABASE_URL", url),
            ("DB_MAX_CONNECTIONS", "4"),
            ("CACHE_STORE", "database"),
            ("APP_URL", "https://app.test"),
        ])
        .with_migrations(migrations())
        // A page for every path no route has, in the `web` group and its session, as an
        // application's Inertia error page is.
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.fallback(async |request: Request| {
                    request.session()?.put("seen", true);
                    Ok::<_, laravel::Error>(
                        Html::raw("<h1>Not Found</h1>").with_status(StatusCode::NOT_FOUND),
                    )
                });
            });
        })
        .with_providers(move |providers| {
            providers.add(OrganizationServiceProvider::<User>::new().roles([
                Role::Owner,
                Role::Admin,
                BILLING,
                Role::Member,
            ]));
            providers.add(
                provider
                    .lock()
                    .unwrap()
                    .take()
                    .unwrap_or_else(self::provider),
            );
        })
        .with_events(|events, _| {
            record!(
                events,
                UserProvisioned,
                UserAccountWithheld,
                UserUpdated,
                UserDeprovisioned,
                GroupCreated,
                GroupUpdated,
                GroupDeleted,
                GroupMembershipChanged
            );
            events.listen(async |event: Event<UserProvisioned>| {
                if event.resource["userName"] == FAILING_LISTENER {
                    return Err(laravel::Error::msg("the listener fails"));
                }
                Ok(())
            });
        })
}

/// Every warning logged in this test binary, as lines of text.
static WARNINGS: Mutex<Vec<u8>> = Mutex::new(Vec::new());

struct Warnings;

impl std::io::Write for Warnings {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        WARNINGS.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The warnings logged so far that mention `text`, as a SCIM user's id: the tests of a binary
/// share one log, as a process has one subscriber.
pub fn warnings_about(text: &str) -> Vec<String> {
    String::from_utf8_lossy(&WARNINGS.lock().unwrap())
        .lines()
        .filter(|line| line.contains(text))
        .map(str::to_owned)
        .collect()
}

/// `n` instances on a new, migrated database, with the tests' provider.
pub async fn cluster(n: usize) -> Cluster {
    cluster_with(n, |_| provider()).await
}

/// `n` instances on a new, migrated database, each with the provider `provider(i)` gives.
pub async fn cluster_with(
    n: usize,
    provider: impl Fn(usize) -> ScimServiceProvider<User>,
) -> Cluster {
    cluster_with_env(n, provider, &[]).await
}

/// `n` instances with the provider and these environment variables.
pub async fn cluster_with_env(
    n: usize,
    provider: impl Fn(usize) -> ScimServiceProvider<User>,
    env: &[(&str, &str)],
) -> Cluster {
    static LOG: std::sync::Once = std::sync::Once::new();
    LOG.call_once(|| {
        let warnings = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_writer(|| Warnings)
            .finish();
        tracing::subscriber::set_global_default(warnings).expect("the only subscriber");
    });
    let (url, database) = new_database();
    let apps: Vec<Application> = (0..n)
        .map(|i| {
            configure(&url, provider(i))
                .with_envs(env.iter().copied())
                .create()
        })
        .collect();
    apps[0]
        .command("migrate:fresh --force")
        .await
        .assert_successful();
    Cluster { apps, database }
}

/// The local user with the email, if any.
pub async fn user_with_email(cluster: &Cluster, email: &str) -> Option<User> {
    let email = email.to_owned();
    cluster
        .run(async || {
            User::first_where(User::email.eq(email.as_str()))
                .await
                .expect("a query")
        })
        .await
}

/// Verifies `domain` for the organization, as its TXT record would.
pub async fn verify_domain(cluster: &Cluster, organization: &Organization, domain: &str) {
    let (organization, domain) = (organization.clone(), domain.to_owned());
    cluster
        .run(async || {
            let dns = laravel_organization::dns::fake();
            let mut added = organization.domains().add(&domain).await.unwrap();
            dns.publish(added.txt_record());
            assert!(added.verify().await.unwrap());
        })
        .await;
}
