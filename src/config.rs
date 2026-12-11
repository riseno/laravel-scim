use laravel::config::Section;

/// The SCIM server's settings, each from the environment. `with_config` can change them:
///
/// ```no_run
/// use laravel_scim::ScimConfig;
///
/// laravel::Application::configure().with_config(|config, _| {
///     config.section_mut::<ScimConfig>().rate_limit = 1200;
/// });
/// ```
#[derive(Clone, Debug, Section)]
pub struct ScimConfig {
    /// Where the endpoints are, as the identity provider's base URL after `APP_URL`:
    /// `/scim/v2` gives `https://app.example.com/scim/v2/Users`.
    #[env("SCIM_PREFIX", default = "/scim/v2")]
    pub prefix: String,

    /// How many requests a minute each organization's identity provider may make. A first import
    /// of thousands of users comes in bursts; Okta and Entra ID wait and retry on a `429`.
    #[env("SCIM_RATE_LIMIT", default = 600)]
    pub rate_limit: u32,

    /// The most resources one page of `GET /Users` or `GET /Groups` holds, and the page size when
    /// the request names no `count`.
    #[env("SCIM_MAX_RESULTS", default = 200)]
    pub max_results: u32,
}

impl ScimConfig {
    /// The prefix as routes take it: one leading slash, none trailing.
    pub(crate) fn path(&self) -> String {
        format!("/{}", self.prefix.trim_matches('/'))
    }
}
