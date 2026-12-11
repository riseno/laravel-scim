use std::marker::PhantomData;

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;
use laravel_organization::{OrganizationConfig, Role};

use crate::console::Token;
use crate::error::listed;
use crate::http::{error_body, routes::routes};
use crate::models::provisioning::Provisioning;
use crate::{Error, Provisionable, ScimConfig};

laravel::db::migrations!(fn migrations = "database/migrations");

/// Makes the application a SCIM 2.0 service provider for its user type: the endpoints under
/// `SCIM_PREFIX` behind [`AuthenticateScim`](crate::AuthenticateScim), the migrations,
/// `scim:token`, and SCIM error bodies. Register it after laravel-organization's provider:
///
/// ```no_run
/// use laravel::Application;
/// use laravel_organization::OrganizationServiceProvider;
/// use laravel_scim::ScimServiceProvider;
/// # use laravel::model::model;
/// # #[model] #[derive(laravel::auth::Authenticatable)] pub struct User { pub id: i64, pub email: String, #[serde(skip)] pub password: Option<laravel::hash::PasswordHash>, #[serde(skip)] pub remember_token: Option<laravel::auth::RememberToken> }
/// # impl laravel_organization::HasOrganizations for User {}
/// # impl laravel_scim::Provisionable for User {}
///
/// Application::configure().with_providers(|providers| {
///     providers.add(OrganizationServiceProvider::<User>::new());
///     providers.add(ScimServiceProvider::<User>::new());
/// });
/// ```
pub struct ScimServiceProvider<U> {
    group_roles: Vec<(String, Role)>,
    delete_deprovisioned: bool,
    users: PhantomData<fn() -> U>,
}

impl<U: Provisionable> ScimServiceProvider<U> {
    /// The provider: provisioned users join as `member`, and deprovisioned users keep their
    /// accounts.
    ///
    /// ```no_run
    /// # use laravel::model::model;
    /// # #[model] pub struct User { pub id: i64, pub email: String }
    /// # impl laravel_organization::HasOrganizations for User {}
    /// # impl laravel_scim::Provisionable for User {}
    /// let provider = laravel_scim::ScimServiceProvider::<User>::new();
    /// ```
    #[must_use]
    pub const fn new() -> Self {
        Self {
            group_roles: Vec::new(),
            delete_deprovisioned: false,
            users: PhantomData,
        }
    }

    /// Gives members of the SCIM group named `group` laravel-organization's `role`, as
    /// laravel-workos's `group_role` does. The first mapping that names one of a user's groups
    /// decides their role, so list the strongest first; a user in none gets `member`. Names
    /// compare without case.
    ///
    /// ```no_run
    /// use laravel_organization::Role;
    /// # use laravel::model::model;
    /// # #[model] pub struct User { pub id: i64, pub email: String }
    /// # impl laravel_organization::HasOrganizations for User {}
    /// # impl laravel_scim::Provisionable for User {}
    ///
    /// const BILLING: Role = Role::custom("billing");
    ///
    /// let provider = laravel_scim::ScimServiceProvider::<User>::new()
    ///     .group_role("IT Admins", Role::Admin)
    ///     .group_role("Finance", BILLING);
    /// ```
    ///
    /// With a mapping, the identity provider's groups decide members' roles; without any, members
    /// join as `member` and their roles are the application's to change. The owner keeps
    /// ownership either way. The application doesn't boot when `role` isn't one that
    /// `OrganizationServiceProvider::roles` lists, or is the owner, which no group gives.
    #[must_use]
    pub fn group_role(mut self, group: &str, role: impl Into<Role>) -> Self {
        self.group_roles.push((group.to_owned(), role.into()));
        self
    }

    /// Deletes a deprovisioned user's account too, when this organization's SCIM made it and it
    /// belongs to no other organization; an account that existed before SCIM linked it is kept.
    /// Off by default: deprovisioning takes the user out of the organization and keeps the
    /// account.
    ///
    /// ```no_run
    /// # use laravel::model::model;
    /// # #[model] pub struct User { pub id: i64, pub email: String }
    /// # impl laravel_organization::HasOrganizations for User {}
    /// # impl laravel_scim::Provisionable for User {}
    /// let provider = laravel_scim::ScimServiceProvider::<User>::new().delete_deprovisioned_users();
    /// ```
    #[must_use]
    pub const fn delete_deprovisioned_users(mut self) -> Self {
        self.delete_deprovisioned = true;
        self
    }
}

impl<U: Provisionable> Default for ScimServiceProvider<U> {
    fn default() -> Self {
        Self::new()
    }
}

impl<U: Provisionable> ServiceProvider for ScimServiceProvider<U> {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.instance(Provisioning {
            group_roles: self.group_roles.clone(),
            delete_deprovisioned: self.delete_deprovisioned,
        });
        app.migrations().add(migrations());
        let prefix = app.config().section::<ScimConfig>().path();
        app.routing()
            .routes(move |route| routes::<U>(route, &prefix));
        app.commands().add::<Token>();
        app.errors().respond(error_body);
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let config = app.config();
        let scim = config.section::<ScimConfig>();
        if scim.path() == "/" || scim.rate_limit == 0 || scim.max_results == 0 {
            return Err(Error::InvalidConfig(
                "SCIM_PREFIX needs a path, as /scim/v2, and SCIM_RATE_LIMIT and SCIM_MAX_RESULTS a number above 0".into(),
            )
            .into());
        }
        let roles = &config.section::<OrganizationConfig>().roles;
        let assignable: Vec<&str> = roles
            .iter()
            .filter(|role| **role != Role::Owner)
            .map(|role| role.name())
            .collect();
        for (group, role) in &self.group_roles {
            let mapping = format!("group_role(\"{group}\", {role})");
            if *role == Role::Owner {
                return Err(Error::InvalidConfig(format!(
                    "{mapping} maps a group to the owner, which no group gives: an organization has one owner, who changes only with Organization::transfer_ownership. Map the group to {}",
                    listed(&assignable, "or")
                ))
                .into());
            }
            if !roles.contains(role) {
                return Err(Error::InvalidConfig(format!(
                    "{mapping} names a role OrganizationServiceProvider::roles doesn't list: add it there, or map the group to {}",
                    listed(&assignable, "or")
                ))
                .into());
            }
        }
        Ok(())
    }
}
