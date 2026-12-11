use laravel::http::{Middleware, Next, Request, Response, header};
use laravel::rate_limit::{self, Limit};
use laravel_organization::Organization;

use crate::{Error, ScimConfig, ScimToken};

/// How many requests with a wrong token one address may make in a minute before its wrong
/// tokens get a `429`: a token can't be guessed, but each try costs a lookup.
const REFUSALS_PER_MINUTE: u32 = 30;

/// Authenticates the identity provider by its bearer token and runs the request in the token's
/// organization, so every scoped query in it reads and writes that organization's users and
/// groups alone. The provider puts it on every SCIM route; there's nothing to register.
///
/// It refuses a missing, revoked or wrong token with a `401`, an organization that is trashed with
/// a `401` too, a suspended one with a `403`, and more than `SCIM_RATE_LIMIT` requests a minute
/// from one organization with a `429` and its `Retry-After`. The rate limit counts in the default
/// cache store, so give servers a shared one, as `database` or `redis`.
#[derive(Clone, Copy, Debug, Default)]
pub struct AuthenticateScim;

impl Middleware for AuthenticateScim {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let token = match request.bearer_token() {
            Some(token) => ScimToken::find_by_token(token).await?,
            None => None,
        };
        let organization = match token {
            Some(token) => Organization::find(token.organization_id)
                .await?
                .filter(|organization| !organization.trashed()),
            None => None,
        };
        let Some(organization) = organization else {
            // Counted only for wrong tokens: identity providers share addresses between their
            // customers, so one customer's stale token mustn't hold up another's.
            let refusals = format!("laravel-scim:refused:{}", request.ip());
            rate_limit::attempt(&refusals, Limit::per_minute(REFUSALS_PER_MINUTE)).await??;
            return Err(laravel::Error::from(Error::Unauthorized)
                .with_header(header::WWW_AUTHENTICATE, "Bearer realm=\"SCIM\""));
        };
        if organization.suspended() {
            return Err(Error::Suspended(organization.name).into());
        }
        let limit = laravel::config().section::<ScimConfig>().rate_limit;
        rate_limit::attempt(
            &format!("laravel-scim:{}", organization.id),
            Limit::per_minute(limit),
        )
        .await??;
        organization
            .execute(|| async { Ok(next.run(request).await) })
            .await
    }
}
