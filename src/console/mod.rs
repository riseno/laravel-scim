//! `scim:token`, which issues, rotates and revokes an organization's token.

use laravel::console::{Console, clap};
use laravel_organization::Organization;

use crate::{ScimConfig, ScimToken};

/// Issue an organization's SCIM token, which is shown once, or rotate or revoke it.
///
/// ```shell
/// laravel scim:token acme            # the first token
/// laravel scim:token acme --rotate   # a new one; the old one stops working
/// laravel scim:token acme --revoke
/// ```
#[derive(clap::Parser)]
#[command(name = "scim:token")]
pub(crate) struct Token {
    /// The organization's slug.
    organization: String,
    /// Replace its token with a new one; the old one stops working at once.
    #[arg(long, conflicts_with = "revoke")]
    rotate: bool,
    /// Revoke its token: its identity provider's requests are refused from now on.
    #[arg(long)]
    revoke: bool,
}

#[laravel::console::command]
impl Token {
    async fn handle(self, console: &mut Console) -> laravel::Result<u8> {
        let Some(organization) =
            Organization::first_where(Organization::slug.eq(self.organization.as_str())).await?
        else {
            console.error(format!(
                "No organization has the slug `{}`: `laravel organization:list` lists them.",
                self.organization
            ));
            return Ok(1);
        };
        if self.revoke {
            if ScimToken::revoke(&organization).await? {
                console.success(format!("{}'s SCIM token is revoked.", organization.name));
            } else {
                console.info(format!("{} has no SCIM token.", organization.name));
            }
            return Ok(0);
        }
        let token = if self.rotate {
            ScimToken::rotate(&organization).await?
        } else {
            ScimToken::issue(&organization).await?
        };
        let prefix = laravel::config().section::<ScimConfig>().path();
        console.success(format!(
            "{}'s SCIM token, shown this once:",
            organization.name
        ));
        console.line(&token.plain_text_token);
        console.line(format!(
            "Give the identity provider this token and the base URL {}.",
            laravel::url::to(&prefix)
        ));
        Ok(0)
    }
}
