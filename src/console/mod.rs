//! `scim:token`, which issues, rotates and revokes an organization's token.

use laravel::console::{Console, clap};
use laravel::time::Span;
use laravel_organization::Organization;

use crate::{ScimConfig, ScimToken};

/// Issue an organization's SCIM token, which is shown once, or rotate or revoke it.
///
/// Examples:
///
///   laravel scim:token acme                               # the first token
///   laravel scim:token acme --rotate                      # a new one; the old one works an hour
///   laravel scim:token acme --rotate --keep-old-for=10m   # or 0 to stop it at once
///   laravel scim:token acme --revoke
#[derive(clap::Parser)]
#[command(name = "scim:token", verbatim_doc_comment)]
pub(crate) struct Token {
    /// The organization's slug.
    organization: String,
    /// Replace its token with a new one; the old one keeps working for an hour.
    #[arg(long, conflicts_with = "revoke")]
    rotate: bool,
    /// With --rotate, how long the old token keeps working, as 10m, 2h or 1d; 0 stops it at once.
    #[arg(long, requires = "rotate", value_name = "LENGTH", value_parser = length)]
    keep_old_for: Option<Span>,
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
            let rotation = ScimToken::rotate(&organization);
            match self.keep_old_for {
                Some(length) => rotation.keep_old_for(length).await?,
                None => rotation.await?,
            }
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
        if self.rotate {
            console.info(match token.old_token_expires_at {
                Some(until) => {
                    format!("The old token works until {until}: paste the new one before then.")
                }
                None => "The old token stopped working.".to_owned(),
            });
        }
        Ok(0)
    }
}

/// A length of time as `10m`, `2h`, `1d` or `PT1H`, or `0`.
fn length(text: &str) -> Result<Span, String> {
    if text == "0" {
        return Ok(Span::new());
    }
    text.parse()
        .map_err(|_| format!("`{text}` isn't a length of time: use one as 10m, 2h or 1d, or 0"))
}
