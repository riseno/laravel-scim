use std::fmt;
use std::ops::Deref;

use laravel::db::{self, values};
use laravel::model::model;
use laravel::time::Timestamp;
use laravel_organization::Organization;
use sha2::{Digest, Sha256};

use crate::Error;

/// An organization's SCIM token: the bearer token its identity provider sends, which names the
/// organization and nothing else. There's at most one per organization, and the database keeps
/// only its SHA-256, so [`issue`](Self::issue) and [`rotate`](Self::rotate) return it once, in a
/// [`NewScimToken`].
///
/// ```no_run
/// use laravel_scim::ScimToken;
///
/// # async fn example(acme: laravel_organization::Organization) -> laravel::Result<()> {
/// let token = ScimToken::issue(&acme).await?;
/// println!("Paste into Okta: {}", token.plain_text_token);
///
/// ScimToken::rotate(&acme).await?;    // a new token; the old one stops working at once
/// ScimToken::revoke(&acme).await?;    // no token: Acme's SCIM requests get a 401
/// # Ok(()) }
/// ```
#[model(table = "scim_tokens")]
pub struct ScimToken {
    /// The token's key.
    pub id: i64,
    /// The organization it provisions.
    pub organization_id: i64,
    /// The token's SHA-256, hex.
    #[serde(skip)]
    pub(crate) token_hash: String,
    /// When the identity provider last changed a user or group, or `None` before it has.
    pub last_provisioned_at: Option<Timestamp>,
    /// When this token was issued.
    pub created_at: Timestamp,
    /// When the row last changed.
    pub updated_at: Timestamp,
}

impl ScimToken {
    /// Issues the organization's token. An organization has one at most, so one that has a token
    /// gets [`Error::TokenExists`]: [`rotate`](Self::rotate) replaces it.
    ///
    /// ```no_run
    /// # async fn example(acme: laravel_organization::Organization) -> laravel::Result<()> {
    /// let token = laravel_scim::ScimToken::issue(&acme).await?;
    /// assert!(token.plain_text_token.starts_with("scim_"));
    /// # Ok(()) }
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::TokenExists`] when the organization has a token, even one issued at the same
    /// moment on another server: `organization_id` is unique.
    pub async fn issue(organization: &Organization) -> laravel::Result<NewScimToken> {
        let plain_text_token = new_token();
        let now = laravel::now().timestamp();
        let inserted = db::table("scim_tokens")
            .insert_or_ignore(values! {
                organization_id: organization.id,
                token_hash: hash(&plain_text_token),
                created_at: now,
                updated_at: now,
            })
            .await?;
        if inserted == 0 {
            return Err(Error::TokenExists(organization.slug.clone()).into());
        }
        NewScimToken::of(organization, plain_text_token).await
    }

    /// Issues the organization a new token in place of its current one, which stops working at
    /// once: paste the new one into the identity provider straight away. An organization without a
    /// token gets its first.
    ///
    /// ```no_run
    /// # async fn example(acme: laravel_organization::Organization) -> laravel::Result<()> {
    /// let token = laravel_scim::ScimToken::rotate(&acme).await?;
    /// # Ok(()) }
    /// ```
    ///
    /// # Errors
    ///
    /// Fails when the database does.
    pub async fn rotate(organization: &Organization) -> laravel::Result<NewScimToken> {
        let plain_text_token = new_token();
        let now = laravel::now().timestamp();
        db::table("scim_tokens")
            .upsert(
                values! {
                    organization_id: organization.id,
                    token_hash: hash(&plain_text_token),
                    created_at: now,
                    updated_at: now,
                },
                ["organization_id"],
                ["token_hash", "created_at", "updated_at"],
            )
            .await?;
        NewScimToken::of(organization, plain_text_token).await
    }

    /// Revokes the organization's token: its identity provider's requests get a `401` until a
    /// new one is issued. Returns whether there was one.
    ///
    /// ```no_run
    /// # async fn example(acme: laravel_organization::Organization) -> laravel::Result<()> {
    /// laravel_scim::ScimToken::revoke(&acme).await?;
    /// # Ok(()) }
    /// ```
    ///
    /// # Errors
    ///
    /// Fails when the database does.
    pub async fn revoke(organization: &Organization) -> laravel::Result<bool> {
        Ok(Self::query()
            .filter(Self::organization_id.eq(organization.id))
            .delete()
            .await?
            > 0)
    }

    /// The organization's token, without its text, which nobody can read back: when it was
    /// issued, and when it last provisioned anything.
    ///
    /// ```no_run
    /// # async fn example(acme: laravel_organization::Organization) -> laravel::Result<()> {
    /// if let Some(token) = laravel_scim::ScimToken::of(&acme).await? {
    ///     println!("issued {}, last used {:?}", token.created_at, token.last_provisioned_at);
    /// }
    /// # Ok(()) }
    /// ```
    ///
    /// # Errors
    ///
    /// Fails when the database does.
    pub async fn of(organization: &Organization) -> laravel::Result<Option<Self>> {
        Self::first_where(Self::organization_id.eq(organization.id)).await
    }

    /// The token whose text is `token`, by its hash.
    pub(crate) async fn find_by_token(token: &str) -> laravel::Result<Option<Self>> {
        Self::query()
            .filter(laravel::db::col("token_hash").eq(hash(token)))
            .first()
            .await
    }
}

/// A token just issued, with its text, which only this value holds: show it or hand it to the
/// identity provider now. It dereferences to the stored [`ScimToken`], and its `Debug` keeps the
/// text out of logs.
///
/// ```no_run
/// # async fn example(acme: laravel_organization::Organization) -> laravel::Result<()> {
/// let token = laravel_scim::ScimToken::issue(&acme).await?;
/// let text = token.plain_text_token.clone();
/// assert_eq!(token.organization_id, acme.id);
/// assert!(!format!("{token:?}").contains(&text));
/// # Ok(()) }
/// ```
pub struct NewScimToken {
    /// The stored token.
    pub token: ScimToken,
    /// The bearer token, `scim_` and 48 letters and digits.
    pub plain_text_token: String,
}

impl NewScimToken {
    async fn of(organization: &Organization, plain_text_token: String) -> laravel::Result<Self> {
        let token = ScimToken::of(organization).await?.ok_or_else(|| {
            laravel::Error::msg(format!(
                "the SCIM token of the organization {} disappeared",
                organization.id
            ))
        })?;
        Ok(Self {
            token,
            plain_text_token,
        })
    }
}

impl Deref for NewScimToken {
    type Target = ScimToken;

    fn deref(&self) -> &ScimToken {
        &self.token
    }
}

impl fmt::Debug for NewScimToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NewScimToken")
            .field("token", &self.token)
            .field("plain_text_token", &"[redacted]")
            .finish()
    }
}

fn new_token() -> String {
    format!("scim_{}", laravel::str::random(48))
}

pub(crate) fn hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}
