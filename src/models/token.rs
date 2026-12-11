use std::fmt;
use std::future::{Future, IntoFuture};
use std::ops::Deref;
use std::pin::Pin;
use std::time::Duration;

use laravel::db::{self, Values, col, values};
use laravel::model::model;
use laravel::time::{Dates as _, ExactDuration, Timestamp};
use laravel_organization::Organization;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq as _;

use crate::Error;

/// How long a rotated token keeps working unless the rotation says otherwise: time to paste the
/// new one into the identity provider.
const KEEP_OLD_FOR: Duration = Duration::from_secs(60 * 60);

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
/// ScimToken::rotate(&acme).await?;    // a new token; the old one works for another hour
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
    /// The SHA-256 of the token this one replaced, while that one may still work.
    #[serde(skip)]
    pub(crate) old_token_hash: Option<String>,
    /// When the token this one replaced stops working, or `None` when it stopped at the rotation.
    /// It's in the past once it has stopped.
    pub old_token_expires_at: Option<Timestamp>,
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

    /// Issues the organization a new token in place of its current one. The old one keeps working
    /// for an hour, so the identity provider's requests don't fail while someone pastes the new one
    /// into it; [`keep_old_for`](PendingRotation::keep_old_for) changes how long, and zero stops it
    /// at once, as for a token that leaked. Rotating again ends the old one, and
    /// [`revoke`](Self::revoke) ends both. An organization without a token gets its first.
    ///
    /// ```no_run
    /// use laravel::time::ToSpan;
    ///
    /// # async fn example(acme: laravel_organization::Organization) -> laravel::Result<()> {
    /// let token = laravel_scim::ScimToken::rotate(&acme).await?;
    /// println!("The old token works until {:?}", token.old_token_expires_at);
    ///
    /// laravel_scim::ScimToken::rotate(&acme).keep_old_for(10.minutes()).await?;
    /// laravel_scim::ScimToken::rotate(&acme).keep_old_for(0.seconds()).await?;   // at once
    /// # Ok(()) }
    /// ```
    ///
    /// # Errors
    ///
    /// Awaited, it fails when the database does, or when the old token would work past the year
    /// 9999.
    pub fn rotate(organization: &Organization) -> PendingRotation<'_> {
        PendingRotation {
            organization,
            keep_old_for: KEEP_OLD_FOR.into(),
        }
    }

    /// Revokes the organization's token, and the one it replaced if that still works: its identity
    /// provider's requests get a `401` until a new one is issued. Returns whether there was one.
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

    /// The token whose text is `token`, by its hash: the current one, or the one it replaced
    /// until that one stops working. The hash the row was found by is compared again in constant
    /// time.
    pub(crate) async fn find_by_token(token: &str) -> laravel::Result<Option<Self>> {
        let hash = hash(token);
        let found: Option<Self> = Self::query()
            .filter(col("token_hash").eq(hash.as_str()) | col("old_token_hash").eq(hash.as_str()))
            .first()
            .await?;
        Ok(found.filter(|found| {
            let same = |stored: &str| bool::from(stored.as_bytes().ct_eq(hash.as_bytes()));
            same(&found.token_hash)
                || (found.old_token_hash.as_deref().is_some_and(same)
                    && found.old_token_expires_at.is_some_and(|at| at.is_future()))
        }))
    }
}

/// A rotation of an organization's token, from [`ScimToken::rotate`]: `.await` it for the
/// [`NewScimToken`].
///
/// ```no_run
/// use laravel::time::ToSpan;
///
/// # async fn example(acme: laravel_organization::Organization) -> laravel::Result<()> {
/// let token = laravel_scim::ScimToken::rotate(&acme).keep_old_for(1.day()).await?;
/// # Ok(()) }
/// ```
#[must_use = "a rotation does nothing until it's awaited"]
pub struct PendingRotation<'a> {
    organization: &'a Organization,
    keep_old_for: ExactDuration,
}

impl PendingRotation<'_> {
    /// How long the old token keeps working, an hour unless this says otherwise; zero stops it at
    /// once.
    ///
    /// ```no_run
    /// use std::time::Duration;
    /// use laravel::time::ToSpan;
    ///
    /// # async fn example(acme: laravel_organization::Organization) -> laravel::Result<()> {
    /// laravel_scim::ScimToken::rotate(&acme).keep_old_for(15.minutes()).await?;
    /// laravel_scim::ScimToken::rotate(&acme).keep_old_for(Duration::ZERO).await?;
    /// # Ok(()) }
    /// ```
    pub fn keep_old_for(mut self, length: impl Into<ExactDuration>) -> Self {
        self.keep_old_for = length.into();
        self
    }

    async fn rotate(self) -> laravel::Result<NewScimToken> {
        let organization = self.organization;
        let plain_text_token = new_token();
        let now = laravel::now().timestamp();
        // One statement, so a rotation on another server at the same moment keeps the token this
        // one replaces, never the one before. MySQL assigns left to right, so the old hash is
        // copied before the new one is set.
        let rotated = if self.keep_old_for.is_zero() {
            Values::new()
                .set("old_token_hash", None::<String>)
                .set("old_token_expires_at", None::<Timestamp>)
        } else {
            let until = now.checked_add(*self.keep_old_for).map_err(|_| {
                laravel::Error::msg(format!(
                    "The old SCIM token can't keep working for {}: keep it for less",
                    self.keep_old_for
                ))
            })?;
            Values::new()
                .set("old_token_hash", col("token_hash"))
                .set("old_token_expires_at", until)
        }
        .set("token_hash", hash(&plain_text_token))
        .set("created_at", now)
        .set("updated_at", now);
        let rotate = || {
            db::table("scim_tokens")
                .filter(col("organization_id").eq(organization.id))
                .update(rotated.clone())
        };
        // Without a token, the organization's first, unless another server issued one meanwhile.
        if rotate().await? == 0
            && db::table("scim_tokens")
                .insert_or_ignore(values! {
                    organization_id: organization.id,
                    token_hash: hash(&plain_text_token),
                    created_at: now,
                    updated_at: now,
                })
                .await?
                == 0
        {
            rotate().await?;
        }
        NewScimToken::of(organization, plain_text_token).await
    }
}

impl<'a> IntoFuture for PendingRotation<'a> {
    type Output = laravel::Result<NewScimToken>;
    type IntoFuture = Pin<Box<dyn Future<Output = Self::Output> + Send + 'a>>;

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(self.rotate())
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
