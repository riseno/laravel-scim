use laravel::errors::Status;

/// What can go wrong, each with its HTTP status, its RFC 7644 §3.12 `scimType` where one fits,
/// and a message that says what to do next. Under the SCIM prefix, every error, the framework's
/// too, is answered as a SCIM error body. A token never appears in one.
///
/// ```
/// let error = laravel_scim::Error::InvalidFilter("`title` can't be filtered on".into());
/// assert_eq!(error.scim_type(), Some("invalidFilter"));
/// ```
#[derive(Debug, thiserror::Error, Status)]
#[non_exhaustive]
pub enum Error {
    /// The request has no bearer token, or one that no organization has. The identity provider's
    /// administrator reads it, so it says whom to ask; the log says how to make a new one.
    #[error(
        "The SCIM token is missing, revoked or wrong: ask the application's administrators for the organization's current SCIM token, and paste it into the identity provider."
    )]
    #[status(401)]
    Unauthorized,

    /// The token's organization is suspended.
    #[error(
        "The organization `{0}` is suspended, so provisioning is paused until it's unsuspended."
    )]
    #[status(403)]
    Suspended(String),

    /// No user or group has the id in this organization.
    #[error(
        "No {resource} with id `{id}` in this organization: it was deleted, or was never provisioned here."
    )]
    #[status(404)]
    NotFound {
        /// `User` or `Group`.
        resource: &'static str,
        /// The id asked for.
        id: String,
    },

    /// A path under the prefix that is no endpoint, or a resource type or schema the server
    /// doesn't have: which ones there are.
    #[error("{0}")]
    #[status(404)]
    NoEndpoint(String),

    /// `/Me` or `/Bulk`, which the server doesn't support: what to send instead.
    #[error("{0}")]
    #[status(501)]
    NotImplemented(String),

    /// More requests a minute than the organization's rate limit, or wrong tokens than an address
    /// may send: when to retry. The response has its `Retry-After`.
    #[error("{0}")]
    #[status(429)]
    TooManyRequests(String),

    /// A unique value, such as `userName` or a group's `displayName`, is taken.
    #[error("{0}")]
    #[status(409)]
    Uniqueness(String),

    /// The email is an existing account's whose owner hasn't verified it, so whoever signed up
    /// with it may not be the person the identity provider means.
    #[error(
        "An account with {email} already exists, and its address isn't verified, so it isn't linked: once the account's owner verifies the address, provision the user again."
    )]
    #[status(409)]
    AccountExists {
        /// The account's email address.
        email: String,
    },

    /// The resource's version isn't the one the request's `If-Match` names.
    #[error(
        "The {resource} changed since it was read: its version is {current}, not {expected}. Read it again and retry."
    )]
    #[status(412)]
    PreconditionFailed {
        /// `User` or `Group`.
        resource: &'static str,
        /// The `If-Match` the request sent.
        expected: String,
        /// The resource's `ETag` now.
        current: String,
    },

    /// A filter that doesn't parse, or uses an attribute or operator the server doesn't filter by.
    #[error("{0}")]
    #[status(400)]
    InvalidFilter(String),

    /// A body that isn't the resource or message the endpoint takes.
    #[error("{0}")]
    #[status(400)]
    InvalidSyntax(String),

    /// A value that's missing, or doesn't fit its attribute.
    #[error("{0}")]
    #[status(400)]
    InvalidValue(String),

    /// A PATCH path that doesn't parse, or names an attribute that can't be patched.
    #[error("{0}")]
    #[status(400)]
    InvalidPath(String),

    /// A PATCH path whose filter selects nothing to change.
    #[error("{0}")]
    #[status(400)]
    NoTarget(String),

    /// An organization already has a token, so issuing another would leave the identity provider
    /// with a stale one.
    #[error(
        "The organization `{0}` already has a SCIM token: rotate it with `ScimToken::rotate` or `laravel scim:token {0} --rotate`, and the old one works for another hour."
    )]
    #[status(409)]
    TokenExists(String),

    /// A setting or a provider option that can't work: what to change.
    #[error("{0}")]
    #[status(500)]
    InvalidConfig(String),

    /// A user model the package can't create users of: what to change.
    #[error("{0}")]
    #[status(500)]
    UserModel(String),
}

impl Error {
    /// The RFC 7644 §3.12 `scimType` keyword, for the errors that have one.
    ///
    /// ```
    /// use laravel_scim::Error;
    ///
    /// assert_eq!(Error::Uniqueness("taken".into()).scim_type(), Some("uniqueness"));
    /// assert_eq!(Error::Unauthorized.scim_type(), None);
    /// ```
    #[must_use]
    pub const fn scim_type(&self) -> Option<&'static str> {
        match self {
            Self::Uniqueness(_) | Self::AccountExists { .. } => Some("uniqueness"),
            Self::InvalidFilter(_) => Some("invalidFilter"),
            Self::InvalidSyntax(_) => Some("invalidSyntax"),
            Self::InvalidValue(_) => Some("invalidValue"),
            Self::InvalidPath(_) => Some("invalidPath"),
            Self::NoTarget(_) => Some("noTarget"),
            _ => None,
        }
    }
}

/// Names for a message, as `admin, billing or member`.
pub(crate) fn listed(names: &[impl AsRef<str>], conjunction: &str) -> String {
    match names {
        [] => String::new(),
        [name] => name.as_ref().to_owned(),
        [rest @ .., last] => {
            let rest: Vec<&str> = rest.iter().map(AsRef::as_ref).collect();
            format!("{} {conjunction} {}", rest.join(", "), last.as_ref())
        }
    }
}
