use laravel::db::{self, Value, Values, col};
use laravel::model::Model;
use laravel_organization::{BelongsToTenant as _, HasOrganizations, UserKey};

use crate::{Error, ScimGroup, ScimUser};

/// The application's user, as identity providers provision it. Implement it with an empty `impl`
/// beside laravel-organization's `HasOrganizations`:
///
/// ```no_run
/// use laravel::auth::{Authenticatable, RememberToken};
/// use laravel::hash::PasswordHash;
/// use laravel::model::model;
/// use laravel::time::Timestamp;
///
/// #[model]
/// #[derive(Authenticatable)]
/// pub struct User {
///     pub id: u64,
///     pub name: String,
///     pub email: String,
///     pub email_verified_at: Option<Timestamp>,
///     #[serde(skip)]
///     pub password: Option<PasswordHash>,
///     #[serde(skip)]
///     pub remember_token: Option<RememberToken>,
///     pub created_at: Timestamp,
///     pub updated_at: Timestamp,
/// }
///
/// impl laravel_organization::HasOrganizations for User {}
/// impl laravel_scim::Provisionable for User {}
/// ```
///
/// A provisioned user's account is found by email, and made when there's none on the
/// organization's verified domains, so the model needs an `email` column, and every other column
/// that has no default must be one [`scim_columns`](Self::scim_columns) fills: a `password` that
/// isn't an `Option` needs one. An existing account is linked once its owner has verified its
/// address, which `HasOrganizations::email_verified` says.
pub trait Provisionable: HasOrganizations {
    /// The columns a SCIM user writes to the user's row, when it's made and each time the identity
    /// provider changes it. `columns` holds the defaults, each when the table has the column:
    ///
    /// - `name`: the `displayName`, else the formatted name, else the given and family names,
    ///   else the `userName`;
    /// - `first_name` and `last_name`: the given and family names.
    ///
    /// The package writes `email` and `email_verified_at` itself, after these, so an `email` or
    /// `email_verified_at` set here is ignored:
    ///
    /// - `email`: the primary address, else the work one, else the first, else a `userName` that
    ///   is an address, in lower case; the account keeps its own, with a warning, when the new one
    ///   is off the organization's verified domains, or another account's;
    /// - `email_verified_at`: now, when the address changes, as it's on one of those domains.
    ///
    /// Add your own, from the enterprise extension or any attribute:
    ///
    /// ```no_run
    /// # use laravel::model::model;
    /// # #[model] pub struct User { pub id: i64, pub email: String, pub department: Option<String>, pub title: Option<String> }
    /// # impl laravel_organization::HasOrganizations for User {}
    /// use laravel::db::Values;
    /// use laravel_scim::{Provisionable, ScimUser};
    ///
    /// impl Provisionable for User {
    ///     fn scim_columns(user: &ScimUser, columns: Values) -> Values {
    ///         columns
    ///             .set("department", user.enterprise().department.into_option())
    ///             .set("title", user.attribute("title").and_then(|title| title.as_str()).map(str::to_owned))
    ///     }
    /// }
    /// ```
    ///
    /// The writes go straight to the table, so they dispatch no model events: listen for
    /// [`UserProvisioned`](crate::UserProvisioned) and [`UserUpdated`](crate::UserUpdated)
    /// instead.
    fn scim_columns(user: &ScimUser, columns: Values) -> Values {
        let _ = user;
        columns
    }

    /// The user's SCIM user in the current organization, if its identity provider provisioned
    /// them.
    ///
    /// ```no_run
    /// # async fn example<U: laravel_scim::Provisionable>(user: U) -> laravel::Result<()> {
    /// if let Some(scim) = user.scim_user().await? {
    ///     println!("{} is {} in the identity provider", scim.user_name, scim.external_id.unwrap_or_default());
    /// }
    /// # Ok(()) }
    /// ```
    ///
    /// # Errors
    ///
    /// laravel-organization's `NoCurrentOrganization` outside an organization.
    fn scim_user(&self) -> impl Future<Output = laravel::Result<Option<ScimUser>>> + Send {
        let key = self.user_id();
        async move {
            ScimUser::scoped()
                .filter(ScimUser::user_id.eq(key))
                .first()
                .await
        }
    }

    /// The SCIM groups the user is in, in the current organization.
    ///
    /// ```no_run
    /// # async fn example<U: laravel_scim::Provisionable>(user: U) -> laravel::Result<()> {
    /// let groups: Vec<String> = user.scim_groups().await?.into_iter().map(|group| group.display_name).collect();
    /// # Ok(()) }
    /// ```
    ///
    /// # Errors
    ///
    /// laravel-organization's `NoCurrentOrganization` outside an organization.
    fn scim_groups(&self) -> impl Future<Output = laravel::Result<Vec<ScimGroup>>> + Send {
        let scim_user = self.scim_user();
        async move {
            match scim_user.await? {
                Some(scim_user) => scim_user.groups().await,
                None => Ok(Vec::new()),
            }
        }
    }
}

/// Whether the model has a column.
pub(crate) fn has_column<U: Model>(column: &str) -> bool {
    U::META.columns.iter().any(|field| field.name == column)
}

/// The model's text column named `column`, for code that only knows `U: Model`.
pub(crate) fn text_column<U: Model>(model: &U, column: &str) -> Option<String> {
    let field = U::META.columns.iter().find(|field| field.name == column)?;
    match (field.value)(model) {
        Value::Text(Some(text)) => Some(text.into_owned()),
        _ => None,
    }
}

pub(crate) async fn find<U: Model<Key: UserKey>>(key: i64) -> laravel::Result<Option<U>> {
    db::table(U::META.table)
        .filter(col(U::META.key.name()).eq(key))
        .first::<U>()
        .await
}

/// The accounts whose address the database takes for `email`, an address in lower case: on
/// MySQL's default collation, that's also `ceo@bigcörp.test` for `ceo@bigcorp.test`, which only
/// [`same_address`] tells apart.
pub(crate) async fn accounts_with<U: Model<Key: UserKey>>(email: &str) -> laravel::Result<Vec<U>> {
    db::table(U::META.table)
        .filter(col("email").eq(email.to_owned()))
        .get::<U>()
        .await
}

/// Whether the account's address is `email`, an address in lower case, without case.
pub(crate) fn same_address<U: Model>(user: &U, email: &str) -> bool {
    text_column(user, "email").is_some_and(|address| address.to_lowercase() == email)
}

/// Makes a user of the columns; their key.
pub(crate) async fn create<U: Provisionable>(mut values: Values) -> laravel::Result<i64> {
    let now = laravel::now().timestamp();
    for stamp in [&U::META.created_at, &U::META.updated_at]
        .into_iter()
        .flatten()
    {
        values = values.set(stamp.name, now);
    }
    db::table(U::META.table)
        .insert_get_id(values, U::META.key.name())
        .await
        .map_err(|error| match U::META.columns.iter().find(|field| field.required && !DEFAULTS.contains(&field.name) && field.name != U::META.key.name()) {
            Some(missing) if !db::is_unique_violation(&error) => Error::UserModel(format!(
                "Making a `{}` for a SCIM user failed ({error}): `{}` may need a value, which identity providers don't send. Make the field an `Option` and the column nullable, or set it in `Provisionable::scim_columns`.",
                U::META.name, missing.name
            ))
            .into(),
            _ => error,
        })
}

pub(crate) async fn update<U: Provisionable>(key: i64, mut values: Values) -> laravel::Result<()> {
    if let Some(stamp) = &U::META.updated_at {
        values = values.set(stamp.name, laravel::now().timestamp());
    }
    db::table(U::META.table)
        .filter(col(U::META.key.name()).eq(key))
        .update(values)
        .await?;
    Ok(())
}

/// The columns the defaults write, when the table has them.
const DEFAULTS: [&str; 5] = [
    "email",
    "name",
    "first_name",
    "last_name",
    "email_verified_at",
];

/// The default columns for a SCIM user, which `scim_columns` adds to.
pub(crate) fn default_columns<U: Provisionable>(scim: &ScimUser) -> Values {
    let mut values = Values::new();
    for (column, value) in [
        ("name", Some(scim.name())),
        ("first_name", scim.given_name()),
        ("last_name", scim.family_name()),
    ] {
        if has_column::<U>(column) {
            values = values.set(column, value);
        }
    }
    values
}

/// `values` with the account's `email` and `email_verified_at` as the package decides them, set
/// after `scim_columns`, so an application's own can't write an address the package refused.
/// `email` is the address for `existing`'s row or a new one, `None` to keep the account's as the
/// database has it; `verified` is whether it's on the organization's verified domains, which the
/// organization vouches for.
pub(crate) fn address_columns<U: Provisionable>(
    mut values: Values,
    existing: Option<&U>,
    email: Option<String>,
    verified: bool,
) -> Values {
    let keep = |values: Values, column: &str| match existing {
        Some(_) if has_column::<U>(column) => values.set(column, col(column)),
        _ => values,
    };
    let Some(email) = email else {
        return keep(keep(values, "email"), "email_verified_at");
    };
    if has_column::<U>("email_verified_at") {
        let changed =
            existing.is_none_or(|user| text_column(user, "email").as_deref() != Some(&*email));
        if changed {
            values = values.set(
                "email_verified_at",
                verified.then(|| laravel::now().timestamp()),
            );
        } else if verified && existing.is_some_and(|user| !user.email_verified()) {
            values = values.set("email_verified_at", laravel::now().timestamp());
        } else {
            values = keep(values, "email_verified_at");
        }
    }
    if has_column::<U>("email") {
        values = values.set("email", email);
    }
    values
}
