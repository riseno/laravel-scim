//! What a SCIM user means for the application: a local account, found or made, and membership
//! of the token's organization, with the role their groups map to. Every function here runs in
//! the request's transaction, after [`take_turn`].

use laravel::db::{self, col, values};
use laravel::model::model;
use laravel::str::Uuid;
use laravel::time::Timestamp;
use laravel_organization::{
    BelongsToTenant as _, Organization, OrganizationConfig, Role, Tenant as _,
    belongs_to_organization,
};

use crate::models::scim_group::ScimGroupMember;
use crate::models::user::{
    accounts_with, address_columns, create, default_columns, find, has_column, same_address, update,
};
use crate::{Error, Provisionable, ScimGroup, ScimUser};

/// How the provider provisions, from its builder.
pub(crate) struct Provisioning {
    /// Group names and the roles they give, in the order they decide.
    pub(crate) group_roles: Vec<(String, Role)>,
    pub(crate) delete_deprovisioned: bool,
}

/// A local account an organization's SCIM linked or created.
#[belongs_to_organization]
#[model(table = "scim_accounts")]
pub(crate) struct ScimAccount {
    pub(crate) id: i64,
    pub(crate) organization_id: i64,
    pub(crate) user_id: i64,
    /// Whether SCIM created it, which only lets it be deleted.
    pub(crate) created: bool,
    pub(crate) created_at: Timestamp,
    pub(crate) updated_at: Timestamp,
}

/// What a write did to a user's access, which decides its event.
pub(crate) enum Access {
    /// They're a member now and weren't before.
    Gained,
    /// They'd be a member now, new or reactivated, but may have no account yet.
    Withheld,
    /// No change of access.
    Kept,
    /// They're out of the organization, and their account deleted when the flag says so.
    Lost { account_deleted: bool },
}

/// Takes the organization's turn to write: touches its token's row, which waits for any other
/// write of the organization's on any server until it commits, then reads the organization as it
/// is now. Reads don't wait.
pub(crate) async fn take_turn(organization_id: i64) -> laravel::Result<Organization> {
    db::table("scim_tokens")
        .filter(col("organization_id").eq(organization_id))
        .update(values! { last_provisioned_at: laravel::now().timestamp() })
        .await?;
    Organization::find_or_fail(organization_id).await
}

/// Brings the local side in line with the SCIM user, whose state was `was_active` before this
/// write: an active one has an account, with their attributes, and is a member, once they [may
/// have one](account); an inactive one isn't, and their account is deleted when the provider says
/// so.
pub(crate) async fn sync<U: Provisionable>(
    organization: &mut Organization,
    scim: &mut ScimUser,
    was_active: bool,
) -> laravel::Result<Access> {
    if !scim.active {
        if !was_active {
            return Ok(Access::Kept);
        }
        return Ok(match deprovision::<U>(organization, scim).await? {
            Some(account_deleted) => Access::Lost { account_deleted },
            None => Access::Kept,
        });
    }
    let user = match scim.user_id {
        Some(key) => find::<U>(key).await?,
        None => None,
    };
    let user = match user {
        Some(user) => {
            write_columns::<U>(organization, scim, Some(&user)).await?;
            user
        }
        None => {
            let Some(key) = account::<U>(organization, scim).await? else {
                return Ok(if was_active {
                    Access::Kept
                } else {
                    Access::Withheld
                });
            };
            scim.user_id = Some(key);
            find::<U>(key)
                .await?
                .ok_or_else(|| laravel::Error::msg(format!("the user {key} disappeared")))?
        }
    };
    let joined = join(organization, &user, scim.id).await?;
    Ok(if joined || !was_active {
        Access::Gained
    } else {
        Access::Kept
    })
}

/// The account a newly active SCIM user is, if they may have one yet: the account with their
/// address when this organization's SCIM linked it before, or when the address is on one of its
/// verified domains and the account's owner verified it, else a new one on those domains. Another
/// customer's identity provider can't bring someone else's account into its organization, nor
/// make one for an address it doesn't vouch for, nor learn whether one exists.
async fn account<U: Provisionable>(
    organization: &Organization,
    scim: &ScimUser,
) -> laravel::Result<Option<i64>> {
    let email = match scim.email() {
        Some(email) if has_column::<U>("email") => email.to_lowercase(),
        None if has_column::<U>("email") => {
            return Err(Error::InvalidValue(format!(
                "The user `{}` needs an email address for their account: send emails, or a userName that is one",
                scim.user_name
            ))
            .into());
        }
        _ => return make::<U>(organization, scim).await.map(Some),
    };
    let accounts = accounts_with::<U>(&email).await?;
    let existing = accounts.iter().find(|user| same_address(*user, &email));
    let linked = match existing {
        Some(user) => {
            ScimAccount::scoped()
                .filter(ScimAccount::user_id.eq(user.user_id()))
                .exists()
                .await?
        }
        None => false,
    };
    if !linked && !verified(organization, &email).await? {
        tracing::warn!(
            organization = organization.id,
            scim_user = %scim.id,
            "the identity provider provisioned a SCIM user whose email is outside the organization's verified domains, so they have no account until it verifies the domain"
        );
        return Ok(None);
    }
    let Some(user) = existing else {
        if !accounts.is_empty() {
            // As for an address off the domains, the answer doesn't say another account exists.
            tracing::warn!(
                organization = organization.id,
                scim_user = %scim.id,
                "the database's collation doesn't tell a SCIM user's email from another account's, so they have no account: change one of the addresses"
            );
            return Ok(None);
        }
        return make::<U>(organization, scim).await.map(Some);
    };
    let key = user.user_id();
    if !linked && !user.email_verified() {
        return Err(Error::AccountExists { email }.into());
    }
    if let Some(other) = ScimUser::scoped()
        .filter(ScimUser::user_id.eq(key) & ScimUser::id.ne(scim.id))
        .first()
        .await?
    {
        return Err(Error::Uniqueness(format!(
            "The account {email} is already provisioned in this organization, as the SCIM user `{}` ({}): deprovision that one first",
            other.user_name, other.id
        ))
        .into());
    }
    write_columns::<U>(organization, scim, Some(user)).await?;
    remember(key, false).await?;
    Ok(Some(key))
}

/// Makes the SCIM user's account; its key.
async fn make<U: Provisionable>(
    organization: &Organization,
    scim: &ScimUser,
) -> laravel::Result<i64> {
    let key = write_columns::<U>(organization, scim, None).await?;
    remember(key, true).await?;
    Ok(key)
}

/// Writes the SCIM user's columns to `user`'s row, or makes a row of them; the key. An account
/// keeps its address when the new one is [refused](refused_address), with a warning, and the rest
/// of the change applies.
async fn write_columns<U: Provisionable>(
    organization: &Organization,
    scim: &ScimUser,
    user: Option<&U>,
) -> laravel::Result<i64> {
    let mut email = scim.email().map(|email| email.to_lowercase());
    let verified = match &email {
        Some(email) => verified(organization, email).await?,
        None => false,
    };
    let columns = U::scim_columns(scim, default_columns::<U>(scim));
    let Some(user) = user else {
        return create::<U>(address_columns::<U>(columns, None, email, verified)).await;
    };
    if let Some(reason) = refused_address(user, email.as_deref(), verified).await? {
        tracing::warn!(
            organization = organization.id,
            user = user.user_id(),
            scim_user = %scim.id,
            "{reason}"
        );
        email = None;
    }
    update::<U>(
        user.user_id(),
        address_columns(columns, Some(user), email, verified),
    )
    .await?;
    Ok(user.user_id())
}

/// Why the account `user` doesn't take the SCIM user's new address `email`, if it doesn't: an
/// address off the organization's verified domains, as one organization's identity provider could
/// otherwise give an account it made someone else's, who, resetting its password, would land in
/// that organization; or one another account has, which the database would refuse in every write
/// about the user from now on.
async fn refused_address<U: Provisionable>(
    user: &U,
    email: Option<&str>,
    verified: bool,
) -> laravel::Result<Option<&'static str>> {
    let Some(email) = email.filter(|_| has_column::<U>("email")) else {
        return Ok(None);
    };
    if same_address(user, email) {
        return Ok(None);
    }
    Ok(if !verified {
        Some(
            "the identity provider changed a SCIM user's email to one outside the organization's verified domains, so their account keeps its address: verify the domain for the organization",
        )
    } else if accounts_with::<U>(email)
        .await?
        .iter()
        .any(|other| other.user_id() != user.user_id())
    {
        Some(
            "the identity provider changed a SCIM user's email to one another account has, so their account keeps its address: change the address of one of them",
        )
    } else {
        None
    })
}

/// Whether the address is on one of the organization's verified domains: the domain itself,
/// without its subdomains, as laravel-workos decides.
async fn verified(organization: &Organization, email: &str) -> laravel::Result<bool> {
    let Some((_, domain)) = email.rsplit_once('@') else {
        return Ok(false);
    };
    Ok(
        match organization.domains().find(&domain.to_lowercase()).await {
            Ok(domain) => domain.is_some_and(|domain| domain.verified()),
            Err(_) => false,
        },
    )
}

/// Records that this organization's SCIM linked or made the account.
async fn remember(user_id: i64, created: bool) -> laravel::Result<()> {
    if !ScimAccount::scoped()
        .filter(ScimAccount::user_id.eq(user_id))
        .exists()
        .await?
    {
        laravel::model::create!(ScimAccount { user_id, created }).await?;
    }
    Ok(())
}

/// Takes the SCIM user's account out of the organization: an owner hands it to the member with
/// the highest role above plain member, the first to join among equals, or stays when nobody has
/// one (`None`).
/// Deletes the account when the provider says to, this organization's SCIM made it, and it's in no
/// other organization; returns whether it did.
async fn deprovision<U: Provisionable>(
    organization: &mut Organization,
    scim: &mut ScimUser,
) -> laravel::Result<Option<bool>> {
    let Some(key) = scim.user_id else {
        return Ok(Some(false));
    };
    let Some(user) = find::<U>(key).await? else {
        scim.user_id = None;
        return Ok(Some(false));
    };
    if user.owns(organization) {
        let roles = laravel::config()
            .section::<OrganizationConfig>()
            .roles
            .clone();
        let rank = |role: &Role| {
            roles
                .iter()
                .position(|known| known == role)
                .unwrap_or(usize::MAX)
        };
        let plain = rank(&member());
        let heir = organization
            .members()
            .await?
            .into_iter()
            .filter(|member| member.user_id != key && rank(&member.role) < plain)
            .min_by_key(|member| (rank(&member.role), member.joined_at));
        let heir = match heir {
            Some(heir) => find::<U>(heir.user_id).await?,
            None => None,
        };
        let Some(heir) = heir else {
            tracing::warn!(
                organization = organization.id,
                user = key,
                scim_user = %scim.id,
                "a SCIM user who owns the organization was deprovisioned, and nobody else in it is an admin, so they stay its owner: transfer ownership, or trash the organization"
            );
            return Ok(None);
        };
        organization.transfer_ownership(&heir).await?;
    }
    if user.is_member_of(organization).await? {
        organization.remove_member(&user).await?;
    }
    let delete = laravel::resolve::<Provisioning>()
        .await?
        .delete_deprovisioned
        && ScimAccount::scoped()
            .filter(ScimAccount::user_id.eq(key) & ScimAccount::created.eq(true))
            .exists()
            .await?
        && user.organizations().await?.is_empty();
    if !delete {
        return Ok(Some(false));
    }
    laravel::model::__delete(user).await?;
    ScimAccount::scoped()
        .filter(ScimAccount::user_id.eq(key))
        .delete()
        .await?;
    scim.user_id = None;
    Ok(Some(true))
}

/// Makes the account a member with the role the SCIM user's groups map to; with mappings, a
/// member's role follows their groups. The owner stays the owner. Returns whether they joined.
async fn join<U: Provisionable>(
    organization: &Organization,
    user: &U,
    scim_id: Uuid,
) -> laravel::Result<bool> {
    if user.owns(organization) {
        return Ok(false);
    }
    let role = mapped_role(scim_id).await?;
    match user.role_in(organization).await? {
        None => {
            organization
                .add_member(user, role.unwrap_or_else(member))
                .await?;
            Ok(true)
        }
        Some(current) => {
            if let Some(role) = role.filter(|role| *role != current) {
                organization.update_role(user, role).await?;
            }
            Ok(false)
        }
    }
}

/// Gives the active SCIM users among `scim_ids` the roles their groups map to now, after their
/// groups changed. Nothing without mappings.
pub(crate) async fn reassign_roles<U: Provisionable>(
    organization: &Organization,
    scim_ids: &[Uuid],
) -> laravel::Result<()> {
    if scim_ids.is_empty()
        || laravel::resolve::<Provisioning>()
            .await?
            .group_roles
            .is_empty()
    {
        return Ok(());
    }
    let users = ScimUser::scoped()
        .filter(ScimUser::id.is_in(scim_ids) & ScimUser::active.eq(true))
        .get()
        .await?;
    for scim in users {
        if let Some(user) = scim.user::<U>().await? {
            join(organization, &user, scim.id).await?;
        }
    }
    Ok(())
}

/// The role of the first `group_role` mapping that names one of the user's groups, else
/// `member`; `None` without mappings.
async fn mapped_role(scim_id: Uuid) -> laravel::Result<Option<Role>> {
    let provisioning = laravel::resolve::<Provisioning>().await?;
    if provisioning.group_roles.is_empty() {
        return Ok(None);
    }
    let group_ids = ScimGroupMember::scoped()
        .filter(ScimGroupMember::scim_user_id.eq(scim_id))
        .pluck(ScimGroupMember::scim_group_id)
        .await?;
    let groups: Vec<String> = ScimGroup::scoped()
        .filter(ScimGroup::id.is_in(&group_ids))
        .pluck(ScimGroup::display_name)
        .await?;
    Ok(Some(
        provisioning
            .group_roles
            .iter()
            .find(|(group, _)| groups.iter().any(|name| name.eq_ignore_ascii_case(group)))
            .map_or_else(member, |(_, role)| *role),
    ))
}

/// The role of a user no mapping names: `member`, or the lowest role when the application has no
/// `member`.
fn member() -> Role {
    let roles = laravel::config()
        .section::<OrganizationConfig>()
        .roles
        .clone();
    if roles.contains(&Role::Member) {
        return Role::Member;
    }
    roles
        .iter()
        .rev()
        .find(|role| **role != Role::Owner)
        .copied()
        .unwrap_or(Role::Member)
}
