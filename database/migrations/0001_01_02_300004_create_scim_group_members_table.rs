use laravel::db::Transaction;

/// Which SCIM users are in which SCIM groups: a row each, unique, so adding a member twice adds
/// one.
pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("scim_group_members", |table| {
            table.id();
            table
                .foreign_id("organization_id")
                .constrained()
                .cascade_on_delete();
            table
                .foreign_uuid("scim_group_id")
                .references("scim_groups")
                .cascade_on_delete();
            table
                .foreign_uuid("scim_user_id")
                .references("scim_users")
                .cascade_on_delete();
            table.unique(["scim_group_id", "scim_user_id"]);
            table.index(["scim_user_id"]);
        })
        .await
}
