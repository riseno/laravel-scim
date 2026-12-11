use laravel::db::Transaction;

/// The local accounts each organization's SCIM linked or created, kept after the SCIM user is
/// deleted: the organization may link the account again, and deletes only those it created.
pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("scim_accounts", |table| {
            table.id();
            table
                .foreign_id("organization_id")
                .constrained()
                .cascade_on_delete();
            table.big_integer("user_id");
            table.boolean("created");
            table.timestamps();
            table.unique(["organization_id", "user_id"]);
        })
        .await
}
