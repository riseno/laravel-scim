use laravel::db::Transaction;

/// The groups each organization's identity provider pushed.
pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("scim_groups", |table| {
            table.uuid("id").primary();
            table
                .foreign_id("organization_id")
                .constrained()
                .cascade_on_delete();
            table.string("display_name");
            table.string("display_name_key");
            table.string("external_id").nullable();
            table.big_integer("version");
            table.timestamps();
            table.unique(["organization_id", "display_name_key"]);
        })
        .await
}
