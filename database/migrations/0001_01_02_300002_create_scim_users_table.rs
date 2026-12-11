use laravel::db::Transaction;

/// The users each organization's identity provider provisioned: the resource as it was sent, and
/// the local user it's linked to.
pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("scim_users", |table| {
            table.uuid("id").primary();
            table
                .foreign_id("organization_id")
                .constrained()
                .cascade_on_delete();
            table.big_integer("user_id").nullable();
            table.string("user_name");
            table.string("user_name_key");
            table.string("external_id").nullable();
            table.text("emails");
            table.boolean("active");
            table.json("attributes");
            table.big_integer("version");
            table.timestamps();
            table.unique(["organization_id", "user_name_key"]);
            table.unique(["organization_id", "user_id"]);
            table.index(["organization_id", "external_id"]);
        })
        .await
}
