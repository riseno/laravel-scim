use laravel::db::Transaction;

/// Each organization's SCIM token, as a SHA-256: one per organization, so a token names exactly
/// one. Writes for an organization touch its row first, so they take turns on any server.
pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("scim_tokens", |table| {
            table.id();
            table
                .foreign_id("organization_id")
                .unique()
                .constrained()
                .cascade_on_delete();
            table.string("token_hash").length(64).unique();
            table.timestamp("last_provisioned_at").nullable();
            table.timestamps();
        })
        .await
}
