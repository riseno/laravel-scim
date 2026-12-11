use laravel::db::Transaction;

/// What the tests' listener saw: one row for each laravel-scim event.
pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("recorded_events", |table| {
            table.id();
            table.string("event");
            table.text("payload");
        })
        .await
}
