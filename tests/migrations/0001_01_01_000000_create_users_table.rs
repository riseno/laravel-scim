use laravel::db::Transaction;

/// The application's users: a nullable password, as accounts SCIM makes have none, and a
/// `department` the enterprise extension fills.
pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("users", |table| {
            table.id();
            table.string("name");
            table.string("email").unique();
            table.timestamp("email_verified_at").nullable();
            table.string("password").nullable();
            table.remember_token();
            table.string("department").nullable();
            table.timestamps();
        })
        .await
}
