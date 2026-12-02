use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("sso_clients", |table| {
            table.id();
            table.string("name");
            table.string("client_id").unique();
            // Encrypted, not hashed: the server signs userinfo and webhooks with the plain secret.
            table.text("client_secret");
            table.string("redirect_uri").length(2048);
            table.string("slo_webhook_url").length(2048).nullable();
            table.boolean("is_active").default(true).index();
            table.timestamps();
        })
        .await?;

    tx.schema()
        .create("sso_active_sessions", |table| {
            table.id();
            table.foreign_id("client_id").references("sso_clients").cascade_on_delete();
            // A string, so integer, UUID and ULID user keys all fit.
            table.string("user_id").index();
            table.string("session_token_hash").length(64).unique();
            table.timestamp("expires_at").index();
            table.timestamps();
        })
        .await?;
    Ok(())
}
