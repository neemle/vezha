use crate::*;

// VEZHA-29 S-RAW-1: the schema is no longer a constant the application runs. The business and the metrics schema are migrations of the Postgres
// adapter (`vezha-adapter-postgres/migrations/**`, applied by its migrator at every start of every MODE). What is left here is the
// text of the two BASELINE migrations as the test fixtures read it (`crate::BUSINESS_SCHEMA_SQL`, `crate::METRICS_SCHEMA_SQL`): ONE
// `include_str!` each, test builds only, so the 32 test files that name them need no change and no production code can run them.

/// The business schema as the start-up of the releases before the facility ran it at every start: the baseline migration, byte for byte.
#[cfg(test)]
pub(crate) const BUSINESS_SCHEMA_SQL: &str = include_str!(
    "../../../vezha-adapter-postgres/migrations/business/00000000000001_baseline/up.sql"
);

/// The metrics schema (TimescaleDB) as the services applied it: the baseline of `migrations/metrics`, byte for byte.
#[cfg(test)]
pub(crate) const METRICS_SCHEMA_SQL: &str = include_str!(
    "../../../vezha-adapter-postgres/migrations/metrics/00000000000001_timescale_baseline/up.sql"
);

/// The sync of the legacy `users` / `customers` into `app_users`. Runs on the transaction of
/// `startup::sync_legacy_users` (behind the start-up lock): every statement of it is part of that
/// one transaction, so a failure leaves nothing of it.
pub(crate) async fn sync_legacy_users_into_app_users(
    client: &tokio_postgres::Transaction<'_>,
) -> Result<()> {
    let has_users = startup_table_exists(client, "users").await?;
    let has_customers = startup_table_exists(client, "customers").await?;
    if !has_users || !has_customers {
        return Ok(());
    }

    let remapped = reconcile_colliding_legacy_users(client).await?;
    let imported = import_missing_legacy_users(client).await?;
    if remapped > 0 || imported > 0 {
        info!(
            remapped,
            imported, "synchronized legacy users into app_users"
        );
    }

    Ok(())
}

pub(crate) async fn startup_table_exists(
    client: &tokio_postgres::Transaction<'_>,
    table_name: &str,
) -> Result<bool> {
    let qualified = format!("public.{table_name}");
    let row = client
        .query_one("SELECT to_regclass($1) IS NOT NULL", &[&qualified])
        .await
        .context("failed to inspect startup schema")?;
    Ok(row.get::<_, bool>(0))
}

pub(crate) async fn reconcile_colliding_legacy_users(
    client: &tokio_postgres::Transaction<'_>,
) -> Result<u64> {
    let rows = client
        .query(
            "SELECT au.id AS app_user_id, u.id AS legacy_user_id \
             FROM users u \
             JOIN app_users au ON LOWER(au.email) = LOWER(u.email) \
             WHERE au.id <> u.id \
             AND NOT EXISTS (SELECT 1 FROM app_users existing WHERE existing.id = u.id)",
            &[],
        )
        .await
        .context("failed to load colliding legacy users")?;

    let mut remapped = 0_u64;
    for row in rows {
        let app_user_id: Uuid = row.get("app_user_id");
        let legacy_user_id: Uuid = row.get("legacy_user_id");
        remap_app_user_id(client, app_user_id, legacy_user_id).await?;
        remapped += 1;
    }

    Ok(remapped)
}

pub(crate) async fn remap_app_user_id(
    client: &tokio_postgres::Transaction<'_>,
    app_user_id: Uuid,
    legacy_user_id: Uuid,
) -> Result<()> {
    let member_rows = client
        .query(
            "SELECT cluster_id, role FROM cluster_members WHERE user_id = $1",
            &[&app_user_id],
        )
        .await
        .context("failed to load old cluster memberships")?;

    client
        .execute(
            "DELETE FROM refresh_tokens WHERE user_id = $1",
            &[&app_user_id],
        )
        .await
        .context("failed to clear stale refresh tokens for remapped user")?;

    // VEZHA-25 (TL-A3-09): `mcp_tokens.created_by` references `app_users(id)` without `ON UPDATE CASCADE`,
    // so a user who ever minted an MCP token would block the id change below with a foreign-key error. A
    // token acts AS its minting user: after the remap that is another identity, so the tokens of the old
    // id go (their grants cascade); deleting the memberships next revokes them anyway (the trigger).
    client
        .execute(
            "DELETE FROM mcp_tokens WHERE created_by = $1",
            &[&app_user_id],
        )
        .await
        .context("failed to clear the MCP tokens of the remapped user")?;

    client
        .execute(
            "DELETE FROM cluster_members WHERE user_id = $1",
            &[&app_user_id],
        )
        .await
        .context("failed to clear old cluster memberships")?;

    let updated = client
        .execute(
            "UPDATE app_users au \
             SET id = $2, \
                 email = LOWER(u.email), \
                 password = u.password_hash, \
                 name = u.name, \
                 is_admin = u.is_platform_admin, \
                 created_at = u.created_at, \
                 license_level = c.license_level, \
                 license_expires_at = c.license_expires_at, \
                 platform_paused = c.platform_paused \
             FROM users u \
             JOIN customers c ON c.id = u.customer_id \
             WHERE au.id = $1 AND u.id = $2",
            &[&app_user_id, &legacy_user_id],
        )
        .await
        .with_context(|| {
            format!("failed to remap app user {app_user_id} to legacy user {legacy_user_id}")
        })?;
    if updated == 0 {
        bail!("expected app_users row while remapping {app_user_id}");
    }

    for row in member_rows {
        let cluster_id: Uuid = row.get("cluster_id");
        let role: String = row.get("role");
        client
            .execute(
                "INSERT INTO cluster_members (cluster_id, user_id, role) VALUES ($1, $2, $3) \
                 ON CONFLICT (cluster_id, user_id) DO UPDATE SET role = EXCLUDED.role",
                &[&cluster_id, &legacy_user_id, &role],
            )
            .await
            .context("failed to restore remapped cluster membership")?;
    }

    Ok(())
}

pub(crate) async fn import_missing_legacy_users(
    client: &tokio_postgres::Transaction<'_>,
) -> Result<u64> {
    client
        .execute(
            "INSERT INTO app_users \
             (id, email, password, name, is_admin, created_at, license_level, \
              license_expires_at, platform_paused, ip_mismatch_policy) \
             SELECT u.id, LOWER(u.email), u.password_hash, u.name, u.is_platform_admin, \
                    u.created_at, c.license_level, c.license_expires_at, c.platform_paused, 'Allow' \
             FROM users u \
             JOIN customers c ON c.id = u.customer_id \
             WHERE NOT EXISTS (SELECT 1 FROM app_users au WHERE au.id = u.id) \
             ON CONFLICT DO NOTHING",
            &[],
        )
        .await
        .context("failed to import missing legacy users into app_users")
}

pub(crate) async fn ensure_legacy_user_row(
    client: &tokio_postgres::Client,
    accounts: &dyn vezha_application::Accounts,
    user_id: Uuid,
) -> Result<(), ApiError> {
    if !legacy_tables_present(client).await? {
        return Ok(());
    }

    // (VEZHA-29 S-RAW-11: the account is read through the accounts port, not on the caller's connection)
    let user = load_user_by_id(accounts, user_id).await?.ok_or_else(|| {
        ApiError::internal(0x00010024, "authenticated user is missing from app_users")
    })?;
    let legacy_password_hash = ensure_legacy_password_hash(&user.password);

    // VEZHA-33 T-START (handoff 1.2 item 2): the customer and the user are ONE statement (a
    // data-modifying CTE), so a failure of the second leaves no customer row without its user and
    // two callers cannot interleave the halves; the customer CTE is read by the user's insert so the
    // order is the foreign key's. The two statements this replaces were separate autocommits.
    client
        .execute(
            "WITH customer AS ( \
                 INSERT INTO customers \
                 (id, name, license_level, license_expires_at, platform_paused, created_at) \
                 VALUES ($1, $2, $3, $4, $5, $6) \
                 ON CONFLICT (id) DO UPDATE SET \
                 name = EXCLUDED.name, \
                 license_level = EXCLUDED.license_level, \
                 license_expires_at = EXCLUDED.license_expires_at, \
                 platform_paused = EXCLUDED.platform_paused \
                 RETURNING id \
             ) \
             INSERT INTO users \
             (id, email, password_hash, name, is_platform_admin, created_at, updated_at, customer_id) \
             SELECT $1, $7::text, $8::text, $2, $9::boolean, $6, NOW(), customer.id FROM customer \
             ON CONFLICT (id) DO UPDATE SET \
             email = EXCLUDED.email, \
             password_hash = EXCLUDED.password_hash, \
             name = EXCLUDED.name, \
             is_platform_admin = EXCLUDED.is_platform_admin, \
             updated_at = NOW(), \
             customer_id = EXCLUDED.customer_id",
            &[
                &user.id,
                &user.name,
                &user.license_level,
                &user.license_expires_at,
                &user.platform_paused,
                &user.created_at,
                &user.email,
                &legacy_password_hash,
                &user.is_admin,
            ],
        )
        .await
        .map_err(|err| db_error("failed to upsert legacy customer and user rows", err))?;

    Ok(())
}

pub(crate) async fn legacy_tables_present(
    client: &tokio_postgres::Client,
) -> Result<bool, ApiError> {
    let users_exists = table_exists(client, "users").await?;
    let customers_exists = table_exists(client, "customers").await?;
    Ok(users_exists && customers_exists)
}

pub(crate) async fn table_exists(
    client: &tokio_postgres::Client,
    table_name: &str,
) -> Result<bool, ApiError> {
    let qualified = format!("public.{table_name}");
    let row = client
        .query_one("SELECT to_regclass($1) IS NOT NULL", &[&qualified])
        .await
        .map_err(|err| db_error("failed to inspect database schema", err))?;
    Ok(row.get::<_, bool>(0))
}

pub(crate) async fn column_exists(
    client: &tokio_postgres::Client,
    table_name: &str,
    column_name: &str,
) -> Result<bool, ApiError> {
    let row = client
        .query_one(
            "SELECT EXISTS (
                SELECT 1
                FROM information_schema.columns
                WHERE table_schema = 'public' AND table_name = $1 AND column_name = $2
            )",
            &[&table_name, &column_name],
        )
        .await
        .map_err(|err| db_error("failed to inspect table columns", err))?;
    Ok(row.get::<_, bool>(0))
}
