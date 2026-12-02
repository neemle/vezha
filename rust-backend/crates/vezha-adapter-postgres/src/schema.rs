//! The tables the repositories of this crate touch, as diesel's `table!` declarations (VEZHA-35 PG1).
//!
//! Reflected by hand from `BUSINESS_SCHEMA_SQL` (rust-backend/crates/vezha-backend/src/bootstrap/schema.rs), the baseline
//! of every deployment: the columns, their order of the `CREATE TABLE` (a column an `ALTER TABLE .. ADD COLUMN` added is
//! last), the nullability and the types. `diesel print-schema` would print the same text from a database the baseline built
//! (`diesel.toml` at the crate root says where); nothing generates it at build time, so it cannot drift silently: the
//! database tier test `tests/schema_reflection.rs` builds the baseline in a database, READS THIS FILE'S TEXT, parses every
//! `table!` block and compares EVERY column of EVERY table declared here with `information_schema` (name, order, type,
//! nullability), and fails on a column the database has and this file lacks.
//!
//! Only the tables a repository of this crate reads or writes are declared, and each with all of its columns (a
//! partial declaration is a drift the test would have to be taught about). The tables of the queries that move later are
//! declared by the slice that moves them. Not declared HERE, and why (the five that exist only in test fixtures, VEZHA-35
//! comment `b6a4bc6b`): `cluster_access_grants`, `users`, `customers`, `daily_license_logs` and `enrollment_otps` belong to
//! the legacy `.NET` schema and are not in the baseline (a deployment that has them has them from the old application); a
//! `table!` here would be compared with a baseline that has no such table. PG2b's `cluster_access_grants` is the one that moved:
//! the access repository (`access.rs`) declares it PRIVATELY, with the two columns it reads, and meets a deployment without it
//! the way the code before it did, by the SQLSTATE of an undefined table (42P01): nobody holds a grant. The database tier test
//! `access_contract` runs the contract on both (no table, and the table made by the test).
//!
//! `process_favorites` has a UNIQUE index on `(cluster_id, md5(cmdline_pattern))` (VEZHA-135) that a `table!` cannot
//! express; the repository relies on it through `ON CONFLICT DO NOTHING` with no conflict target.

diesel::table! {
    /// An account. The access repository reads the marks that say what the account of a cluster's owner may do (`deleted_at`,
    /// `blocked_at`, `platform_paused`, the stored `is_admin`); the columns an `ALTER TABLE .. ADD COLUMN` added (`blocked_at`,
    /// `deleted_at`) are last, in the order the baseline adds them.
    app_users (id) {
        id -> Uuid,
        email -> Text,
        password -> Text,
        name -> Text,
        is_admin -> Bool,
        created_at -> Timestamptz,
        license_level -> Text,
        license_expires_at -> Nullable<Timestamptz>,
        platform_paused -> Bool,
        ip_mismatch_policy -> Text,
        blocked_at -> Nullable<Timestamptz>,
        deleted_at -> Nullable<Timestamptz>,
    }
}

diesel::table! {
    /// The audit trail of a cluster (`created_at` is the database's clock).
    audit_log (id) {
        id -> Uuid,
        cluster_id -> Uuid,
        actor_type -> Text,
        actor_id -> Uuid,
        action -> Text,
        resource_type -> Text,
        resource_id -> Nullable<Uuid>,
        metadata -> Nullable<Jsonb>,
        ip -> Nullable<Text>,
        created_at -> Timestamptz,
    }
}

diesel::table! {
    /// The members of a cluster and their roles (the role is free text: the application ranks it).
    cluster_members (cluster_id, user_id) {
        cluster_id -> Uuid,
        user_id -> Uuid,
        role -> Text,
    }
}

diesel::table! {
    /// A cluster and its owner.
    clusters (id) {
        id -> Uuid,
        owner_id -> Uuid,
        name -> Text,
        offline_threshold_seconds -> Int4,
        metric_window_config_json -> Nullable<Text>,
        selected_charts_json -> Nullable<Text>,
        created_at -> Timestamptz,
        enabled_collectors_json -> Nullable<Text>,
    }
}

diesel::table! {
    /// The notification channels: the legacy personal ones (`kind` NULL: Email, Telegram; one row per user) and, since VEZHA-208
    /// S7b-1, the channels of a cluster (`kind` set: the secrets live sealed in `secrets_sealed`, never in `config_json`). The
    /// columns an `ALTER TABLE .. ADD COLUMN` added are last, in the order the baseline adds them.
    notification_channels (id) {
        id -> Uuid,
        user_id -> Nullable<Uuid>,
        #[sql_name = "type"]
        type_ -> Text,
        config_json -> Text,
        created_at -> Timestamptz,
        display_name -> Nullable<Text>,
        verified -> Bool,
        verify_failures -> Int4,
        verify_locked_until -> Nullable<Timestamptz>,
        cluster_id -> Nullable<Uuid>,
        kind -> Nullable<Text>,
        secrets_sealed -> Nullable<Text>,
        enabled -> Bool,
        min_severity -> Text,
        retry_max_attempts -> Int4,
        retry_backoff_seconds -> Int4,
        created_by -> Nullable<Uuid>,
        updated_by -> Nullable<Uuid>,
        updated_at -> Nullable<Timestamptz>,
        version -> Int8,
    }
}

diesel::table! {
    /// The delivery log: one row per attempt to deliver a notification through a channel (`created_at` is the instant the use case
    /// stamped, not the database's).
    notification_deliveries (id) {
        id -> Int8,
        channel_id -> Uuid,
        cluster_id -> Nullable<Uuid>,
        message_id -> Uuid,
        dedupe_key -> Text,
        severity -> Text,
        origin -> Text,
        actor_id -> Nullable<Uuid>,
        attempt -> Int4,
        outcome -> Text,
        retryable -> Bool,
        retry_after_seconds -> Nullable<Int4>,
        http_status_class -> Nullable<Int2>,
        latency_ms -> Int4,
        error_text -> Nullable<Text>,
        created_at -> Timestamptz,
    }
}

diesel::table! {
    /// The process favourites of a cluster.
    process_favorites (id) {
        id -> Uuid,
        user_id -> Uuid,
        cluster_id -> Uuid,
        cmdline_pattern -> Text,
        display_name -> Text,
        created_at -> Timestamptz,
    }
}

diesel::allow_tables_to_appear_in_same_query!(
    app_users,
    audit_log,
    cluster_members,
    clusters,
    notification_channels,
    notification_deliveries,
    process_favorites
);
