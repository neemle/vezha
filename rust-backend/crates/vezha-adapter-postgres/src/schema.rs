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
    /// An incident (VEZHA-208 E-INC-8: the evaluator's legacy-incident lookup and the start-up read of the one-open index are the
    /// first statements of this adapter on it). The columns an `ALTER TABLE .. ADD COLUMN` added are last, in the order the baseline
    /// adds them (`server_id` .. `acknowledged_by`, then the three of E-INC: `alert_key`, `last_notified_at`, `repeat_count`). The
    /// partial unique index `idx_incidents_one_open_per_alert` on `(cluster_id, server_id, alert_key) WHERE ended_at IS NULL AND
    /// alert_key IS NOT NULL` is built by the schema script or the owner-run script, and cannot be declared here.
    incidents (id) {
        id -> Uuid,
        cluster_id -> Uuid,
        title -> Text,
        created_at -> Timestamptz,
        server_id -> Nullable<Uuid>,
        #[sql_name = "type"]
        type_ -> Text,
        severity -> Text,
        is_global -> Bool,
        started_at -> Nullable<Timestamptz>,
        ended_at -> Nullable<Timestamptz>,
        metadata_json -> Nullable<Text>,
        acknowledged_at -> Nullable<Timestamptz>,
        acknowledged_by -> Nullable<Uuid>,
        alert_key -> Nullable<Text>,
        last_notified_at -> Nullable<Timestamptz>,
        repeat_count -> Int4,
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
    /// The bookkeeping of a cluster's notification policy store (VEZHA-208 S9b): the stored policy (an envelope), the
    /// two versions (the policy's, and the state's that every commit compares and bumps), the next full tick and the
    /// earliest wake-up of the cluster's rows, and how many retention passes failed in a row (S9b-3: the next full
    /// tick backs off with it). Times are whole seconds since the epoch.
    notification_policy_clusters (cluster_id) {
        cluster_id -> Uuid,
        policy_json -> Nullable<Jsonb>,
        policy_version -> Int8,
        state_version -> Int8,
        full_tick_at -> Int8,
        next_wakeup -> Nullable<Int8>,
        retention_failures -> Int4,
    }
}

diesel::table! {
    /// The state rows of the policy engine: one row per alert, group, flap history, legacy incident list or held clear
    /// (`family`), `row_key` the key of the engine's map, `body` an envelope, `wake_at` when the engine wants to look
    /// at it again.
    notification_policy_rows (cluster_id, family, row_key) {
        cluster_id -> Uuid,
        family -> Text,
        row_key -> Text,
        body -> Jsonb,
        wake_at -> Nullable<Int8>,
    }
}

diesel::table! {
    /// The outbox of the policy store: a notice to send, committed with the state that produced it. `state_version`
    /// and `ordinal` name the commit and the place in it (unique), `identity` is what a receiver deduplicates on,
    /// `sent_at` is NULL while it waits.
    notification_policy_outbox (id) {
        id -> Int8,
        cluster_id -> Uuid,
        state_version -> Int8,
        ordinal -> Int4,
        identity -> Text,
        notice -> Jsonb,
        created_at -> Int8,
        sent_at -> Nullable<Int8>,
    }
}

diesel::table! {
    /// The decision log of the policy store: what happened to an alert (opened, escalated, acknowledged, resolved) and
    /// why a notice was held or dropped (`suppressed`).
    notification_policy_log (id) {
        id -> Int8,
        cluster_id -> Uuid,
        logged_at -> Int8,
        word -> Text,
        alert -> Text,
        decision -> Jsonb,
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
    notification_policy_clusters,
    notification_policy_log,
    notification_policy_outbox,
    notification_policy_rows,
    process_favorites
);
