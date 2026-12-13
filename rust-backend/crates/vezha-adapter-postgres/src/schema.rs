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
//! Each table is declared with all of its columns (a partial declaration is a drift the test would have to be taught
//! about; until VEZHA-29 S-RAW-2 only the tables a repository of this crate read or wrote were declared, the others were
//! left to the slice that moved them: see the last paragraph). Not declared HERE, and why (the five that exist only in test fixtures, VEZHA-35
//! comment `b6a4bc6b`): `cluster_access_grants`, `users`, `customers`, `daily_license_logs` and `enrollment_otps` belong to
//! the legacy `.NET` schema and are not in the baseline (a deployment that has them has them from the old application); a
//! `table!` here would be compared with a baseline that has no such table. PG2b's `cluster_access_grants` is the one that moved:
//! the access repository (`access.rs`) declares it PRIVATELY, with the two columns it reads, and meets a deployment without it
//! the way the code before it did, by the SQLSTATE of an undefined table (42P01): nobody holds a grant. The database tier test
//! `access_contract` runs the contract on both (no table, and the table made by the test).
//!
//! `process_favorites` has a UNIQUE index on `(cluster_id, md5(cmdline_pattern))` (VEZHA-135) that a `table!` cannot
//! express; the repository relies on it through `ON CONFLICT DO NOTHING` with no conflict target.
//!
//! **VEZHA-29 S-RAW-2 (the typed foundation of the raw-SQL removal).** Every other table of the baseline is declared here too
//! (the 26 business tables after the first eleven, then the 3 metrics tables), so the slice that moves a statement finds its
//! tables ready and declares none: 40 in all, `allow_tables_to_appear_in_same_query!` for every pair. They were generated from
//! a database the baseline built (the business baseline plus the partitioned metrics schema of VEZHA-31), read from
//! `information_schema`, then patched by hand where a generator cannot know: the three array columns are `Array<Text>` /
//! `Array<Timestamptz>` (the generator says `Array<Nullable<..>>`, the baseline has no NULL element), and `metric_samples`,
//! which has NO primary key (a TimescaleDB hypertable in production), carries the key diesel insists on as a declaration only
//! (its own comment says so). `incidents.type` is the keyword column, `type_` under `#[sql_name]`, as the generator writes it. `metric_samples_1m` is declared TWICE (VEZHA-29 S-RAW-2b, QA finding QF-2):
//! here with the eight columns every form of the metrics database has (the live TimescaleDB aggregate included), and with the ninth
//! generated `labels_key` of the partitioned plain form in [`crate::schema_partitioned`], which nothing imports until S-RAW-16. The tables of the legacy `.NET` schema are still not here
//! (see above: each slice that reads one declares it privately), and the catalogue relations are in [`crate::catalog`].
//! `tests/schema_reflection.rs` compares all 40 with the database, the partitioned and the key-less ones included.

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

diesel::table! {
    /// A named group of alert rules of a cluster: the cooldown and the channels the rules of the group share.
    alert_rule_groups (id) {
        id -> Uuid,
        user_id -> Uuid,
        cluster_id -> Uuid,
        name -> Text,
        cooldown_seconds -> Int4,
        channels_json -> Nullable<Text>,
        created_at -> Timestamptz,
    }
}

diesel::table! {
    /// An alert rule of a cluster: the metric, the comparator, the warning and critical thresholds (each with its own switch), the cooldown, the channels (a JSON text) and the optional group and target user.
    alert_rules (id) {
        id -> Uuid,
        user_id -> Uuid,
        cluster_id -> Uuid,
        metric_key -> Text,
        comparator -> Text,
        warn_enabled -> Bool,
        warn_threshold -> Int4,
        crit_enabled -> Bool,
        crit_threshold -> Int4,
        created_at -> Timestamptz,
        dimension_filter_json -> Nullable<Text>,
        cooldown_seconds -> Int4,
        channels_json -> Nullable<Text>,
        target_user_id -> Nullable<Uuid>,
        group_id -> Nullable<Uuid>,
    }
}

diesel::table! {
    /// A one-time bootstrap token of a server: only the hash is stored, the token itself never.
    bootstrap_tokens (token_hash) {
        token_hash -> Bytea,
        server_id -> Uuid,
        expires_at -> Timestamptz,
        created_at -> Timestamptz,
    }
}

diesel::table! {
    /// The certificate authority of the agent channel: the certificate, its key (PEM) and the serial counter. One row, `id` 1.
    ca_credentials (id) {
        id -> Int4,
        cert_pem -> Text,
        key_pem -> Text,
        serial_counter -> Int8,
        created_at -> Timestamptz,
    }
}

diesel::table! {
    /// An invitation to join a cluster by e-mail, with the role offered.
    cluster_invitations (id) {
        id -> Uuid,
        cluster_id -> Uuid,
        email -> Text,
        role -> Text,
        invited_by_user_id -> Uuid,
        created_at -> Timestamptz,
    }
}

diesel::table! {
    /// The one-time code that lets an agent enrol into a cluster (one row per cluster) and the attempts made against it.
    cluster_join_otps (cluster_id) {
        cluster_id -> Uuid,
        otp -> Text,
        expires_at -> Timestamptz,
        attempts -> Int4,
        last_attempt_at -> Nullable<Timestamptz>,
    }
}

diesel::table! {
    /// The day's total of verification mails sent (the day starts at `day_start`): the daily cap of the mail guard.
    email_verification_daily_total (day_start) {
        day_start -> Timestamptz,
        sent -> Int8,
    }
}

diesel::table! {
    /// The verification mails sent to an address, by the hash of the address: the send instants of the window (`timestamptz[]`) and the last one.
    email_verification_sends (address_hash) {
        address_hash -> Text,
        sent_at -> Array<Timestamptz>,
        last_sent_at -> Timestamptz,
    }
}

diesel::table! {
    /// The verification mails sent for a user: the send instants of the window (`timestamptz[]`) and the last one.
    email_verification_user_sends (user_id) {
        user_id -> Uuid,
        sent_at -> Array<Timestamptz>,
        last_sent_at -> Timestamptz,
    }
}

diesel::table! {
    /// The countries or continents a customer blocks from its servers (`level` and `code`).
    geo_blocks (id) {
        id -> Uuid,
        customer_id -> Uuid,
        level -> Text,
        code -> Text,
        created_at -> Timestamptz,
    }
}

diesel::table! {
    /// The platform-wide geo blocks (`level`, `code` and the kind of block).
    global_geo_blocks (id) {
        id -> Uuid,
        level -> Text,
        code -> Text,
        block_type -> Text,
        created_at -> Timestamptz,
    }
}

diesel::table! {
    /// The events of an incident (opened, acknowledged, resolved, notified ...), oldest first by `created_at`.
    incident_events (id) {
        id -> Uuid,
        incident_id -> Uuid,
        event_type -> Text,
        message -> Text,
        created_at -> Timestamptz,
    }
}

diesel::table! {
    /// The metric samples copied next to an incident when it opens (`id` is a bigserial; the sample's labels travel as a JSON text).
    incident_metric_snapshots (id) {
        id -> Int8,
        incident_id -> Uuid,
        server_id -> Uuid,
        metric_key -> Text,
        labels_json -> Nullable<Text>,
        metric_value -> Float8,
        recorded_at -> Timestamptz,
    }
}

diesel::table! {
    /// An incident of a cluster: what fired (`type`, `severity`, the alert key), on which server (NULL for a global one), when it started and ended, and the acknowledge and notify marks. The columns an `ALTER TABLE .. ADD COLUMN` added are last, in the order the baseline adds them.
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
    /// A licence issued to a customer: its level (free text), the first day, the duration and the last day, the pause, cancel and delete marks, and the trial flag.
    licenses (id) {
        id -> Uuid,
        customer_id -> Uuid,
        level -> Text,
        start_date -> Date,
        duration_months -> Int4,
        end_date -> Date,
        paused_at -> Nullable<Timestamptz>,
        pause_reason -> Nullable<Text>,
        created_by_user_id -> Uuid,
        created_at -> Timestamptz,
        is_active -> Bool,
        cancelled_at -> Nullable<Timestamptz>,
        cancel_reason -> Nullable<Text>,
        cancel_comment -> Nullable<Text>,
        deleted_at -> Nullable<Timestamptz>,
        is_trial -> Bool,
    }
}

diesel::table! {
    /// What an MCP token may do on one server: the level and whether each call needs approval.
    mcp_token_grants (token_id, server_id) {
        token_id -> Uuid,
        server_id -> Uuid,
        level -> Text,
        requires_approval -> Bool,
        created_at -> Timestamptz,
    }
}

diesel::table! {
    /// An MCP access token of a cluster: only the prefix and the hash are stored; the expiry, the revoke marks and the last use.
    mcp_tokens (id) {
        id -> Uuid,
        cluster_id -> Uuid,
        created_by -> Uuid,
        name -> Text,
        token_prefix -> Text,
        token_hash -> Bytea,
        expires_at -> Timestamptz,
        revoked_at -> Nullable<Timestamptz>,
        revoked_by -> Nullable<Uuid>,
        revoked_reason -> Nullable<Text>,
        last_used_at -> Nullable<Timestamptz>,
        last_used_ip -> Nullable<Text>,
        created_at -> Timestamptz,
    }
}

diesel::table! {
    /// A notification that was given up on: the channel and incident it was for, the kind, how many attempts and the class of the last error.
    notification_dead_letters (id) {
        id -> Int8,
        channel_id -> Nullable<Uuid>,
        incident_id -> Nullable<Uuid>,
        kind -> Text,
        channel_type -> Text,
        attempts -> Int4,
        error_class -> Text,
        created_at -> Timestamptz,
    }
}

diesel::table! {
    /// A one-time code by purpose (`otp_type`) and subject: the e-mail verification codes and the like. The primary key is `(otp_type, subject_id)`.
    otps (otp_type, subject_id) {
        otp_type -> Text,
        subject_id -> Uuid,
        otp -> Text,
        expires_at -> Timestamptz,
        created_at -> Timestamptz,
        attempts -> Int4,
    }
}

diesel::table! {
    /// A refresh token of a session: the token itself, its user and its expiry.
    refresh_tokens (token) {
        token -> Text,
        user_id -> Uuid,
        expires_at -> Timestamptz,
    }
}

diesel::table! {
    /// The agent certificates that were revoked, by serial (hex): the server, the reason and when.
    revoked_agent_certs (serial_hex) {
        serial_hex -> Text,
        server_id -> Nullable<Uuid>,
        reason -> Text,
        revoked_at -> Timestamptz,
    }
}

diesel::table! {
    /// The licence a server holds from a day on (`activates_at`) until it is deactivated (`deactivated_at`, NULL while it holds).
    server_license_assignments (id) {
        id -> Uuid,
        server_id -> Uuid,
        license_id -> Uuid,
        activates_at -> Date,
        deactivated_at -> Nullable<Date>,
        created_at -> Timestamptz,
    }
}

diesel::table! {
    /// The MCP mode of a server (`mode`), the instant a temporary full mode ends and the allowed roots (a JSON array).
    server_mcp_settings (server_id) {
        server_id -> Uuid,
        mode -> Text,
        full_until -> Nullable<Timestamptz>,
        roots -> Jsonb,
        updated_by -> Nullable<Uuid>,
        updated_at -> Timestamptz,
    }
}

diesel::table! {
    /// The one-time code that lets a known server reconnect (one row per server) and the attempts made against it.
    server_reconnect_otps (server_id) {
        server_id -> Uuid,
        otp -> Text,
        expires_at -> Timestamptz,
        attempts -> Int4,
        last_attempt_at -> Nullable<Timestamptz>,
    }
}

diesel::table! {
    /// A monitored server of a cluster: its name and alias, the agent's identity secret and the pending one of a rotation (bytes), what the agent reported (`hostname`, `os`, `arch`, `agent_version`, `has_gui`, `agent_capabilities` as a `text[]`), the address marks (`pinned_ip`, `last_ip`, `ip_stick_mode`), the pause and the ingest mode.
    servers (id) {
        id -> Uuid,
        cluster_id -> Uuid,
        name -> Text,
        created_at -> Timestamptz,
        identity_secret -> Nullable<Bytea>,
        pending_identity_secret -> Nullable<Bytea>,
        pending_identity_expires_at -> Nullable<Timestamptz>,
        hostname -> Nullable<Text>,
        os -> Nullable<Text>,
        pinned_ip -> Nullable<Text>,
        platform_paused -> Bool,
        ingest_mode -> Text,
        alias -> Nullable<Text>,
        ip_stick_mode -> Bool,
        agent_version -> Nullable<Text>,
        arch -> Nullable<Text>,
        last_ip -> Nullable<Text>,
        last_seen_at -> Nullable<Timestamptz>,
        has_gui -> Nullable<Bool>,
        agent_capabilities -> Array<Text>,
    }
}

diesel::table! {
    /// A token that links a user's Telegram chat: valid until `expires_at`, spent at `used_at`.
    telegram_link_tokens (id) {
        id -> Uuid,
        user_id -> Uuid,
        token -> Text,
        expires_at -> Timestamptz,
        used_at -> Nullable<Timestamptz>,
    }
}

// ---- the metrics tables (the metrics database; see the module comment) ----

diesel::table! {
    /// The watermark of each maintenance worker of the partitioned metrics stack (VEZHA-31): one row per worker `name`.
    metric_maintenance_state (name) {
        name -> Text,
        watermark -> Nullable<Timestamptz>,
        updated_at -> Timestamptz,
    }
}

diesel::table! {
    /// The raw metric samples of a server (the server's id as TEXT, not a uuid). **The table has no primary key and the production one is a TimescaleDB hypertable on `recorded_at` (the partitioned plain-Postgres form of VEZHA-31 is `PARTITION BY RANGE (recorded_at)`): the key below is a declaration diesel's `table!` requires, NOT a constraint of the database, and no row is unique by it.** (VEZHA-29 S-RAW-2b, QA finding QF-3: so `find(key)` is a four-column filter that reads EVERY duplicate, `update(&row)` / `delete(&row)` of an `Identifiable` act on every row of the key, `on_conflict(<the key>).do_update()` compiles and the server refuses it at run time (42P10), and `on_conflict_do_nothing()` dedupes nothing: write with a plain `INSERT`, filter with `.filter(..)`, and never rely on the key.) The metrics tables live in the metrics database, a separate one in production, and never in a query with a business table.
    metric_samples (server_id, metric_key, recorded_at, labels_json) {
        server_id -> Text,
        metric_key -> Text,
        metric_value -> Float8,
        recorded_at -> Timestamptz,
        labels_json -> Text,
    }
}

diesel::table! {
    /// The one-minute aggregate of `metric_samples` (the historical charts read it), as it is on EVERY form of the metrics database: the eight columns of the TimescaleDB continuous aggregate of production (the partitioned plain form of VEZHA-31, `PARTITION BY RANGE (bucket)`, has them and a ninth, `labels_key`, which is declared by [`crate::schema_partitioned`] and by nothing else: VEZHA-29 S-RAW-2b, the QA finding QF-2: a default read of a nine-column declaration names `labels_key` and fails with 42703 on the live aggregate, although it compiles). The key is the natural key of the rows, NOT a constraint of either form (the live aggregate has none, the partitioned form's primary key carries `labels_key` instead): `find(key)` is a four-column filter.
    metric_samples_1m (server_id, bucket, metric_key, labels_json) {
        bucket -> Timestamptz,
        server_id -> Text,
        metric_key -> Text,
        labels_json -> Text,
        avg_val -> Float8,
        min_val -> Float8,
        max_val -> Float8,
        sample_count -> Int8,
    }
}

diesel::allow_tables_to_appear_in_same_query!(
    alert_rule_groups,
    alert_rules,
    app_users,
    audit_log,
    bootstrap_tokens,
    ca_credentials,
    cluster_invitations,
    cluster_join_otps,
    cluster_members,
    clusters,
    email_verification_daily_total,
    email_verification_sends,
    email_verification_user_sends,
    geo_blocks,
    global_geo_blocks,
    incident_events,
    incident_metric_snapshots,
    incidents,
    licenses,
    mcp_token_grants,
    mcp_tokens,
    metric_maintenance_state,
    metric_samples,
    metric_samples_1m,
    notification_channels,
    notification_dead_letters,
    notification_deliveries,
    notification_policy_clusters,
    notification_policy_log,
    notification_policy_outbox,
    notification_policy_rows,
    otps,
    process_favorites,
    refresh_tokens,
    revoked_agent_certs,
    server_license_assignments,
    server_mcp_settings,
    server_reconnect_otps,
    servers,
    telegram_link_tokens
);
