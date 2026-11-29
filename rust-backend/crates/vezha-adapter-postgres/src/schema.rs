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
//! declared by the slice that moves them. Not declared, and why (the five that exist only in test fixtures, VEZHA-35
//! comment `b6a4bc6b`): `cluster_access_grants`, `users`, `customers`, `daily_license_logs` and `enrollment_otps` belong to
//! the legacy `.NET` schema, are not in the baseline (a deployment that has them has them from the old application) and are
//! touched by NO query of PG1 (the favourites routes read `clusters`, `process_favorites` and `audit_log`); a `table!` for
//! a table that may not exist would make every statement that names it a runtime error on a deployment without it, so the
//! slice that moves such a query declares the table together with the probe it needs (`to_regclass`).
//!
//! `process_favorites` has a UNIQUE index on `(cluster_id, md5(cmdline_pattern))` (VEZHA-135) that a `table!` cannot
//! express; the repository relies on it through `ON CONFLICT DO NOTHING` with no conflict target.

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

diesel::allow_tables_to_appear_in_same_query!(audit_log, clusters, process_favorites);
