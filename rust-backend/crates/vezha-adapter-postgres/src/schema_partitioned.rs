//! The NINE-column form of `metric_samples_1m` (VEZHA-29 S-RAW-2b, the QA finding QF-2 of S-RAW-2): the plain partitioned form of the
//! metrics database (VEZHA-31, `PARTITION BY RANGE (bucket)`), whose primary key carries `labels_key`, a STORED generated column (the
//! SHA-256 of `labels_json`, never written by a statement: `GENERATED ALWAYS`). The live metrics database is a TimescaleDB continuous
//! aggregate WITHOUT that column, so a default read of this declaration (`table.load()`, `select(all_columns)`, `find(key)`) fails there at
//! run time with 42703 although it compiles. The read table (`crate::schema::metric_samples_1m`, eight columns, on both forms) is the one
//! every reader uses; THIS declaration is for the rollup of the partitioned stack (S-RAW-16: `ON CONFLICT (server_id, bucket, metric_key,
//! labels_key)`) and nothing else. `tests/metric_samples_1m_forms.rs` pins that no other file names `schema_partitioned`.
//!
//! The table has the same SQL name as the read table (`metric_samples_1m`): the two Rust declarations are two views of one relation, kept
//! in separate modules so that a `use schema::metric_samples_1m` can never be this one by accident. It is NOT in
//! `allow_tables_to_appear_in_same_query!` (it joins nothing).

diesel::table! {
    /// The partitioned form: the eight columns of the aggregate and `labels_key` (generated, part of the primary key).
    metric_samples_1m (server_id, bucket, metric_key, labels_key) {
        bucket -> Timestamptz,
        server_id -> Text,
        metric_key -> Text,
        labels_json -> Text,
        avg_val -> Float8,
        min_val -> Float8,
        max_val -> Float8,
        sample_count -> Int8,
        labels_key -> Text,
    }
}
