//! VEZHA-29 S-RAW-2: the declared SQL functions and operators of `src/functions.rs`, pinned without a database.
//!
//! One test per declared function. Each pins, at COMPILE time, the argument types (the argument is a value or an expression that
//! converts to exactly the declared SQL type: a wrong declaration does not build) and the SQL type of the result (`pin!`), and
//! at run time that the statement the DSL builds names the function the declaration says (the `debug_query` text contains its
//! SQL name and the number of bound parameters is the number of arguments). Where the function takes a column or an
//! expression, the test builds it from the declared tables, so the tables and the functions are proven to meet.
//!
//! The compile-time proofs the plan asks for (the S-RAW-3 .. S-RAW-14 shapes that no slice should meet for the first time) are the
//! last group: `aggregate_filter`, `distinct_on`, `FOR UPDATE .. SKIP LOCKED` on an aliased sub-select, a `Record<(..)>` read of
//! a set-returning function, a `FOR UPDATE` without `OF` inside a nested `single_value()`. The database tier test
//! `functions_db.rs` runs each of them.

#[macro_use]
#[path = "common/shapes.rs"]
mod shapes;

use diesel::expression::{AsExpression, Expression};
use diesel::pg::Pg;
use diesel::prelude::*;
use diesel::sql_types::{
    BigInt, Bool, Integer, Interval, Jsonb, Nullable, Oid, Text, Timestamptz, Uuid as UuidType,
};
use time::OffsetDateTime;
use vezha_adapter_postgres::functions::{
    RegexExpressionMethods, TextToJsonbMethods, Void, char_length, chr, coalesce,
    coalesce_nullable, coalesce3, current_setting, current_setting_missing_ok, date_bin,
    date_trunc, gen_random_uuid, greatest, hashtext, hashtextextended, jsonb_typeof, least, left,
    lower_text, now, nullif, pg_advisory_lock, pg_advisory_unlock, pg_advisory_xact_lock,
    pg_backend_pid, pg_database_size, pg_input_is_valid, pg_total_relation_size,
    pg_try_advisory_lock, pg_try_advisory_xact_lock, set_config, split_part, to_regclass,
    translate,
};
use vezha_adapter_postgres::schema::{audit_log, clusters, incidents, servers};

/// The SQL type of an expression, as a compile-time equation: `pin!(expr, Type)` does not build unless `expr` is an
/// expression of exactly that SQL type.
macro_rules! pin {
    ($expr:expr, $sql:ty) => {{
        fn pinned<E: Expression<SqlType = $sql>>(_: &E) {}
        pinned(&$expr)
    }};
}

/// The text diesel builds for `SELECT <expr>` and the number of parameters it binds.
macro_rules! built {
    ($expr:expr) => {{
        let query = diesel::select($expr);
        diesel::debug_query::<Pg, _>(&query).to_string()
    }};
}

/// The same over a table, for an expression that names one of its columns.
macro_rules! built_on {
    ($table:expr, $expr:expr) => {{
        let query = $table.select($expr);
        diesel::debug_query::<Pg, _>(&query).to_string()
    }};
}

fn a_time() -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH
}

// ---------------------------------------------------------------------------------------------------------------
// advisory locks and their keys
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn pg_advisory_xact_lock_takes_a_bigint_and_returns_void() {
    pin!(pg_advisory_xact_lock(7_i64), Void);
    let text = built!(pg_advisory_xact_lock(7_i64));
    assert!(text.contains("pg_advisory_xact_lock("), "{text}");
    assert!(text.contains("$1"), "the key is a bound parameter: {text}");
    assert!(!text.contains("$2"), "{text}");
}

#[test]
fn pg_try_advisory_xact_lock_takes_a_bigint_and_returns_bool() {
    pin!(pg_try_advisory_xact_lock(7_i64), Bool);
    let text = built!(pg_try_advisory_xact_lock(7_i64));
    assert!(text.contains("pg_try_advisory_xact_lock("), "{text}");
    assert!(!text.contains("$2"), "{text}");
}

#[test]
fn the_session_lock_trio_takes_a_bigint_and_answers_void_bool_bool() {
    pin!(pg_advisory_lock(7_i64), Void);
    pin!(pg_try_advisory_lock(7_i64), Bool);
    pin!(pg_advisory_unlock(7_i64), Bool);
    // the three are three different statements, and the session forms are not the transaction forms
    let session = [
        built!(pg_advisory_lock(7_i64)),
        built!(pg_try_advisory_lock(7_i64)),
        built!(pg_advisory_unlock(7_i64)),
    ];
    assert!(session[0].contains("pg_advisory_lock("), "{}", session[0]);
    assert!(
        session[1].contains("pg_try_advisory_lock("),
        "{}",
        session[1]
    );
    assert!(session[2].contains("pg_advisory_unlock("), "{}", session[2]);
    assert!(session.iter().all(|t| !t.contains("_xact_")), "{session:?}");
}

#[test]
fn hashtextextended_takes_a_text_and_a_bigint_seed_and_returns_a_bigint() {
    pin!(hashtextextended("vezha:license:x", 0_i64), BigInt);
    let text = built!(hashtextextended("vezha:license:x", 0_i64));
    assert!(text.contains("hashtextextended("), "{text}");
    assert!(text.contains("$2"), "two arguments: {text}");
    assert!(!text.contains("$3"), "{text}");
}

#[test]
fn hashtext_takes_a_text_and_returns_an_integer_that_becomes_a_lock_key_by_a_cast() {
    pin!(hashtext("name"), Integer);
    // the lock functions take a bigint: the 32-bit hash is cast, and the composition is typed
    pin!(
        pg_try_advisory_lock(hashtext("name").cast::<BigInt>()),
        Bool
    );
    pin!(pg_advisory_xact_lock(hashtextextended("name", 0_i64)), Void);
    let text = built!(pg_try_advisory_lock(hashtext("name").cast::<BigInt>()));
    assert!(text.contains("hashtext("), "{text}");
    assert!(text.contains("AS int8"), "{text}");
}

// ---------------------------------------------------------------------------------------------------------------
// settings
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn set_config_takes_two_texts_and_a_bool_and_returns_a_text() {
    pin!(set_config("statement_timeout", "5000", true), Text);
    // the value is a `Nullable<Text>` since S-RAW-0f (one declaration for the transaction helper and the migrator's RESET): an owned
    // String, a `&str` and an `Option` all bind to it, and the result stays a plain text
    pin!(
        set_config("statement_timeout", "5000".to_string(), true),
        Text
    );
    pin!(set_config("statement_timeout", None::<String>, false), Text);
    pin!(
        set_config("statement_timeout", Some("5000".to_string()), false),
        Text
    );
    let text = built!(set_config("statement_timeout", "5000", true));
    assert!(text.contains("set_config("), "{text}");
    assert!(text.contains("$3"), "three arguments: {text}");
}

#[test]
fn the_functions_moved_into_the_library_by_s_raw_0f_have_their_types() {
    // `pg_backend_pid()`, `now()`: no argument; an integer and a timestamptz
    pin!(pg_backend_pid(), Integer);
    pin!(now(), Timestamptz);
    let text = built!(pg_backend_pid());
    assert!(text.contains("pg_backend_pid()"), "{text}");
    let text = built!(now());
    assert!(text.contains("now()"), "{text}");
    // the incident-key helpers: texts and an integer position
    pin!(split_part("a:b:c", ":", 2), Text);
    pin!(translate("abc", "b", ""), Text);
    pin!(chr(92), Text);
    pin!(lower_text(Some("ABC".to_string())), Nullable<Text>);
    pin!(lower_text(None::<String>), Nullable<Text>);
    let text = built!(split_part("a:b:c", ":", 2));
    assert!(
        text.contains("split_part(") && text.contains("$3"),
        "{text}"
    );
    let text = built!(translate("abc", "b", ""));
    assert!(text.contains("translate("), "{text}");
    let text = built!(chr(92));
    assert!(text.contains("chr("), "{text}");
    // the SQL name of `lower_text` is `lower` (diesel's own `lower` is the range function)
    let text = built!(lower_text(Some("ABC".to_string())));
    assert!(text.contains("lower("), "{text}");
}

#[test]
fn current_setting_takes_a_text_and_returns_a_text() {
    pin!(current_setting("statement_timeout"), Text);
    let text = built!(current_setting("statement_timeout"));
    assert!(text.contains("current_setting("), "{text}");
    assert!(!text.contains("$2"), "{text}");
}

#[test]
fn current_setting_missing_ok_takes_a_text_and_a_bool_and_returns_a_nullable_text() {
    pin!(
        current_setting_missing_ok("vezha.unknown", true),
        Nullable<Text>
    );
    let text = built!(current_setting_missing_ok("vezha.unknown", true));
    assert!(text.contains("current_setting("), "same SQL name: {text}");
    assert!(text.contains("$2"), "two arguments: {text}");
}

// ---------------------------------------------------------------------------------------------------------------
// catalogue, identity, validity
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn to_regclass_takes_a_text_and_returns_a_nullable_oid() {
    pin!(to_regclass("public.servers"), Nullable<Oid>);
    let text = built!(to_regclass("public.servers"));
    assert!(text.contains("to_regclass("), "{text}");
}

#[test]
fn gen_random_uuid_takes_nothing_and_returns_a_uuid() {
    pin!(gen_random_uuid(), UuidType);
    let text = built!(gen_random_uuid());
    assert!(text.contains("gen_random_uuid()"), "{text}");
    assert!(!text.contains("$1"), "{text}");
}

#[test]
fn pg_input_is_valid_takes_a_nullable_text_and_a_type_name_and_returns_a_nullable_bool() {
    // a plain text and a nullable column both go in (the incident metadata is `metadata_json TEXT NULL`)
    pin!(pg_input_is_valid("{}", "jsonb"), Nullable<Bool>);
    pin!(
        pg_input_is_valid(incidents::metadata_json, "jsonb"),
        Nullable<Bool>
    );
    let text = built!(pg_input_is_valid("{}", "jsonb"));
    assert!(text.contains("pg_input_is_valid("), "{text}");
    assert!(text.contains("$2"), "two arguments: {text}");
}

// ---------------------------------------------------------------------------------------------------------------
// scalar helpers
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn nullif_takes_a_nullable_value_and_a_sentinel_of_its_type_and_returns_a_nullable() {
    pin!(nullif(servers::alias, ""), Nullable<Text>);
    pin!(nullif("a", "a"), Nullable<Text>);
    // a plain (NOT NULL) column goes in through `.nullable()`: diesel does not lift an expression by itself
    pin!(
        nullif(clusters::offline_threshold_seconds.nullable(), 0),
        Nullable<Integer>
    );
    let text = built!(nullif("a".into_sql::<Nullable<Text>>(), "a"));
    assert!(text.to_lowercase().contains("nullif("), "{text}");
}

#[test]
fn coalesce_answers_the_plain_type_for_a_plain_fallback_and_the_nullable_type_for_a_nullable_one() {
    // a nullable column and a plain fallback: the plain type
    pin!(coalesce(servers::alias, "none"), Text);
    pin!(coalesce(servers::platform_paused.nullable(), false), Bool);
    // a plain column goes in as the FALLBACK as it is, and as the first argument through `.nullable()`
    pin!(
        coalesce(
            clusters::offline_threshold_seconds.nullable(),
            clusters::offline_threshold_seconds
        ),
        Integer
    );
    // a nullable fallback leaves the result nullable
    pin!(
        coalesce_nullable(servers::alias, servers::hostname),
        Nullable<Text>
    );
    pin!(
        coalesce_nullable(servers::alias, "x".into_sql::<Nullable<Text>>()),
        Nullable<Text>
    );
    // three arguments, the last plain: plain
    pin!(coalesce3(servers::alias, servers::hostname, "none"), Text);
    for text in [
        built_on!(servers::table, coalesce(servers::alias, "none")),
        built_on!(
            servers::table,
            coalesce_nullable(servers::alias, servers::hostname)
        ),
        built_on!(
            servers::table,
            coalesce3(servers::alias, servers::hostname, "none")
        ),
    ] {
        assert!(text.to_lowercase().contains("coalesce("), "{text}");
    }
    assert_eq!(
        built_on!(
            servers::table,
            coalesce3(servers::alias, servers::hostname, "none")
        )
        .matches('$')
        .count(),
        1,
        "the fallback is the only bound parameter"
    );
}

#[test]
fn greatest_and_least_take_two_of_one_type_and_return_that_type() {
    pin!(greatest(clusters::offline_threshold_seconds, 180), Integer);
    pin!(
        least(clusters::offline_threshold_seconds, 2_147_483_647),
        Integer
    );
    // two bare Rust values fit both `T` and `Nullable<T>`, so the type is named once: `.into_sql::<T>()` (a column names it too)
    pin!(greatest(1_i64.into_sql::<BigInt>(), 2_i64), BigInt);
    pin!(
        least(a_time().into_sql::<Timestamptz>(), a_time()),
        Timestamptz
    );
    // a nullable operand keeps the result nullable (the SQL functions skip NULLs)
    pin!(
        greatest(servers::last_seen_at, Some(a_time())),
        Nullable<Timestamptz>
    );
    let text = built!(greatest(1_i32.into_sql::<Integer>(), 2));
    assert!(text.to_lowercase().contains("greatest("), "{text}");
    let text = built!(least(1_i32.into_sql::<Integer>(), 2));
    assert!(text.to_lowercase().contains("least("), "{text}");
}

#[test]
fn left_takes_a_text_and_an_integer_and_returns_a_text() {
    pin!(left(audit_log::action, 3), Text);
    pin!(left("abcdef", 3), Text);
    let text = built!(left("abcdef", 3));
    assert!(text.to_lowercase().contains("left("), "{text}");
    assert!(text.contains("$2"), "{text}");
}

#[test]
fn char_length_takes_a_text_and_returns_an_integer() {
    pin!(char_length("abc"), Integer);
    pin!(char_length(audit_log::action), Integer);
    let text = built!(char_length("abc"));
    assert!(text.contains("char_length("), "{text}");
}

#[test]
fn jsonb_typeof_takes_a_nullable_jsonb_and_returns_a_nullable_text() {
    pin!(jsonb_typeof(audit_log::metadata), Nullable<Text>);
    pin!(
        jsonb_typeof(serde_json::json!({"a": 1}).into_sql::<Nullable<Jsonb>>()),
        Nullable<Text>
    );
    let text = built_on!(audit_log::table, jsonb_typeof(audit_log::metadata));
    assert!(text.contains("jsonb_typeof("), "{text}");
}

// ---------------------------------------------------------------------------------------------------------------
// time
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn date_trunc_takes_a_field_an_instant_and_a_zone_and_returns_an_instant() {
    pin!(date_trunc("day", a_time(), "UTC"), Timestamptz);
    pin!(date_trunc("day", audit_log::created_at, "UTC"), Timestamptz);
    let text = built!(date_trunc("day", a_time(), "UTC"));
    assert!(text.contains("date_trunc("), "{text}");
    assert!(text.contains("$3"), "three arguments: {text}");
    assert!(!text.contains("$4"), "{text}");
}

#[test]
fn date_bin_takes_an_interval_and_two_instants_and_returns_an_instant() {
    let stride = diesel::pg::data_types::PgInterval::from_microseconds(900_000_000);
    pin!(date_bin(stride, a_time(), a_time()), Timestamptz);
    pin!(
        date_bin(stride, audit_log::created_at, a_time()),
        Timestamptz
    );
    let text = built!(date_bin(stride, a_time(), a_time()));
    assert!(text.contains("date_bin("), "{text}");
    assert!(text.contains("$3"), "{text}");
    // the stride is an interval, not a number
    fn takes_an_interval<E: AsExpression<Interval>>(_: E) {}
    takes_an_interval(stride);
}

// ---------------------------------------------------------------------------------------------------------------
// sizes
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn pg_database_size_takes_a_text_and_returns_a_bigint() {
    pin!(pg_database_size("postgres"), BigInt);
    let text = built!(pg_database_size("postgres"));
    assert!(text.contains("pg_database_size("), "{text}");
}

#[test]
fn pg_total_relation_size_takes_a_nullable_oid_and_returns_a_nullable_bigint() {
    pin!(
        pg_total_relation_size(to_regclass("public.servers")),
        Nullable<BigInt>
    );
    pin!(
        pg_total_relation_size(1_u32.into_sql::<Nullable<Oid>>()),
        Nullable<BigInt>
    );
    let text = built!(pg_total_relation_size(to_regclass("public.servers")));
    assert!(text.contains("pg_total_relation_size("), "{text}");
    assert!(text.contains("to_regclass("), "{text}");
}

// ---------------------------------------------------------------------------------------------------------------
// operators
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn the_regex_operators_take_a_text_and_a_pattern_and_return_a_bool() {
    pin!(servers::name.regex_match("^web-"), Bool);
    pin!(servers::name.regex_not_match("^web-"), Bool);
    pin!(servers::name.regex_match_insensitive("^web-"), Bool);
    pin!(servers::name.regex_not_match_insensitive("^web-"), Bool);
    // a nullable operand makes the answer nullable, as in SQL
    pin!(servers::alias.regex_match("^web-"), Nullable<Bool>);
    let texts = [
        built_on!(servers::table, servers::name.regex_match("^web-")),
        built_on!(servers::table, servers::name.regex_not_match("^web-")),
        built_on!(
            servers::table,
            servers::name.regex_match_insensitive("^web-")
        ),
        built_on!(
            servers::table,
            servers::name.regex_not_match_insensitive("^web-")
        ),
    ];
    // longest operators first: `~` is in every one of them
    assert!(
        texts[0].contains(" ~ ") && !texts[0].contains("!~") && !texts[0].contains("~*"),
        "{}",
        texts[0]
    );
    assert!(
        texts[1].contains(" !~ ") && !texts[1].contains("~*"),
        "{}",
        texts[1]
    );
    assert!(
        texts[2].contains(" ~* ") && !texts[2].contains("!~"),
        "{}",
        texts[2]
    );
    assert!(texts[3].contains(" !~* "), "{}", texts[3]);
    assert!(
        texts.iter().all(|t| t.contains("$1")),
        "the pattern is bound: {texts:?}"
    );
}

#[test]
fn diesels_own_jsonb_methods_cover_the_operators_the_statements_use() {
    use diesel::expression_methods::{PgArrayExpressionMethods, PgJsonbExpressionMethods};
    // `metadata->>'status' = 'started'`, `metadata || $patch::jsonb`, `metadata @> $x`, `metadata ? 'k'`, `metadata - 'k'`
    pin!(
        audit_log::metadata.retrieve_as_text("status"),
        Nullable<Text>
    );
    pin!(
        audit_log::metadata.concat(serde_json::json!({"status": "done"})),
        Nullable<Jsonb>
    );
    pin!(
        audit_log::metadata.contains(serde_json::json!({"status": "started"})),
        Nullable<Bool>
    );
    pin!(audit_log::metadata.has_key("status"), Nullable<Bool>);
    pin!(audit_log::metadata.remove("status"), Nullable<Jsonb>);
    // `agent_capabilities @> ARRAY['x']::text[]`
    pin!(
        servers::agent_capabilities.contains(vec!["terminal".to_string()]),
        Bool
    );
    // jsonb back to text: `(metadata || patch)::text` is diesel's own typed cast
    pin!(
        audit_log::metadata
            .concat(serde_json::json!({}))
            .assume_not_null()
            .cast::<Text>(),
        Text
    );
}

#[test]
fn a_text_column_is_read_as_jsonb_by_the_declared_postfix_operator() {
    // `metadata_json::jsonb` (the incident metadata is TEXT): nullable stays nullable, plain stays plain
    pin!(incidents::metadata_json.parse_as_jsonb(), Nullable<Jsonb>);
    pin!(incidents::title.parse_as_jsonb(), Jsonb);
    pin!(
        jsonb_typeof(incidents::metadata_json.parse_as_jsonb()),
        Nullable<Text>
    );
    // and it composes with diesel's own jsonb methods
    pin!(
        incidents::metadata_json
            .parse_as_jsonb()
            .retrieve_as_text("dim_hash"),
        Nullable<Text>
    );
    let text = built_on!(incidents::table, incidents::metadata_json.parse_as_jsonb());
    assert!(text.contains("::jsonb"), "{text}");
}

// ---------------------------------------------------------------------------------------------------------------
// the shapes the slices of the program meet first (compile proofs and the text they build; the database tier runs them)
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn a_filtered_aggregate_builds_count_and_min_with_filter_clauses() {
    let query = filtered_aggregate!();
    let text = diesel::debug_query::<Pg, _>(&query).to_string();
    assert_eq!(text.matches("FILTER ( WHERE").count(), 2, "{text}");
    assert!(text.contains("count(") && text.contains("min("), "{text}");
    assert!(text.contains("GROUP BY"), "{text}");
}

#[test]
fn a_distinct_on_builds_a_distinct_on_the_given_column() {
    let query = distinct_on_query!();
    let text = diesel::debug_query::<Pg, _>(&query).to_string();
    assert!(
        text.contains("DISTINCT ON (\"servers\".\"cluster_id\")"),
        "{text}"
    );
}

#[test]
fn a_skip_locked_batch_on_an_aliased_subselect_builds_inside_a_delete() {
    let query = skip_locked_delete!(100);
    let text = diesel::debug_query::<Pg, _>(&query).to_string();
    assert!(text.contains("FOR UPDATE SKIP LOCKED"), "{text}");
    assert!(
        text.contains("left("),
        "the declared function is inside the sub-select: {text}"
    );
    assert!(
        text.contains("doomed_log"),
        "the alias names the sub-select's table: {text}"
    );
    assert!(text.contains("LIMIT"), "{text}");
}

#[test]
fn a_record_read_of_a_set_returning_function_builds_one_select() {
    let query = record_read!(serde_json::json!({"a": 1}));
    let text = diesel::debug_query::<Pg, _>(&query).to_string();
    assert!(text.contains("jsonb_each("), "{text}");
    // and the result type is the tuple the record carries
    fn is_record_of_text_and_jsonb<Q>(_: &Q)
    where
        Q: diesel::query_builder::AsQuery,
        Q::SqlType: diesel::sql_types::SqlType,
    {
    }
    is_record_of_text_and_jsonb(&query);
}

#[test]
fn a_for_update_without_of_inside_a_nested_single_value_builds() {
    let query = nested_lock_query!();
    let text = diesel::debug_query::<Pg, _>(&query).to_string();
    // three locking clauses: the outer one and the two scalar sub-selects, none of them with `OF`
    assert_eq!(text.matches("FOR ").count(), 3, "{text}");
    assert!(text.contains("FOR KEY SHARE SKIP LOCKED"), "{text}");
    assert!(text.contains("FOR UPDATE SKIP LOCKED"), "{text}");
    assert!(!text.contains(" OF "), "{text}");
}
