//! VEZHA-29 S-RAW-2 QA, plain tier: the exact SQL text diesel generates for the operators and the shapes the later slices compose
//! (precedence and parentheses), pinned with `diesel::debug_query`; no server.
//!
//! The question of each test is "what does the statement say when the declared pieces are combined", because the typed pieces
//! (`parse_as_jsonb`, the regular-expression operators) are `infix_operator!` / `postfix_operator!` expansions that print no
//! parentheses of their own: the parentheses must come from the operands, and these tests say which operands bring them.
use diesel::debug_query;
use diesel::dsl::case_when;
use diesel::pg::Pg;
use diesel::prelude::*;
use diesel::query_builder::AsQuery;
use diesel::sql_types::{Nullable, Text};
use vezha_adapter_postgres::functions::{
    RegexExpressionMethods, TextToJsonbMethods, hashtext, jsonb_typeof, pg_input_is_valid,
    pg_try_advisory_xact_lock,
};
use vezha_adapter_postgres::schema::{incidents, metric_samples, metric_samples_1m, servers};

fn sql<T>(query: &T) -> String
where
    T: diesel::query_builder::QueryFragment<Pg>,
{
    // the text only: the bind values are not part of it
    let full = debug_query::<Pg, _>(query).to_string();
    full.split(" -- binds:").next().unwrap().to_string()
}

#[test]
fn the_regex_operators_print_a_bare_infix_operator_and_the_pattern_is_a_bind() {
    let q = incidents::table.select(incidents::title.regex_match("^a"));
    assert!(
        sql(&q).contains(r#"SELECT "incidents"."title" ~ $1 FROM "incidents""#),
        "{}",
        sql(&q)
    );
    let q = incidents::table.select(incidents::title.regex_not_match("^a"));
    assert!(sql(&q).contains(r#""incidents"."title" !~ $1"#));
    let q = incidents::table.select(incidents::title.regex_match_insensitive("^a"));
    assert!(sql(&q).contains(r#""incidents"."title" ~* $1"#));
    let q = incidents::table.select(incidents::title.regex_not_match_insensitive("^a"));
    assert!(sql(&q).contains(r#""incidents"."title" !~* $1"#));
}

#[test]
fn a_regex_in_a_boolean_combination_keeps_the_precedence_the_server_gives_it() {
    // `~` binds tighter than `=`, `AND`, `OR`, `NOT`, `IS NULL`, `IN`: no parenthesis is needed, and none of the combinators
    // parses the operand wrongly. `not(..)` and `and(..)` bring their own.
    let a = incidents::title.regex_match("^a");
    let q = incidents::table
        .filter(a.and(incidents::is_global.eq(false)))
        .select(incidents::id);
    assert!(
        sql(&q).contains(r#"WHERE (("incidents"."title" ~ $1) AND"#)
            || sql(&q).contains(r#"WHERE ("incidents"."title" ~ $1 AND"#),
        "{}",
        sql(&q)
    );
    let q = incidents::table
        .filter(diesel::dsl::not(incidents::title.regex_match("^a")))
        .select(incidents::id);
    assert!(
        sql(&q).contains(r#"NOT ("incidents"."title" ~ $1)"#)
            || sql(&q).contains(r#"NOT "incidents"."title" ~ $1"#),
        "{}",
        sql(&q)
    );
    // against another boolean: `x = (a ~ p)` and not `(x = a) ~ p`
    let q = incidents::table.select(incidents::is_global.eq(incidents::title.regex_match("^a")));
    assert!(
        sql(&q).contains(r#""incidents"."is_global" = "incidents"."title" ~ $1"#),
        "{}",
        sql(&q)
    );
    let q = incidents::table.select(incidents::alert_key.regex_match("^a").is_null());
    assert!(
        sql(&q).contains(r#""incidents"."alert_key" ~ $1 IS NULL"#),
        "{}",
        sql(&q)
    );
}

#[test]
fn a_concatenated_pattern_and_a_concatenated_subject_are_parenthesised_by_concat() {
    // `||` and `~` have the SAME precedence and are left-associative: without the parentheses `a ~ b || c` would be
    // `(a ~ b) || c`. diesel's `concat` returns a Grouped expression, so the pattern and the subject keep their meaning.
    let pattern = incidents::title.concat("$");
    let q = incidents::table.select(incidents::title.regex_match(pattern));
    assert!(
        sql(&q).contains(r#""incidents"."title" ~ (("incidents"."title" || $1))"#),
        "{}",
        sql(&q)
    );
    let subject = incidents::title.concat("x");
    let q = incidents::table.select(subject.regex_match("x$"));
    assert!(
        sql(&q).contains(r#"(("incidents"."title" || $1)) ~ $2"#),
        "{}",
        sql(&q)
    );
}

#[test]
fn the_text_to_jsonb_postfix_is_the_double_colon_form_and_binds_tighter_than_every_operator() {
    let q = incidents::table.select(incidents::metadata_json.parse_as_jsonb());
    assert!(
        sql(&q).contains(r#"SELECT "incidents"."metadata_json"::jsonb FROM"#),
        "{}",
        sql(&q)
    );
    // `::` is the tightest operator in PostgreSQL: on a column it can only apply to the column, which is what is wanted
    let q = incidents::table.select(
        incidents::metadata_json
            .parse_as_jsonb()
            .retrieve_as_text("rule_id"),
    );
    assert!(
        sql(&q).contains(r#"("incidents"."metadata_json"::jsonb ->> $1)"#),
        "{}",
        sql(&q)
    );
    // the operand of the cast is a Grouped expression whenever it is an operator: `(a ->> k)::jsonb`, not `a ->> k::jsonb`
    let q = incidents::table.select(
        incidents::metadata_json
            .parse_as_jsonb()
            .retrieve_as_text("nested")
            .parse_as_jsonb(),
    );
    assert!(
        sql(&q).contains(r#"("incidents"."metadata_json"::jsonb ->> $1)::jsonb"#),
        "the `->>` result is parenthesised before the second cast: {}",
        sql(&q)
    );
    // a concatenation under the cast
    let q = incidents::table.select(incidents::title.concat("x").parse_as_jsonb());
    assert!(
        sql(&q).contains(r#"(("incidents"."title" || $1))::jsonb"#),
        "{}",
        sql(&q)
    );
    // a bound value under the cast: `$1::jsonb` (the bind is sent as text)
    use diesel::IntoSql;
    let q = incidents::table.select("{}".into_sql::<Text>().parse_as_jsonb());
    assert!(sql(&q).contains("$1::jsonb"), "{}", sql(&q));
    // a CASE under the cast: `CASE .. END::jsonb` is valid and applies to the whole CASE
    let q = incidents::table.select(
        case_when(incidents::is_global, incidents::title)
            .otherwise("{}")
            .parse_as_jsonb(),
    );
    assert!(sql(&q).contains("END::jsonb"), "{}", sql(&q));
}

#[test]
fn the_text_to_jsonb_nullability_follows_the_operand() {
    use diesel::expression::Expression;
    fn is<E: Expression<SqlType = S>, S>(_: &E) {}
    is::<_, diesel::sql_types::Jsonb>(&incidents::title.parse_as_jsonb());
    is::<_, Nullable<diesel::sql_types::Jsonb>>(&incidents::metadata_json.parse_as_jsonb());
    // the regex family: nullable only when the subject is
    is::<_, diesel::sql_types::Bool>(&incidents::title.regex_match("a"));
    is::<_, Nullable<diesel::sql_types::Bool>>(&incidents::alert_key.regex_match("a"));
}

#[test]
fn the_guarded_cast_shape_prints_the_case_the_raw_statements_spell() {
    let guarded = case_when(
        pg_input_is_valid(incidents::metadata_json, "jsonb"),
        incidents::metadata_json.parse_as_jsonb(),
    );
    let q = incidents::table.select(jsonb_typeof(guarded));
    let text = sql(&q);
    assert!(
        text.contains(
            r#"jsonb_typeof(CASE WHEN (pg_input_is_valid("incidents"."metadata_json", $1)) THEN ("incidents"."metadata_json"::jsonb) END)"#
        ),
        "{text}"
    );
}

#[test]
fn a_hashed_lock_key_is_one_cast_in_the_statement() {
    let q = diesel::select(pg_try_advisory_xact_lock(
        hashtext("k").cast::<diesel::sql_types::BigInt>(),
    ));
    assert!(
        sql(&q).contains("pg_try_advisory_xact_lock(CAST(hashtext($1) AS int8))"),
        "{}",
        sql(&q)
    );
}

#[test]
fn the_default_select_of_the_two_metric_tables_names_every_declared_column_including_the_fake_key_and_the_generated_one()
 {
    // `table.load()` is `SELECT <all_columns>`: for the READ table `metric_samples_1m` that is EIGHT columns, the ones the TimescaleDB
    // aggregate of production has (VEZHA-29 S-RAW-2b, QA finding QF-2); the nine-column declaration, the one with `labels_key`, is
    // `schema_partitioned`'s (tests/qa_sraw2_db.rs shows its error on a real TimescaleDB server)
    let q = metric_samples_1m::table.as_query();
    let text = sql(&q);
    assert!(!text.contains("labels_key"), "{text}");
    assert_eq!(
        text.matches("\"metric_samples_1m\".\"").count(),
        8,
        "{text}"
    );
    let nine = vezha_adapter_postgres::schema_partitioned::metric_samples_1m::table.as_query();
    let text = sql(&nine);
    assert!(
        text.contains(r#""metric_samples_1m"."labels_key""#),
        "{text}"
    );
    assert_eq!(
        text.matches("\"metric_samples_1m\".\"").count(),
        9,
        "{text}"
    );
    // a statement that names the eight shared columns does not mention it
    let q = metric_samples_1m::table.select((
        metric_samples_1m::bucket,
        metric_samples_1m::server_id,
        metric_samples_1m::metric_key,
        metric_samples_1m::labels_json,
        metric_samples_1m::avg_val,
        metric_samples_1m::min_val,
        metric_samples_1m::max_val,
        metric_samples_1m::sample_count,
    ));
    assert!(!sql(&q).contains("labels_key"));
    // `find` on the nine-column key names it; on the read table's natural key it does not
    let q = vezha_adapter_postgres::schema_partitioned::metric_samples_1m::table.find((
        "s",
        time::OffsetDateTime::UNIX_EPOCH,
        "k",
        "l",
    ));
    assert!(sql(&q).contains("labels_key"));
    let q = metric_samples_1m::table.find(("s", time::OffsetDateTime::UNIX_EPOCH, "k", "l"));
    assert!(!sql(&q).contains("labels_key"));
    // the key-less table: `find` is a four-column filter
    let q = metric_samples::table.find(("s", "k", time::OffsetDateTime::UNIX_EPOCH, "l"));
    let text = sql(&q);
    assert!(
        text.contains("\"metric_samples\".\"server_id\" = $1")
            && text.contains("\"metric_samples\".\"labels_json\" = $4"),
        "{text}"
    );
    assert!(
        !text.contains("LIMIT"),
        "find adds no LIMIT: it is a filter, not a unique lookup: {text}"
    );
}

#[test]
fn the_keyword_column_of_incidents_is_quoted_as_type() {
    let q = incidents::table
        .filter(incidents::type_.eq("MetricAlert"))
        .select(incidents::id);
    assert!(
        sql(&q).contains(r#""incidents"."type" = $1"#),
        "{}",
        sql(&q)
    );
}

#[test]
fn the_array_columns_bind_as_one_array_parameter() {
    let q =
        diesel::update(servers::table).set(servers::agent_capabilities.eq(vec!["a".to_string()]));
    assert!(
        sql(&q).contains(r#"SET "agent_capabilities" = $1"#),
        "{}",
        sql(&q)
    );
}

// ---- the five shapes of `common/shapes.rs`, as the SQL text they generate ----
#[macro_use]
#[path = "common/shapes.rs"]
mod shapes;

#[test]
fn the_five_shapes_print_the_sql_the_plan_asks_for() {
    // the aggregate filters: `count(..) FILTER (WHERE ..)` and `min(..) FILTER (WHERE ..)`, one GROUP BY
    let text = sql(&filtered_aggregate!());
    assert!(
        text.contains(
            r#"count("incidents"."id") FILTER ( WHERE ("incidents"."ended_at" IS NULL))"#
        ),
        "{text}"
    );
    assert!(
        text.contains(
            r#"min("incidents"."started_at") FILTER ( WHERE ("incidents"."ended_at" IS NULL))"#
        ),
        "{text}"
    );
    assert!(
        text.ends_with(r#"GROUP BY "incidents"."cluster_id""#),
        "{text}"
    );
    // DISTINCT ON (col) with the ORDER BY that starts with the same column (a server error otherwise)
    let text = sql(&distinct_on_query!());
    assert!(
        text.contains(
            r#"SELECT DISTINCT ON ("servers"."cluster_id") "servers"."cluster_id", "servers"."id" FROM "servers" ORDER BY "servers"."cluster_id", "servers"."created_at" DESC"#
        ),
        "{text}"
    );
    // the retention batch: a DELETE whose sub-select is the ALIASED table, locked and skipped, LIMIT before the lock clause
    let text = sql(&skip_locked_delete!(5));
    assert!(
        text.starts_with(
            r#"DELETE FROM "audit_log" WHERE ("audit_log"."id" = ANY(SELECT "doomed_log"."id" FROM "audit_log" AS "doomed_log" WHERE (left("doomed_log"."action", $1) != $2)"#
        ),
        "{text}"
    );
    assert!(
        text.ends_with("LIMIT $3 FOR UPDATE SKIP LOCKED))"),
        "{text}"
    );
    // a set-returning function read as a record: one parameter
    assert_eq!(
        sql(&record_read!(serde_json::json!({"a": 1}))),
        "SELECT jsonb_each($1)"
    );
    // the sweeper: the nested selects carry their own lock clause, the outer one SKIP LOCKED
    let text = sql(&nested_lock_query!());
    assert!(
        text.contains("LIMIT $1 FOR KEY SHARE SKIP LOCKED) IS NOT NULL"),
        "{text}"
    );
    assert!(text.contains("LIMIT $2 FOR UPDATE) IS NOT NULL"), "{text}");
    assert!(text.ends_with("LIMIT $3 FOR UPDATE SKIP LOCKED"), "{text}");
}
