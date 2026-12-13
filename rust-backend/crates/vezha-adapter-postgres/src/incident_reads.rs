//! The Postgres implementation of the incident reads of the alert evaluator (VEZHA-208 E-INC-8): the lookup of the open incident that the
//! release before the keys stored WITHOUT a key, and the database's clock. The owner's decision of 2026-12-13 is that no raw SQL literal
//! is added to application code, so the statement E-INC-4 .. E-INC-7 had as a string in `alert_eval.rs` (`LEGACY_INCIDENT_SQL`) is
//! expressed here in the typed query builder, with declared functions (`define_sql_function!`) and the two regular-expression
//! operators declared with `infix_operator!`; nothing here is a statement text.
//!
//! The literal was ONE statement: `WITH cand AS MATERIALIZED (<the bounded, text-filtered candidates> ORDER BY t, id LIMIT $4)
//! SELECT .. FROM cand CROSS JOIN LATERAL (<the guarded parse>) WHERE <the judge> ORDER BY t, id LIMIT 1`. diesel 2.4 has no `WITH`
//! and no derived table or `LATERAL`, so the same work is TWO statements in ONE read-only `REPEATABLE READ` snapshot (one snapshot is what
//! the single statement had):
//!
//! | step | statement (the query builder) | what it is of the literal |
//! |---|---|---|
//! | 1 | `SELECT id FROM incidents WHERE <candidates> ORDER BY COALESCE(started_at, created_at), id LIMIT cap` ([`legacy_candidates`]) | the body of the `cand` CTE: the filter, the order and the bound are the same text, so the plan is the one the CTE had (a scan under a `Gather Merge` with the filter, the buffers of E-INC-6/7) |
//! | 2 | `SELECT id, severity, acknowledged_at IS NOT NULL FROM incidents WHERE id = ANY(<the ids of step 1>) AND ended_at IS NULL AND alert_key IS NULL AND <judge> ORDER BY COALESCE(started_at, created_at), id LIMIT 1` ([`legacy_judge`]) | the outer select: the judge is the `WHERE CASE split_part($3, ':', 1) WHEN 'group' .. WHEN 'rule' .. END`, the parse of the text is `CASE WHEN pg_input_is_valid(metadata_json, 'jsonb') THEN metadata_json::jsonb END` where the lateral subquery was (written at every use: at most `cap` rows, found by the primary key) |
//!
//! The `cap` bound is therefore kept exactly: only the rows of step 1 are parsed and judged (a prefix of the survivor's order), never the
//! rows beyond it; the step-2 filter is a primary-key set, so no plan can parse a row of the table that step 1 did not take. The
//! `ended_at IS NULL AND alert_key IS NULL` of step 2 is a repeat of the filter of step 1 (a snapshot makes it redundant; it keeps the
//! step correct on its own).
//!
//! One connection per call (a read in a snapshot, no lock of its own), taken from the pool this repository was built over (the
//! evaluator's own small pool, see `crate::incident_reads::PgIncidentReads::new`).

use async_trait::async_trait;
use diesel::dsl::case_when;
use diesel::pg::Pg;
use diesel::prelude::*;
use diesel::query_builder::{BoxedSelectStatement, FromClause};
use diesel::sql_types::{Bool, Int4, Jsonb, Nullable, Text, Timestamptz, Uuid as SqlUuid};
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use uuid::Uuid;
use vezha_application::{IncidentReads, LegacyIncident, RepoError as PortError};
use vezha_domain::datetime::Timestamp;

use crate::call::{checkout, finish};
use crate::error::RepoError;
use crate::favorites::to_timestamp;
use crate::pool::{Conn, PgPool};
use crate::schema::incidents;

diesel::define_sql_function! {
    /// `split_part(string, delimiter, position)`: the field of the key (`1` the kind, `2` the id, `3` the dimension; `''` past the end).
    fn split_part(string: Text, delimiter: Text, position: Int4) -> Text;
}
diesel::define_sql_function! {
    /// `translate(string, from, to)`: with an empty `to` it deletes the characters of `from`.
    fn translate(string: Text, from: Text, to: Text) -> Text;
}
diesel::define_sql_function! {
    /// `chr(code)`: the character of a code point (92 is the backslash).
    fn chr(code: Int4) -> Text;
}
diesel::define_sql_function! {
    /// `lower(text)` (the pg module's `lower` is the range function).
    #[sql_name = "lower"]
    fn lower_text(string: Nullable<Text>) -> Nullable<Text>;
}
diesel::define_sql_function! {
    /// `char_length(text)`.
    fn char_length(string: Text) -> Int4;
}
diesel::define_sql_function! {
    /// `pg_input_is_valid(value, type)` (server 16): whether the text is a valid value of the type, without raising.
    fn pg_input_is_valid(value: Nullable<Text>, type_name: Text) -> Nullable<Bool>;
}
diesel::define_sql_function! {
    /// `jsonb_typeof(jsonb)`.
    fn jsonb_typeof(value: Nullable<Jsonb>) -> Nullable<Text>;
}
diesel::define_sql_function! {
    /// `COALESCE(a, b)` of an optional instant and a required one.
    #[sql_name = "coalesce"]
    fn coalesce_time(first: Nullable<Timestamptz>, second: Timestamptz) -> Timestamptz;
}
diesel::define_sql_function! {
    /// `COALESCE(a, b)` of an optional text and a required one.
    #[sql_name = "coalesce"]
    fn coalesce_text(first: Nullable<Text>, second: Text) -> Text;
}
diesel::define_sql_function! {
    /// `now()`: the database's clock.
    #[sql_name = "now"]
    fn database_clock() -> Timestamptz;
}

// The two regular-expression operators the judge and the exclusion need (the query builder has `~`-less text operators only): `text !~ text`
// (does not match, case SENSITIVE) and `text !~* text` (does not match, case-insensitive). Declared, typed (the arguments are
// text, the answer is a boolean), and the pattern is always a bound parameter: no text of SQL is written by hand.
diesel::infix_operator!(NotMatches, " !~ ", Bool, backend: Pg);
diesel::infix_operator!(NotMatchesAnyCase, " !~* ", Bool, backend: Pg);

/// The pattern of a uuid in text (either case), as the judge's `~*` match takes it.
const UUID_TEXT: &str = "^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$";

/// What E-INC-6 and E-INC-7 exclude from the candidates of a RULE key: a row whose text holds `"group_id": "<uuid>"` (a group's
/// incident that lists the rule). Case-sensitive over the key name (`!~`, a jsonb key is) with the hex digits in both cases.
const GROUP_ID_PAIR: &str =
    "\"group_id\"\\s*:\\s*\"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\"";

/// A boolean the query builder can put in a `WHERE` of `incidents`, whatever its nullability: nullable, so that expressions of both
/// kinds combine (the SQL that is generated is the same text).
type Pred = Box<dyn BoxableExpression<incidents::table, Pg, SqlType = Nullable<Bool>>>;
/// A text expression of `incidents`.
type TextExpr = Box<dyn BoxableExpression<incidents::table, Pg, SqlType = Text>>;
/// The parsed `metadata_json`, or NULL when it is not JSON.
type MetaExpr = Box<dyn BoxableExpression<incidents::table, Pg, SqlType = Nullable<Jsonb>>>;
/// The query of step 1 as it is built (boxed: the filter is assembled conjunct by conjunct).
type Candidates = BoxedSelectStatement<'static, SqlUuid, FromClause<incidents::table>, Pg>;
/// The query of step 2.
type Judged =
    BoxedSelectStatement<'static, (SqlUuid, Text, Bool), FromClause<incidents::table>, Pg>;

/// Field `n` (1-based) of the key `key` split at `:`.
fn part(key: &str, n: i32) -> TextExpr {
    Box::new(split_part(key.to_owned(), ":", n))
}

/// `COALESCE(started_at, created_at)`: when the incident began (the order of the lookup).
fn began() -> Box<dyn BoxableExpression<incidents::table, Pg, SqlType = Timestamptz>> {
    Box::new(coalesce_time(incidents::started_at, incidents::created_at))
}

fn contains_ci(pattern_middle: TextExpr) -> Pred {
    // metadata_json ILIKE '%' || middle || '%'
    let pattern = "%".into_sql::<Text>().concat(pattern_middle).concat("%");
    Box::new(
        incidents::metadata_json
            .assume_not_null()
            .ilike(pattern)
            .nullable(),
    )
}

/// The dimension filter of E-INC-5: a dimension the text can spell (not `''` or `default`, printable ASCII, no quote or backslash) must
/// be in the row as a quoted JSON string; any other dimension filters nothing.
fn dimension_filter(key: &str) -> Pred {
    let dim = || part(key, 3);
    let quoted = "%\"".into_sql::<Text>().concat(dim()).concat("\"%");
    let exempt: [Pred; 3] = [
        Box::new(dim().eq_any(["", "default"]).nullable()),
        Box::new(NotMatches::new(dim(), "^[ -~]+$".into_sql::<Text>()).nullable()),
        Box::new(
            translate(dim(), "\"".into_sql::<Text>().concat(chr(92)), "")
                .ne(dim())
                .nullable(),
        ),
    ];
    let [empty_or_default, unspellable, has_quote] = exempt;
    let found: Pred = Box::new(
        incidents::metadata_json
            .assume_not_null()
            .ilike(quoted)
            .nullable(),
    );
    Box::new(empty_or_default.or(unspellable).or(has_quote).or(found))
}

/// The exclusion of a RULE key (E-INC-6, E-INC-7): not a row of a group's incident.
fn not_a_group_row(key: &str) -> Pred {
    let other_kind: Pred = Box::new(part(key, 1).ne("rule").nullable());
    let no_group_id: Pred = Box::new(
        NotMatches::new(
            incidents::metadata_json.assume_not_null(),
            GROUP_ID_PAIR.into_sql::<Text>(),
        )
        .nullable(),
    );
    Box::new(other_kind.or(no_group_id))
}

/// Step 1: the ids of the candidates (the body of the `cand` CTE of the literal): the open, keyless `MetricAlert`s of the server that
/// hold the id of the key as text, are in the dimension, and are not a group's rows for a rule key; the OLDEST `cap` of them.
pub fn legacy_candidates(cluster: Uuid, server: Uuid, key: &str, cap: i64) -> Candidates {
    incidents::table
        .select(incidents::id)
        .filter(incidents::cluster_id.eq(cluster))
        .filter(incidents::server_id.eq(server))
        .filter(incidents::ended_at.is_null())
        .filter(incidents::alert_key.is_null())
        .filter(incidents::type_.eq("MetricAlert"))
        .filter(part(key, 1).eq_any(["rule", "group"]))
        .filter(contains_ci(part(key, 2)))
        .filter(dimension_filter(key))
        .filter(not_a_group_row(key))
        .order((began(), incidents::id))
        .limit(cap)
        .into_boxed()
}

/// The parsed metadata: `CASE WHEN pg_input_is_valid(metadata_json, 'jsonb') THEN metadata_json::jsonb END` (the guard keeps a row that is
/// not JSON from raising).
fn meta() -> MetaExpr {
    Box::new(case_when(
        pg_input_is_valid(incidents::metadata_json, "jsonb"),
        incidents::metadata_json
            .assume_not_null()
            .fallible_cast::<Jsonb>(),
    ))
}

/// `meta ->> field`.
fn meta_text(
    field: &str,
) -> Box<dyn BoxableExpression<incidents::table, Pg, SqlType = Nullable<Text>>> {
    Box::new(meta().retrieve_as_text(field.to_owned()))
}

/// The judge of a GROUP key: the group id of the row, lower-cased, is the key's.
fn group_judge(key: &str) -> Pred {
    Box::new(
        lower_text(meta_text("group_id"))
            .assume_not_null()
            .eq(part(key, 2))
            .nullable(),
    )
}

/// The judge of a RULE key: the rule id (lower-cased) is the key's, the row is not a group's (its `group_id`, when present, is not a
/// uuid), its dimension (a string `dim_hash`, else `default`) is the key's and the key's dimension is at most 64 characters.
fn rule_judge(key: &str) -> Pred {
    let rule_is_it: Pred = Box::new(
        lower_text(meta_text("rule_id"))
            .assume_not_null()
            .eq(part(key, 2))
            .nullable(),
    );
    let not_a_group: Pred = Box::new(
        NotMatchesAnyCase::new(
            coalesce_text(meta_text("group_id"), ""),
            UUID_TEXT.into_sql::<Text>(),
        )
        .nullable(),
    );
    let dimension: TextExpr = Box::new(
        case_when(
            jsonb_typeof(meta().retrieve_as_object("dim_hash".to_owned())).eq("string"),
            meta_text("dim_hash").assume_not_null(),
        )
        .otherwise("default"),
    );
    let same_dimension: Pred = Box::new(dimension.eq(part(key, 3)).nullable());
    let short: Pred = Box::new(char_length(part(key, 3)).le(64).nullable());
    Box::new(rule_is_it.and(not_a_group).and(same_dimension).and(short))
}

/// Step 2: the oldest of the candidates `ids` that the judge takes (`CASE split_part(key, ':', 1) WHEN 'group' THEN .. WHEN 'rule' THEN ..
/// ELSE false END`): its id, its severity and whether it is acknowledged.
pub fn legacy_judge(ids: Vec<Uuid>, key: &str) -> Judged {
    let judge: Pred = Box::new(
        case_when::<_, _, Nullable<Bool>>(part(key, 1).eq("group"), group_judge(key))
            .when(part(key, 1).eq("rule"), rule_judge(key))
            .otherwise(false),
    );
    incidents::table
        .select((
            incidents::id,
            incidents::severity,
            incidents::acknowledged_at.is_not_null(),
        ))
        .filter(incidents::id.eq_any(ids))
        .filter(incidents::ended_at.is_null())
        .filter(incidents::alert_key.is_null())
        .filter(judge)
        .order((began(), incidents::id))
        .limit(1)
        .into_boxed()
}

/// The text of step 1 with its bound values, for the plan tests and the differential against the literal it replaced (`diesel::debug_query`).
pub fn legacy_candidates_statement(cluster: Uuid, server: Uuid, key: &str, cap: i64) -> String {
    diesel::debug_query::<Pg, _>(&legacy_candidates(cluster, server, key, cap)).to_string()
}

/// The text of step 2 with its bound values (see [`legacy_candidates_statement`]).
pub fn legacy_judge_statement(ids: Vec<Uuid>, key: &str) -> String {
    diesel::debug_query::<Pg, _>(&legacy_judge(ids, key)).to_string()
}

/// The incident reads of the evaluator on Postgres.
#[derive(Clone)]
pub struct PgIncidentReads {
    pool: PgPool,
}

impl PgIncidentReads {
    /// The reads over `pool`: a pool of the evaluator's own (a small one: the reads are rare and short, and the evaluator holds its
    /// transaction's connection from the in-tree pool while it waits for one of this).
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// The reads on a NEW pool built from `config` WITHOUT dialling (the first read connects): what the backend's in-tree pool builds
    /// for its evaluator, so that the backend never names this crate's pool.
    pub fn lazy(config: &crate::config::PgConfig) -> Result<Self, RepoError> {
        Ok(Self::new(PgPool::build(config)?))
    }
}

#[async_trait]
impl IncidentReads for PgIncidentReads {
    async fn legacy_open(
        &self,
        cluster: Uuid,
        server: Uuid,
        key: &str,
        cap: i64,
    ) -> Result<Option<LegacyIncident>, PortError> {
        if !matches!(key.split(':').next(), Some("rule" | "group")) {
            return Ok(None);
        }
        let mut conn = checkout(&self.pool).await?;
        let result = legacy_open_in_snapshot(&mut conn, (cluster, server), key, cap).await;
        finish(conn, result)
    }

    async fn database_time(&self) -> Result<Timestamp, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = read_clock(&mut conn).await;
        finish(conn, result)
    }
}

/// The two steps in ONE read-only snapshot.
async fn legacy_open_in_snapshot(
    conn: &mut Conn,
    (cluster, server): (Uuid, Uuid),
    key: &str,
    cap: i64,
) -> Result<Option<LegacyIncident>, RepoError> {
    conn.build_transaction()
        .read_only()
        .repeatable_read()
        .run::<Option<LegacyIncident>, RepoError, _>(async |tx: &mut AsyncPgConnection| {
            let ids: Vec<Uuid> = legacy_candidates(cluster, server, key, cap)
                .load(tx)
                .await?;
            if ids.is_empty() {
                return Ok(None);
            }
            let judged: Option<(Uuid, String, bool)> =
                legacy_judge(ids, key).get_result(tx).await.optional()?;
            Ok(judged.map(|(id, severity, acked)| LegacyIncident {
                id,
                severity,
                acked,
            }))
        })
        .await
}

async fn read_clock(conn: &mut Conn) -> Result<Timestamp, RepoError> {
    let at: time::OffsetDateTime = diesel::select(database_clock()).get_result(conn).await?;
    to_timestamp(at)
}
