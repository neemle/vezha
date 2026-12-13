//! VEZHA-208 E-INC-8: the incident reads of the alert evaluator, in the typed query builder (`vezha_adapter_postgres::incident_reads`), against
//! the statement they replaced, on a real database. The owner's decision of 2026-12-13: no raw SQL literal is added to application code, so
//! the legacy-incident lookup that `alert_eval.rs` held as the string `LEGACY_INCIDENT_SQL` (E-INC-4 .. E-INC-7) is two typed statements in
//! one snapshot. This file is the proof that they answer what the string answered:
//!
//! * the DIFFERENTIAL: the E-INC-7 text, copied here byte for byte ([`E_INC_7_LEGACY_SQL`], the oracle: raw SQL in test code is
//!   informational for the arch gate), and the adapter on the same table of 174 rows, 130 of them attack rows (the 39 cases of the
//!   E-INC-6 QA's `qaei6-f1.sql`, 4 more of this slice, a server of 13 spellings of the dimension, the rows the statement must leave
//!   out: types, keyed and closed rows, other clusters and servers, ties; a pile of 60 group rows),
//!   for a rule key, a group key and an other kind, at the bounds 500, 50, 7 and 1: the same row, or both none, in every cell;
//! * the contract of the port ([`vezha_application::IncidentReads`]): the oldest first, the bound is a PREFIX of the survivor's order (only the
//!   `cap` oldest candidates are judged), a row that is not JSON is never an error and never found, a key that is not a rule's or a group's asks
//!   nothing, ties go to the smaller id, and the database clock is the server's;
//! * the PLAN of the two statements (`EXPLAIN` through the query builder itself, no statement text): the bound is a `Limit` over the candidates, the
//!   text match comes before any parse, an other kind of key is cut off by a one-time filter, the judge finds its rows by the primary key.
//!
//! Database tier (`#[ignore]`d), except the pins of the statement text, which need no server.
mod common;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use diesel::pg::Pg;
use diesel::query_builder::{AstPass, Query, QueryFragment, QueryId};
use diesel::sql_types::{BigInt, Bool, Text, Uuid as SqlUuid};
use diesel::{OptionalExtension, QueryableByName};
use diesel_async::{AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use uuid::Uuid;
use vezha_adapter_postgres::{
    PgIncidentReads, legacy_candidates_statement, legacy_judge_statement,
};
use vezha_application::IncidentReads;

/// The statement of E-INC-4 .. E-INC-7 as `alert_eval.rs` held it (`LEGACY_INCIDENT_SQL` of commit `008d4f64`), byte for byte: the oracle.
const E_INC_7_LEGACY_SQL: &str = "WITH cand AS MATERIALIZED (SELECT id, severity, acknowledged_at, \
         metadata_json, COALESCE(started_at, created_at) AS t FROM incidents \
         WHERE cluster_id = $1 AND server_id = $2 AND ended_at IS NULL AND alert_key IS NULL \
           AND type = 'MetricAlert' AND split_part($3, ':', 1) IN ('rule', 'group') \
           AND metadata_json ILIKE '%' || split_part($3, ':', 2) || '%' \
           AND (split_part($3, ':', 3) IN ('', 'default') OR split_part($3, ':', 3) !~ '^[ -~]+$' \
                OR translate(split_part($3, ':', 3), '\"' || chr(92), '') <> split_part($3, ':', 3) \
                OR metadata_json ILIKE '%\"' || split_part($3, ':', 3) || '\"%') \
           AND (split_part($3, ':', 1) <> 'rule' \
                OR metadata_json !~ '\"group_id\"\\s*:\\s*\"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\"') \
         ORDER BY t, id LIMIT $4) \
     SELECT c.id, c.severity, c.acknowledged_at IS NOT NULL AS acked, true AS legacy, \
         0::DOUBLE PRECISION AS since_notice \
     FROM cand c CROSS JOIN LATERAL (SELECT CASE WHEN pg_input_is_valid(c.metadata_json, 'jsonb') \
          THEN c.metadata_json::JSONB END AS meta) m \
     WHERE CASE split_part($3, ':', 1) \
         WHEN 'group' THEN lower(m.meta ->> 'group_id') = split_part($3, ':', 2) \
         WHEN 'rule' THEN lower(m.meta ->> 'rule_id') = split_part($3, ':', 2) \
              AND COALESCE(m.meta ->> 'group_id', '') !~* '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' \
              AND CASE WHEN jsonb_typeof(m.meta -> 'dim_hash') = 'string' THEN m.meta ->> 'dim_hash' \
                       ELSE 'default' END = split_part($3, ':', 3) AND char_length(split_part($3, ':', 3)) <= 64 \
         ELSE false END \
     ORDER BY c.t, c.id LIMIT 1";

const CLUSTER: &str = "00000000-0000-0000-0000-0000000000c1";
const OTHER_CLUSTER: &str = "00000000-0000-0000-0000-0000000000c2";
const OWNER: &str = "00000000-0000-0000-0000-0000000000a1";
/// The bounds the evaluator and the plans of E-INC-6 and E-INC-7 are measured at (500 is the production bound).
const CAPS: [i64; 4] = [500, 50, 7, 1];

#[derive(QueryableByName, Debug, PartialEq, Eq)]
struct Found {
    #[diesel(sql_type = SqlUuid)]
    id: Uuid,
    #[diesel(sql_type = Text)]
    severity: String,
    #[diesel(sql_type = Bool)]
    acked: bool,
}

/// `EXPLAIN (ANALYZE, TIMING OFF, COSTS OFF)` in front of a query of the query builder: the plan of the statement as it is sent, with its
/// bound values (no statement text is written here).
struct Explain<Q>(Q);

impl<Q: QueryFragment<Pg>> QueryFragment<Pg> for Explain<Q> {
    fn walk_ast<'b>(&'b self, mut pass: AstPass<'_, 'b, Pg>) -> diesel::QueryResult<()> {
        pass.push_sql("EXPLAIN (ANALYZE, TIMING OFF, COSTS OFF) ");
        self.0.walk_ast(pass.reborrow())
    }
}
impl<Q> QueryId for Explain<Q> {
    type QueryId = ();
    const HAS_STATIC_QUERY_ID: bool = false;
}
impl<Q> Query for Explain<Q> {
    type SqlType = Text;
}
impl<Q> RunQueryDsl<AsyncPgConnection> for Explain<Q> {}

async fn plan_of<Q>(conn: &mut AsyncPgConnection, query: Q) -> String
where
    Q: QueryFragment<Pg> + Send,
{
    let lines: Vec<String> = Explain(query).load(conn).await.expect("the plan");
    lines.join("\n")
}

/// A new database with the baseline schema, a cluster and a second one.
async fn lab() -> (FavoritesDb, AsyncPgConnection) {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    batch(
        &mut conn,
        &format!(
            "INSERT INTO app_users (id, email, password, name) VALUES ('{OWNER}', 'e8@x.test', 'x', 'e8');
             INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES
               ('{CLUSTER}', '{OWNER}', 'c', 120), ('{OTHER_CLUSTER}', '{OWNER}', 'c2', 120);"
        ),
    )
    .await;
    (db, conn)
}

async fn batch(conn: &mut AsyncPgConnection, sql: &str) {
    conn.batch_execute(sql)
        .await
        .unwrap_or_else(|e| panic!("`{}`: {e}", &sql[..sql.len().min(160)]));
}

/// When a row started.
#[derive(Clone, Copy)]
enum Start {
    /// This many seconds before now.
    Ago(i64),
    /// A fixed instant (two rows of one instant are a tie).
    At(&'static str),
    /// `started_at` is NULL (the row's `created_at`, its insert, orders it).
    Null,
}

/// One incident row of the lab.
#[derive(Clone)]
struct Row {
    id: Uuid,
    cluster: &'static str,
    server: Uuid,
    kind: &'static str,
    start: Start,
    meta: Option<String>,
    key: Option<&'static str>,
    ended: bool,
}

impl Row {
    fn new(n: u32, server: Uuid, start: Start, meta: Option<&str>) -> Self {
        Self {
            id: Uuid::from_u128(0xe800_0000_0000_4000_8000_0000_0000_0000 | u128::from(n)),
            cluster: CLUSTER,
            server,
            kind: "MetricAlert",
            start,
            meta: meta.map(str::to_owned),
            key: None,
            ended: false,
        }
    }

    fn sql(&self) -> String {
        let started = match self.start {
            Start::Ago(secs) => format!("now() - interval '{secs} seconds'"),
            Start::At(at) => format!("timestamptz '{at}'"),
            Start::Null => "NULL".to_string(),
        };
        let meta = self
            .meta
            .as_ref()
            .map_or("NULL".to_string(), |m| format!("$q${m}$q$"));
        let key = self.key.map_or("NULL".to_string(), |k| format!("'{k}'"));
        let ended = if self.ended { "now()" } else { "NULL" };
        format!(
            "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at, ended_at, metadata_json, alert_key) \
             VALUES ('{}', '{}', '{}', 'row', '{}', 'Warning', false, {started}, {ended}, {meta}, {key});\n",
            self.id, self.cluster, self.server, self.kind
        )
    }
}

async fn insert(conn: &mut AsyncPgConnection, rows: &[Row]) {
    let sql: String = rows.iter().map(Row::sql).collect();
    batch(conn, &sql).await;
}

fn server(n: u32) -> Uuid {
    Uuid::from_u128(0x5e5e_0000_0000_4000_8000_0000_0000_0000 | u128::from(n))
}
fn rule_of(n: u32) -> String {
    format!("11111111-1111-4111-8111-{n:012}")
}
fn group_of(n: u32) -> String {
    format!("abcdefab-2345-4abc-8def-{n:012}")
}

/// The genuine incident of a rule (what the evaluator itself writes: `IncidentMetadata`, five lower-case keys).
fn genuine(rule: &str) -> String {
    format!(
        r#"{{"rule_id":"{rule}","metric_key":"cpu","avg_value":1,"threshold":80,"dim_hash":"default"}}"#
    )
}

/// The 39 cases of the E-INC-6 QA's `qaei6-f1.sql` (the attack on the exclusion): the template of the older row A of a server, whose
/// younger row B is the rule's genuine incident. `@R@` the rule id, `@U@` a group uuid with hex letters, `@UU@` the same in upper case,
/// `@BS@` a backslash.
const QA_CASES: [(&str, &str); 39] = [
    (
        "real group row (compact)",
        r#"{"group_id":"@U@","rule_ids":["@R@"],"metric_keys":["m"]}"#,
    ),
    (
        "real group row (jsonb::text spacing)",
        r#"{"group_id": "@U@", "rule_ids": ["@R@"], "metric_keys": ["m"]}"#,
    ),
    (
        "rule_id + group_id compact",
        r#"{"rule_id":"@R@","group_id":"@U@","dim_hash":"default"}"#,
    ),
    (
        "rule_id + group_id spaced",
        r#"{"rule_id": "@R@", "group_id": "@U@", "dim_hash": "default"}"#,
    ),
    (
        "space before colon",
        r#"{"rule_id":"@R@","group_id" :"@U@"}"#,
    ),
    (
        "newline and tab around colon",
        "{\"rule_id\":\"@R@\",\"group_id\"\n\t:\n\t\"@U@\"}",
    ),
    (
        "carriage return around colon",
        "{\"rule_id\":\"@R@\",\"group_id\"\r:\r\"@U@\"}",
    ),
    ("upper-case uuid", r#"{"rule_id":"@R@","group_id":"@UU@"}"#),
    (
        "group_id first then rule_id",
        r#"{"group_id":"@U@","rule_id":"@R@"}"#,
    ),
    ("KEY GROUP_ID", r#"{"rule_id":"@R@","GROUP_ID":"@U@"}"#),
    ("KEY Group_Id", r#"{"rule_id":"@R@","Group_Id":"@U@"}"#),
    (
        "key spelled with a JSON escape",
        r#"{"rule_id":"@R@","group@BS@u005fid":"@U@"}"#,
    ),
    (
        "value with a JSON escape",
        r#"{"rule_id":"@R@","group_id":"@BS@u0061bcdefab-2345-4abc-8def-000000000000"}"#,
    ),
    ("group_id null", r#"{"rule_id":"@R@","group_id":null}"#),
    (
        "group_id empty string",
        r#"{"rule_id":"@R@","group_id":""}"#,
    ),
    ("group_id a word", r#"{"rule_id":"@R@","group_id":"nope"}"#),
    ("group_id number", r#"{"rule_id":"@R@","group_id":12}"#),
    ("group_id true", r#"{"rule_id":"@R@","group_id":true}"#),
    (
        "group_id array holding a uuid",
        r#"{"rule_id":"@R@","group_id":["@U@"]}"#,
    ),
    (
        "group_id object holding a uuid",
        r#"{"rule_id":"@R@","group_id":{"a":"@U@"}}"#,
    ),
    (
        "group_id uuid with a trailing space",
        r#"{"rule_id":"@R@","group_id":"@U@ "}"#,
    ),
    (
        "group_id uuid with a leading space",
        r#"{"rule_id":"@R@","group_id":" @U@"}"#,
    ),
    (
        "group_id uuid in braces",
        r#"{"rule_id":"@R@","group_id":"{@U@}"}"#,
    ),
    (
        "group_id 32 hex digits no dashes",
        r#"{"rule_id":"@R@","group_id":"abcdefab23454abc8def000000000000"}"#,
    ),
    (
        "group_id a longer string ending in a uuid",
        r#"{"rule_id":"@R@","group_id":"x@U@"}"#,
    ),
    (
        "group_id a uuid followed by text",
        r#"{"rule_id":"@R@","group_id":"@U@x"}"#,
    ),
    (
        "group_id a SHORT uuid",
        r#"{"rule_id":"@R@","group_id":"abcdefab-2345-4abc-8def-00000000000"}"#,
    ),
    (
        "NESTED group_id in another object",
        r#"{"rule_id":"@R@","extra":{"group_id":"@U@"}}"#,
    ),
    (
        "NESTED group_id in an array of objects",
        r#"{"rule_id":"@R@","labels":[{"group_id":"@U@"}]}"#,
    ),
    (
        "label-like object with group_id",
        r#"{"rule_id":"@R@","labels":{"group_id":"@U@"},"dim_hash":"default"}"#,
    ),
    (
        "group_id twice, the LAST not a uuid",
        r#"{"rule_id":"@R@","group_id":"@U@","group_id":"zz"}"#,
    ),
    (
        "group_id twice, the LAST a uuid",
        r#"{"rule_id":"@R@","group_id":"zz","group_id":"@U@"}"#,
    ),
    (
        "metric_key holds the pair (escaped)",
        r#"{"rule_id":"@R@","metric_key":"x@BS@"group_id@BS@": @BS@"@U@@BS@"","avg_value":1.5,"threshold":80,"dim_hash":"default"}"#,
    ),
    (
        "metric_key ends with a quote then group_id",
        r#"{"rule_id":"@R@","metric_key":"x@BS@"group_id","dim_hash":"default"}"#,
    ),
    (
        "metric_key with a backslash before every quote",
        r#"{"rule_id":"@R@","metric_key":"@BS@@BS@@BS@"group_id@BS@@BS@@BS@": @BS@@BS@@BS@"@U@@BS@@BS@@BS@"","dim_hash":"default"}"#,
    ),
    (
        "invalid JSON that holds the pair",
        r#"{"rule_id":"@R@","group_id":"@U@""#,
    ),
    (
        "invalid JSON without the pair",
        r#"{"rule_id":"@R@","dim_hash":"default""#,
    ),
    (
        "plain rule row (the control)",
        r#"{"rule_id":"@R@","metric_key":"cpu","avg_value":91.5,"threshold":80,"dim_hash":"default"}"#,
    ),
    (
        "rule row, jsonb::text spacing (the control)",
        r#"{"rule_id": "@R@", "metric_key": "cpu", "avg_value": 91.5, "threshold": 80, "dim_hash": "default"}"#,
    ),
];

/// Four more attack rows of this slice, in the same shape: what the judge reads from the DECODED jsonb while the text match of the
/// candidates reads the raw text (a JSON escape in `group_id` that the exclusion's regular expression cannot see, one in `dim_hash`
/// that the dimension filter cannot see), and metadata that is JSON but not an object.
const OWN_CASES: [(&str, &str); 4] = [
    (
        "group_id with an escaped UPPER-case digit: the judge's case-insensitive match refuses it",
        r#"{"rule_id":"@R@","group_id":"@BS@u0041BCDEFAB-2345-4ABC-8DEF-000000000000"}"#,
    ),
    (
        "dim_hash spelled with an escape (decoded: d1; the text match cannot see it)",
        r#"{"rule_id":"@R@","dim_hash":"d@BS@u0031"}"#,
    ),
    ("metadata is an array that holds the id", r#"["@R@"]"#),
    ("metadata is a JSON string that holds the id", r#""@R@""#),
];

fn fill(template: &str, n: u32) -> String {
    template
        .replace("@BS@", "\\")
        .replace("@UU@", &group_of(n).to_uppercase())
        .replace("@R@", &rule_of(n))
        .replace("@U@", &group_of(n))
}

/// What the oracle answers: the statement of E-INC-7 as a string, sent as it was.
async fn oracle(
    conn: &mut AsyncPgConnection,
    (cluster, server): (Uuid, Uuid),
    key: &str,
    cap: i64,
) -> Option<Found> {
    let rows: Vec<Found> = diesel::sql_query(E_INC_7_LEGACY_SQL)
        .bind::<SqlUuid, _>(cluster)
        .bind::<SqlUuid, _>(server)
        .bind::<Text, _>(key)
        .bind::<BigInt, _>(cap)
        .load(conn)
        .await
        .expect("the E-INC-7 statement");
    rows.into_iter().next()
}

/// The tally of a differential.
#[derive(Default)]
struct Tally {
    cells: usize,
    found: usize,
    mismatches: Vec<String>,
}

/// One cell: the oracle and the typed lookup on the same table.
async fn compare(
    (conn, reads): (&mut AsyncPgConnection, &PgIncidentReads),
    at: (Uuid, Uuid),
    key: &str,
    cap: i64,
    tally: &mut Tally,
) {
    let want = oracle(conn, at, key, cap).await;
    let got = reads
        .legacy_open(at.0, at.1, key, cap)
        .await
        .expect("the typed lookup");
    let got = got.map(|g| Found {
        id: g.id,
        severity: g.severity,
        acked: g.acked,
    });
    tally.cells += 1;
    tally.found += usize::from(want.is_some());
    if want != got {
        tally
            .mismatches
            .push(format!("{key} cap {cap}: literal {want:?}, typed {got:?}"));
    }
}

/// The attack table: `(server, the keys to ask)` for every case, and the rows. Returns `(rows, attack row count, subjects)`.
/// Every server of the table and the keys to ask of it.
type Subjects = Vec<(Uuid, Vec<String>)>;

fn attack_table() -> (Vec<Row>, usize, Subjects) {
    let (mut rows, mut subjects) = (Vec::new(), Vec::new());
    // A: the 39 cases of the E-INC-6 QA and the 4 of this slice: row A (older, the attack) and row B (younger, the rule's
    // genuine incident)
    for (i, (_, template)) in QA_CASES.iter().chain(OWN_CASES.iter()).enumerate() {
        let n = u32::try_from(i).unwrap() + 1;
        let meta = fill(template, n);
        rows.push(Row::new(n * 2, server(n), Start::Ago(7_200), Some(&meta)));
        rows.push(Row::new(
            n * 2 + 1,
            server(n),
            Start::Ago(3_600),
            Some(&genuine(&rule_of(n))),
        ));
        subjects.push((
            server(n),
            vec![
                format!("rule:{}:default", rule_of(n)),
                format!("rule:{}:d1", rule_of(n)),
                format!("group:{}", group_of(n)),
                "agent-offline".to_string(),
            ],
        ));
    }
    dimensions(&mut rows, &mut subjects);
    hygiene(&mut rows, &mut subjects);
    pile(&mut rows, &mut subjects);
    // every row but the genuine B rows of part A and the pile's genuine row is an attack row
    let attack = rows.len() - QA_CASES.len() - OWN_CASES.len() - 1;
    (rows, attack, subjects)
}

/// B: the dimension filter and the judge's dimension: one rule on one server, a row for every spelling of `dim_hash`.
fn dimensions(rows: &mut Vec<Row>, subjects: &mut Subjects) {
    let (s, rule) = (server(1_000), rule_of(1_000));
    let long64 = "x".repeat(64);
    let long65 = "y".repeat(65);
    let dims = [
        r#""d1""#.to_string(),
        r#""d10""#.to_string(),
        r#""d1 x""#.to_string(),
        r#""a\"b""#.to_string(),
        r#""a\\b""#.to_string(),
        r#""é""#.to_string(),
        r#""""#.to_string(),
        format!("\"{long64}\""),
        format!("\"{long65}\""),
        "5".to_string(),
        "null".to_string(),
        r#""default""#.to_string(),
    ];
    let mut keys = vec![
        format!("rule:{rule}:default"),
        format!("rule:{rule}:d1"),
        format!("rule:{rule}:d10"),
        format!("rule:{rule}:d1 x"),
        format!("rule:{rule}:a\"b"),
        format!("rule:{rule}:a\\b"),
        format!("rule:{rule}:é"),
        format!("rule:{rule}:"),
        format!("rule:{rule}:{long64}"),
        format!("rule:{rule}:{long65}"),
        format!("rule:{rule}:5"),
        format!("rule:{rule}"),
        format!("group:{}", group_of(1_000)),
    ];
    keys.push(format!("rule:{}:default", rule.to_uppercase()));
    for (i, dim) in dims.iter().enumerate() {
        let meta = format!(r#"{{"rule_id":"{rule}","metric_key":"cpu","dim_hash":{dim}}}"#);
        let age = 9_000 - 100 * i64::try_from(i).unwrap();
        rows.push(Row::new(
            1_000 + u32::try_from(i).unwrap(),
            s,
            Start::Ago(age),
            Some(&meta),
        ));
    }
    // a row with no `dim_hash` at all is the `default` dimension
    let no_dim = format!(r#"{{"rule_id":"{rule}","metric_key":"cpu"}}"#);
    rows.push(Row::new(1_100, s, Start::Ago(100), Some(&no_dim)));
    subjects.push((s, keys));
}

/// C: what the statement leaves out whatever the metadata says, and the order of what it keeps.
fn hygiene(rows: &mut Vec<Row>, subjects: &mut Subjects) {
    let (s, rule, group) = (server(2_000), rule_of(2_000), group_of(2_000));
    let meta = genuine(&rule);
    let group_meta =
        format!(r#"{{"group_id":"{group}","rule_ids":["{rule}"],"metric_keys":["m"]}}"#);
    let mut variants: Vec<Row> = Vec::new();
    let mut add = |n: u32, start: Start, meta: Option<&str>, edit: &dyn Fn(&mut Row)| {
        let mut r = Row::new(2_000 + n, s, start, meta);
        edit(&mut r);
        variants.push(r);
    };
    add(1, Start::Ago(9_000), Some(&meta), &|r| {
        r.kind = "Connectivity"
    });
    add(2, Start::Ago(8_900), Some(&meta), &|r| {
        r.key = Some("rule:someone-else:default")
    });
    add(3, Start::Ago(8_800), Some(&meta), &|r| r.ended = true);
    add(4, Start::Ago(8_700), Some(&meta), &|r| {
        r.cluster = OTHER_CLUSTER
    });
    add(5, Start::Ago(8_600), None, &|_| {});
    add(
        6,
        Start::Ago(8_500),
        Some(&format!(r#"{{"rule_id":"{rule}""#)),
        &|_| {},
    );
    add(7, Start::Null, Some(&meta), &|_| {});
    add(
        8,
        Start::Ago(8_400),
        Some(&meta.replace(&rule, &rule.to_uppercase())),
        &|_| {},
    );
    add(9, Start::Ago(8_300), Some(&meta), &|r| {
        r.server = server(2_001)
    });
    // ties: three group rows and two rule rows that started at the same instant (the smaller id wins)
    for n in [13, 11, 12] {
        add(
            n,
            Start::At("2026-01-01 00:00:00+00"),
            Some(&group_meta),
            &|_| {},
        );
    }
    for n in [22, 21] {
        add(n, Start::At("2026-01-02 00:00:00+00"), Some(&meta), &|_| {});
    }
    rows.extend(variants);
    subjects.push((
        s,
        vec![
            format!("rule:{rule}:default"),
            format!("rule:{}:default", rule.to_uppercase()),
            format!("group:{group}"),
            format!("group:{}", group.to_uppercase()),
            "agent-offline".to_string(),
            String::new(),
            "rule".to_string(),
            "Rule:x:y".to_string(),
        ],
    ));
}

/// D: a pile of older group rows that list the rule (what E-INC-6 excluded), under which the rule's own incident sits.
fn pile(rows: &mut Vec<Row>, subjects: &mut Subjects) {
    let (s, rule) = (server(3_000), rule_of(3_000));
    for g in 0..60_u32 {
        let meta = format!(
            r#"{{"group_id":"cccccccc-0000-4000-8000-{g:012}","rule_ids":["{rule}"],"metric_keys":["m"]}}"#
        );
        rows.push(Row::new(
            3_000 + g,
            s,
            Start::Ago(20_000 + i64::from(g)),
            Some(&meta),
        ));
    }
    rows.push(Row::new(3_100, s, Start::Ago(100), Some(&genuine(&rule))));
    subjects.push((
        s,
        vec![
            format!("rule:{rule}:default"),
            "group:cccccccc-0000-4000-8000-000000000000".to_string(),
            "group:cccccccc-0000-4000-8000-000000000059".to_string(),
        ],
    ));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn e_inc_8_the_typed_lookup_answers_what_the_literal_answered_on_over_50_attack_rows() {
    let (db, mut conn) = lab().await;
    let reads = PgIncidentReads::new(db.pool(4));
    let (rows, attack, subjects) = attack_table();
    assert!(
        attack >= 50,
        "an attack table of at least 50 rows: {attack}"
    );
    assert!(rows.len() >= 150, "{} rows", rows.len());
    insert(&mut conn, &rows).await;
    batch(&mut conn, "ANALYZE incidents").await;
    let cluster: Uuid = CLUSTER.parse().unwrap();
    let mut tally = Tally::default();
    for (server, keys) in &subjects {
        for key in keys {
            for cap in CAPS {
                compare(
                    (&mut conn, &reads),
                    (cluster, *server),
                    key,
                    cap,
                    &mut tally,
                )
                .await;
            }
        }
    }
    eprintln!(
        "e_inc_8 differential: {} rows ({attack} attack rows), {} cells, {} found a row, {} mismatches",
        rows.len(),
        tally.cells,
        tally.found,
        tally.mismatches.len()
    );
    assert!(tally.mismatches.is_empty(), "{:#?}", tally.mismatches);
    // not vacuous: a good share of the cells found a row, and many did not
    assert!(tally.cells >= 700, "{} cells", tally.cells);
    assert!(
        tally.found >= 100 && tally.found + 100 <= tally.cells,
        "{} of {} cells found a row",
        tally.found,
        tally.cells
    );
}

fn lookup_target(n: u32) -> (Uuid, String) {
    (server(n), rule_of(n))
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn e_inc_8_the_bound_is_a_prefix_of_the_survivors_order_and_the_oldest_wins() {
    let (db, mut conn) = lab().await;
    let reads = PgIncidentReads::new(db.pool(2));
    let (s, rule) = lookup_target(4_000);
    // three older rows that hold the rule id as TEXT (so they are candidates) but are another rule's incidents, then the rule's own
    let other = |n: u32| {
        format!(
            r#"{{"rule_id":"22222222-2222-4222-8222-{n:012}","note":"{rule}","dim_hash":"default"}}"#
        )
    };
    let mut rows = Vec::new();
    for n in 0..3_u32 {
        rows.push(Row::new(
            4_000 + n,
            s,
            Start::Ago(5_000 - i64::from(n)),
            Some(&other(n)),
        ));
    }
    rows.push(Row::new(4_010, s, Start::Ago(4_000), Some(&genuine(&rule))));
    rows.push(Row::new(4_011, s, Start::Ago(3_000), Some(&genuine(&rule))));
    insert(&mut conn, &rows).await;
    let (cluster, key) = (CLUSTER.parse().unwrap(), format!("rule:{rule}:default"));
    let own = rows[3].id;
    for cap in [1, 2, 3] {
        let got = reads.legacy_open(cluster, s, &key, cap).await.unwrap();
        assert_eq!(
            got, None,
            "cap {cap}: only the three older candidates are judged"
        );
    }
    for cap in [4, 5, 500] {
        let got = reads.legacy_open(cluster, s, &key, cap).await.unwrap();
        assert_eq!(
            got.map(|g| g.id),
            Some(own),
            "cap {cap}: the OLDEST of the rule's rows"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn e_inc_8_a_row_that_is_not_json_is_never_an_error_and_never_found_and_an_other_kind_asks_nothing()
 {
    let (db, mut conn) = lab().await;
    let reads = PgIncidentReads::new(db.pool(2));
    let (s, rule) = lookup_target(4_100);
    let broken = format!(r#"{{"rule_id":"{rule}", oops"#);
    let rows = [
        Row::new(4_100, s, Start::Ago(9_000), Some(&broken)),
        Row::new(4_101, s, Start::Ago(8_000), Some(&genuine(&rule))),
    ];
    insert(&mut conn, &rows).await;
    let cluster = CLUSTER.parse().unwrap();
    let got = reads
        .legacy_open(cluster, s, &format!("rule:{rule}:default"), 500)
        .await
        .expect("a row that is not JSON is not an error");
    assert_eq!(got.map(|g| g.id), Some(rows[1].id));
    for key in [
        "agent-offline",
        "",
        "rule",
        "Rule:x:y",
        "rules:x:y",
        "other:a:b",
    ] {
        assert_eq!(
            reads.legacy_open(cluster, s, key, 500).await.unwrap(),
            None,
            "{key:?}"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn e_inc_8_a_tie_goes_to_the_smaller_id_and_the_answer_carries_the_severity_and_the_acknowledgement()
 {
    let (db, mut conn) = lab().await;
    let reads = PgIncidentReads::new(db.pool(2));
    let (s, rule) = lookup_target(4_200);
    let meta = genuine(&rule);
    let at = Start::At("2026-02-03 04:05:06+00");
    let rows = [
        Row::new(4_203, s, at, Some(&meta)),
        Row::new(4_201, s, at, Some(&meta)),
        Row::new(4_202, s, at, Some(&meta)),
    ];
    insert(&mut conn, &rows).await;
    batch(
        &mut conn,
        &format!(
            "UPDATE incidents SET severity = 'Critical', acknowledged_at = now() WHERE id = '{}'",
            rows[1].id
        ),
    )
    .await;
    let found = reads
        .legacy_open(
            CLUSTER.parse().unwrap(),
            s,
            &format!("rule:{rule}:default"),
            500,
        )
        .await
        .unwrap()
        .expect("found");
    assert_eq!(found.id, rows[1].id, "the smaller id of the three");
    assert_eq!((found.severity.as_str(), found.acked), ("Critical", true));
}

diesel::define_sql_function! {
    /// The server's `now()`, read by the test itself.
    #[sql_name = "now"]
    fn server_now() -> diesel::sql_types::Timestamptz;
}

async fn clock(conn: &mut AsyncPgConnection) -> i128 {
    let at: time::OffsetDateTime = diesel::select(server_now()).get_result(conn).await.unwrap();
    at.unix_timestamp_nanos()
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn e_inc_8_the_database_clock_is_read_between_two_readings_of_the_servers_own_clock() {
    let (db, mut conn) = lab().await;
    let reads = PgIncidentReads::new(db.pool(2));
    let before = clock(&mut conn).await;
    let read = reads.database_time().await.expect("the clock");
    let after = clock(&mut conn).await;
    // the server's `now()` is the start of the statement, so three statements in this order never go back
    let read = i128::from(vezha_domain::datetime::unix_secs(read)) * 1_000_000_000
        + i128::from(vezha_domain::datetime::subsec_nanos(read));
    assert!(
        before <= read && read <= after,
        "{before} <= {read} <= {after}"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn e_inc_8_the_plan_is_bounded_filtered_before_parsed_and_the_judge_finds_its_rows_by_the_primary_key()
 {
    let (_db, mut conn) = lab().await;
    let (s, rule) = lookup_target(5_000);
    let cluster: Uuid = CLUSTER.parse().unwrap();
    // 5 000 rows of the server that are not the rule's, and 700 that hold its id (the rule's own rows, one dimension each)
    batch(
        &mut conn,
        &format!(
            "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at, metadata_json)
             SELECT gen_random_uuid(), '{CLUSTER}', '{s}', 'old', 'MetricAlert', 'Warning', false, now() - interval '2 days',
                    '{{\"rule_id\":\"' || gen_random_uuid() || '\",\"dim_hash\":\"default\"}}'
             FROM generate_series(1, 5000);
             INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at, metadata_json)
             SELECT gen_random_uuid(), '{CLUSTER}', '{s}', 'mine', 'MetricAlert', 'Warning', false,
                    now() - g * interval '1 second', '{{\"rule_id\":\"{rule}\",\"dim_hash\":\"d' || g || '\"}}'
             FROM generate_series(1, 700) g;
             ANALYZE incidents;"
        ),
    )
    .await;
    let key = format!("rule:{rule}:d1");
    let step1 = plan_of(
        &mut conn,
        vezha_adapter_postgres::incident_reads::legacy_candidates(cluster, s, &key, 500),
    )
    .await;
    // the bound is a `Limit` over the candidates: of the 700 rows that hold the id, only the dimension d1 and ... are taken, so the
    // dimension filter alone cuts to one row; with the default dimension (no filter) the bound is what cuts
    assert!(
        step1.contains("~~*"),
        "the text match on the id is in the plan: {step1}"
    );
    let default_key = format!("rule:{rule}:default");
    let bounded = plan_of(
        &mut conn,
        vezha_adapter_postgres::incident_reads::legacy_candidates(cluster, s, &default_key, 500),
    )
    .await;
    let limit = bounded
        .lines()
        .find(|l| l.contains("Limit (actual rows="))
        .and_then(|l| l.split("actual rows=").nth(1))
        .and_then(|rest| rest.split([' ', '.']).next())
        .and_then(|n| n.parse::<i64>().ok());
    assert_eq!(
        limit,
        Some(500),
        "the candidate set is cut at the bound: {bounded}"
    );
    // an other kind of key is cut off before any row is read
    let offline = plan_of(
        &mut conn,
        vezha_adapter_postgres::incident_reads::legacy_candidates(cluster, s, "agent-offline", 500),
    )
    .await;
    assert!(offline.contains("One-Time Filter: false"), "{offline}");
    // step 2 finds its rows by the primary key and judges only those
    let ids: Vec<Uuid> =
        vezha_adapter_postgres::incident_reads::legacy_candidates(cluster, s, &default_key, 500)
            .load(&mut conn)
            .await
            .unwrap();
    assert_eq!(ids.len(), 500);
    let judged = plan_of(
        &mut conn,
        vezha_adapter_postgres::incident_reads::legacy_judge(ids, &default_key),
    )
    .await;
    assert!(
        judged.contains("incidents_pkey"),
        "the judge reads by the primary key: {judged}"
    );
    assert!(!judged.contains("Seq Scan"), "{judged}");
}

#[test]
fn e_inc_8_the_candidate_statement_is_the_body_of_the_old_cte_and_the_judge_is_its_outer_select() {
    let (c, s) = (Uuid::nil(), Uuid::nil());
    let candidates = legacy_candidates_statement(c, s, "rule:abc:d1", 500);
    for part in [
        "SELECT \"incidents\".\"id\" FROM \"incidents\" WHERE",
        "\"incidents\".\"cluster_id\" = $1",
        "\"incidents\".\"server_id\" = $2",
        "\"incidents\".\"ended_at\" IS NULL",
        "\"incidents\".\"alert_key\" IS NULL",
        "\"incidents\".\"type\" = $3",
        "ILIKE",
        "translate(",
        "chr(",
        " !~ ",
        "ORDER BY coalesce(\"incidents\".\"started_at\", \"incidents\".\"created_at\"), \"incidents\".\"id\" LIMIT $",
    ] {
        assert!(
            candidates.contains(part),
            "{part} is in the candidates: {candidates}"
        );
    }
    // E-INC-7: the exclusion is case-SENSITIVE over the key name (`!~`, never `!~*`) and takes the hex digits in both cases
    assert!(!candidates.contains("!~*"), "{candidates}");
    assert!(
        candidates.contains(&format!(
            "{:?}",
            r#""group_id"\s*:\s*"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}""#
        )),
        "{candidates}"
    );
    let judge = legacy_judge_statement(vec![c], "rule:abc:d1");
    for part in [
        "\"incidents\".\"id\" = ANY($1)",
        "\"incidents\".\"ended_at\" IS NULL",
        "\"incidents\".\"alert_key\" IS NULL",
        "CASE WHEN (pg_input_is_valid(\"incidents\".\"metadata_json\"",
        "CAST(\"incidents\".\"metadata_json\" AS jsonb)",
        "jsonb_typeof(",
        "char_length(",
        " !~* ",
        "ELSE",
        "ORDER BY coalesce(\"incidents\".\"started_at\", \"incidents\".\"created_at\"), \"incidents\".\"id\" LIMIT $",
    ] {
        assert!(judge.contains(part), "{part} is in the judge: {judge}");
    }
    assert!(!judge.contains("MATERIALIZED") && !judge.contains("LATERAL"));
}

#[test]
fn e_inc_8_the_adapter_file_holds_no_statement_text() {
    // the owner's decision: nothing in this file is a string of SQL (the arch gate counts `raw-sql-in-adapter`, which is 0 for it; this
    // pins the same at the source: no literal that starts with a statement verb, no `sql_query`, no `sql(`)
    let source = include_str!("../src/incident_reads.rs");
    let code: Vec<&str> = source
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect();
    for (n, line) in code.iter().enumerate() {
        for verb in [
            "\"SELECT ",
            "\"WITH ",
            "\"INSERT ",
            "\"UPDATE ",
            "\"DELETE ",
            "\"CREATE ",
            "\"DROP ",
            "\"ALTER ",
        ] {
            assert!(!line.contains(verb), "line {n}: a statement text: {line}");
        }
        assert!(
            !line.contains("sql_query")
                && !line.contains("dsl::sql(")
                && !line.contains("dsl::sql::<"),
            "{line}"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn e_inc_8_the_judge_takes_only_open_keyless_rows_of_the_ids_it_is_given() {
    // step 2 is correct on its own (the repeat of the filter of step 1 is not redundant as a statement): a keyed row and a closed
    // row are never answered, whatever ids it is handed
    let (_db, mut conn) = lab().await;
    let (s, rule) = lookup_target(6_000);
    let meta = genuine(&rule);
    let mut keyed = Row::new(6_001, s, Start::Ago(3_000), Some(&meta));
    keyed.key = Some("rule:someone:default");
    let mut closed = Row::new(6_002, s, Start::Ago(2_000), Some(&meta));
    closed.ended = true;
    let open = Row::new(6_003, s, Start::Ago(1_000), Some(&meta));
    insert(&mut conn, &[keyed.clone(), closed.clone(), open.clone()]).await;
    let key = format!("rule:{rule}:default");
    let all = vec![keyed.id, closed.id, open.id];
    let got: Option<(Uuid, String, bool)> =
        vezha_adapter_postgres::incident_reads::legacy_judge(all, &key)
            .get_result(&mut conn)
            .await
            .optional()
            .unwrap();
    assert_eq!(got.map(|g| g.0), Some(open.id), "only the open keyless row");
    let none = vec![keyed.id, closed.id];
    let got: Option<(Uuid, String, bool)> =
        vezha_adapter_postgres::incident_reads::legacy_judge(none, &key)
            .get_result(&mut conn)
            .await
            .optional()
            .unwrap();
    assert_eq!(got, None, "neither the keyed nor the closed row");
}

#[tokio::test]
async fn e_inc_8_an_other_kind_of_key_never_takes_a_connection_and_a_rule_key_that_cannot_connect_is_an_error()
 {
    // a pool on an address nothing listens on (port 1): nothing of the lookup may touch it for a key the SQL would filter out anyway
    let config = common::config("postgres://postgres@127.0.0.1:1/none", 1);
    let reads = PgIncidentReads::new(
        vezha_adapter_postgres::PgPool::build(&config).expect("a pool (lazy)"),
    );
    let (c, s) = (Uuid::nil(), Uuid::nil());
    // (`rule` alone IS a rule key with an empty id: the statement answers it, so it needs the database)
    for key in [
        "agent-offline",
        "",
        "Rule:x:y",
        "other:a:b",
        "rules:x:y",
        ":rule:x",
    ] {
        assert_eq!(reads.legacy_open(c, s, key, 500).await, Ok(None), "{key:?}");
    }
    let failure = reads.legacy_open(c, s, "rule:x:default", 500).await;
    assert!(
        failure.is_err(),
        "a rule key needs the database: {failure:?}"
    );
}
