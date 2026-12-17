//! VEZHA-208 E-INC-8 QA (qaei8): an INDEPENDENT differential of the typed legacy-incident lookup (`vezha_adapter_postgres::incident_reads`)
//! against the statement it replaced (the E-INC-7 literal, extracted mechanically from commit `008d4f64`:
//! `tests/common/qa_einc8_oracle.rs`), on a table of this QA's own making: other shapes than the developer's table (ties on
//! `started_at` and on `created_at`, NULL everywhere a column allows it, non-ASCII and huge dimensions, upper- and mixed-case ids,
//! doubled and nested `group_id`, `GROUP_ID`, LIKE metacharacters in the key, keys at the bounds 500, 50 and 7 with the genuine
//! row at the bound and one past it, forty rules on one server, closed and keyed rows, a seeded random fill) and the bounds
//! 500, 50, 7, 1, 0 and 100 000, and a key that makes the server answer an error (a negative bound, a NUL byte): both statements must
//! answer the same row, or both nothing, or both an error. Database tier (`#[ignore]`d).
mod common;
#[path = "common/qa_einc8_oracle.rs"]
mod oracle;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use diesel::QueryableByName;
use diesel::sql_types::{BigInt, Bool, Text, Uuid as SqlUuid};
use diesel_async::{AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use uuid::Uuid;
use vezha_adapter_postgres::PgIncidentReads;
use vezha_application::IncidentReads;

const CLUSTER: &str = "00000000-0000-0000-0000-0000000000d1";
const OTHER_CLUSTER: &str = "00000000-0000-0000-0000-0000000000d2";
const OWNER: &str = "00000000-0000-0000-0000-0000000000a8";

#[derive(QueryableByName, Debug, PartialEq, Eq)]
struct Found {
    #[diesel(sql_type = SqlUuid)]
    id: Uuid,
    #[diesel(sql_type = Text)]
    severity: String,
    #[diesel(sql_type = Bool)]
    acked: bool,
}

/// When a row started and was created: seconds after a fixed epoch, or NULL / the transaction's `now()`.
#[derive(Clone, Copy)]
enum At {
    Sec(i64),
    Null,
}

#[derive(Clone)]
struct Row {
    id: Uuid,
    cluster: &'static str,
    server: Option<Uuid>,
    kind: &'static str,
    started: At,
    created: At,
    meta: Option<String>,
    key: Option<String>,
    ended: bool,
    severity: &'static str,
    acked: bool,
}

impl Row {
    fn new(n: u32, server: Uuid, started: At, meta: Option<String>) -> Self {
        Self {
            id: Uuid::from_u128(0xe8e8_0000_0000_4000_8000_0000_0000_0000 | u128::from(n)),
            cluster: CLUSTER,
            server: Some(server),
            kind: "MetricAlert",
            started,
            created: At::Sec(i64::from(n % 5)),
            meta,
            key: None,
            ended: false,
            severity: "Warning",
            acked: false,
        }
    }

    fn sql(&self) -> String {
        let at = |a: At| match a {
            At::Sec(s) => format!("timestamptz '2026-01-01 00:00:00+00' + interval '{s} seconds'"),
            At::Null => "NULL".to_string(),
        };
        let created = match self.created {
            At::Null => "now()".to_string(),
            other => at(other),
        };
        let meta = self
            .meta
            .as_ref()
            .map_or("NULL".to_string(), |m| format!("$q${m}$q$"));
        let key = self
            .key
            .as_ref()
            .map_or("NULL".to_string(), |k| format!("$q${k}$q$"));
        let server = self.server.map_or("NULL".to_string(), |s| format!("'{s}'"));
        let ended = if self.ended {
            "timestamptz '2026-01-02 00:00:00+00'"
        } else {
            "NULL"
        };
        let acked = if self.acked { "now()" } else { "NULL" };
        format!(
            "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at, ended_at, \
             metadata_json, alert_key, created_at, acknowledged_at) VALUES ('{}', '{}', {server}, 'r', '{}', '{}', false, {}, \
             {ended}, {meta}, {key}, {created}, {acked});\n",
            self.id,
            self.cluster,
            self.kind,
            self.severity,
            at(self.started)
        )
    }
}

fn server(n: u32) -> Uuid {
    Uuid::from_u128(0x5e8e_0000_0000_4000_8000_0000_0000_0000 | u128::from(n))
}
fn rule(n: u32) -> String {
    format!("2a2a2a2a-1b1b-4c1c-8d1d-{n:012x}")
}
fn group(n: u32) -> String {
    format!("9f9f9f9f-0e0e-4d0d-8c0c-{n:012x}")
}

/// A tiny seeded generator (xorshift): the random fill is the same on every run.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n).unwrap()).unwrap()
    }
}

/// The dimensions of the table: the plain, the unspellable, the quoted, the huge.
fn dimensions() -> Vec<String> {
    vec![
        "default".into(),
        String::new(),
        "d1".into(),
        "d10".into(),
        "d1 ".into(),
        " d1".into(),
        "D1".into(),
        "\u{434}\u{456}\u{43c}-\u{65e5}\u{672c}-\u{1f642}".into(),
        "a\"b".into(),
        "a\\b".into(),
        "a:b".into(),
        "%".into(),
        "_".into(),
        "a%b".into(),
        "x".repeat(64),
        "x".repeat(65),
        "y".repeat(1_000),
        "z".repeat(70_000),
        "tab\there".into(),
        "nl\nhere".into(),
    ]
}

/// The metadata shapes: a template with `@R@` the rule id, `@G@` the group id, `@D@` the dimension (JSON-escaped), `@BS@` a backslash.
const SHAPES: [&str; 26] = [
    r#"{"rule_id":"@R@","metric_key":"cpu","avg_value":1,"threshold":80,"dim_hash":"@D@"}"#,
    r#"{"rule_id":"@R@","metric_key":"cpu","avg_value":1,"threshold":80}"#,
    r#"{"rule_id":"@R@","dim_hash":"@D@","note":"@D@"}"#,
    r#"{"rule_id":"@RU@","dim_hash":"@D@"}"#,
    r#"{"rule_id":"@RM@","dim_hash":"@D@"}"#,
    r#"{"rule_id":"@R@","group_id":"@G@","dim_hash":"@D@"}"#,
    r#"{"group_id":"@G@","rule_ids":["@R@"],"metric_keys":["m"]}"#,
    r#"{"group_id":"@GU@","rule_ids":["@R@"],"metric_keys":["m"]}"#,
    r#"{"group_id":"@GM@","rule_ids":["@R@"]}"#,
    r#"{"rule_id":"@R@","group_id":"not-a-uuid","dim_hash":"@D@"}"#,
    r#"{"rule_id":"@R@","group_id":null}"#,
    r#"{"rule_id":"@R@","dim_hash":7}"#,
    r#"{"rule_id":"@R@","dim_hash":null}"#,
    r#"{"rule_id":"@R@","dim_hash":["@D@"]}"#,
    r#"{"rule_id":"@R@","dim_hash":{"x":"@D@"}}"#,
    r#"{"rule_id":"@R@","GROUP_ID":"@G@"}"#,
    r#"{"rule_id":"@R@","labels":[[{"group_id":"@G@"}]]}"#,
    r#"{"rule_id":"@R@","group_id":"@G@","group_id":"@G@"}"#,
    r#"{"rule_id":"@R@","metric_key":"q@BS@"group_id@BS@":@BS@"@G@@BS@"","dim_hash":"@D@"}"#,
    r#"{"RULE_ID":"@R@","dim_hash":"@D@"}"#,
    r#"{"rule_id":["@R@"],"dim_hash":"@D@"}"#,
    r#"["@R@"]"#,
    r#"@R@ plain text, not json @D@"#,
    r#"{"rule_id":"@R@""#,
    "{\"rule_id\":\"@R@\",\"group_id\"\u{b}:\u{c}\"@G@\"}",
    r#"{"group_id":"@G@","rule_id":"@R@","dim_hash":"@D@"}"#,
];

fn dim_json(d: &str) -> String {
    d.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\t', "\\t")
}

fn shape(template: &str, n: u32, dim: &str) -> String {
    let (r, g) = (rule(n), group(n));
    template
        .replace("@RU@", &r.to_uppercase())
        .replace("@RM@", &mixed(&r))
        .replace("@GU@", &g.to_uppercase())
        .replace("@GM@", &mixed(&g))
        .replace("@R@", &r)
        .replace("@G@", &g)
        .replace("@D@", &dim_json(dim))
        .replace("@BS@", "\\")
}

fn mixed(s: &str) -> String {
    s.chars()
        .enumerate()
        .map(|(i, c)| {
            if i % 2 == 0 {
                c.to_ascii_uppercase()
            } else {
                c
            }
        })
        .collect()
}

/// Every key worth asking about the rule/group number `n`.
fn keys_of(n: u32) -> Vec<String> {
    let mut keys = vec![
        format!("group:{}", group(n)),
        format!("group:{}", group(n).to_uppercase()),
        format!("group:{}:extra", group(n)),
        format!("group:{}", mixed(&group(n))),
        format!("rule:{}", rule(n)),
        format!("rule:{}:", rule(n)),
        format!("rule:{}", rule(n).to_uppercase()),
        format!("rule:{}:default:more:parts", rule(n)),
        format!("rule::{}", dimensions()[0]),
        "rule:%:default".to_string(),
        "rule:_:default".to_string(),
        format!("rule:{}:%", rule(n)),
        format!("RULE:{}:default", rule(n)),
        format!("offline:{}", rule(n)),
        "rule".to_string(),
        "rule:".to_string(),
        String::new(),
        "::".to_string(),
        "\u{434}\u{456}:\u{65e5}".to_string(),
    ];
    // (the 70 000-character dimension is asked of the servers that carry it, not of every server)
    for d in dimensions().into_iter().filter(|d| d.len() <= 1_000) {
        keys.push(format!("rule:{}:{d}", rule(n)));
    }
    keys
}

/// The rows and, for every server, the keys to ask of it.
/// Every server of the table and the keys to ask of it.
type Subjects = Vec<(Uuid, Vec<String>)>;

fn table() -> (Vec<Row>, Subjects, usize) {
    let mut rows: Vec<Row> = Vec::new();
    let mut subjects: Vec<(Uuid, Vec<String>)> = Vec::new();
    let mut n = 0u32;
    let mut next_n = || {
        n += 1;
        n
    };
    let dims = dimensions();

    // A. every metadata shape x every dimension, alone on a server, as the OLDER row, with the rule's genuine row YOUNGER
    //    (hand-made attack rows: 26 shapes x 20 dimensions = 520 rows, plus their genuine partners)
    for (si, template) in SHAPES.iter().enumerate() {
        for (di, d) in dims.iter().enumerate() {
            // nine of the twenty dimensions (plain, empty, quoted, non-ASCII, escape characters, a colon, 64 and 65 characters, 70 000):
            // the run is a database test and the cells below are thousands
            if ![0, 1, 2, 7, 8, 10, 14, 15, 17].contains(&di) {
                continue;
            }
            let k = next_n();
            let s = server(k);
            rows.push(Row::new(
                k * 2,
                s,
                At::Sec(100),
                Some(shape(template, k, d)),
            ));
            // the genuine incident of the rule, younger, in the dimension of the shape
            let genuine = format!(
                r#"{{"rule_id":"{}","metric_key":"cpu","avg_value":1,"threshold":80,"dim_hash":"{}"}}"#,
                rule(k),
                dim_json(d)
            );
            let mut b = Row::new(k * 2 + 1, s, At::Sec(200), Some(genuine));
            if (si + di) % 7 == 0 {
                b.severity = "Critical";
                b.acked = true;
            }
            rows.push(b);
            // ask about this server only a thin slice of the keys (the full set is asked of the dedicated servers below)
            let mut keys = vec![
                format!("rule:{}:{d}", rule(k)),
                format!("rule:{}:default", rule(k)),
                format!("group:{}", group(k)),
            ];
            if si % 5 == 0 && di % 4 == 0 {
                keys.extend(keys_of(k));
            }
            subjects.push((s, keys));
        }
    }
    let attack_rows = rows.len();

    // B. ties: three rows of one instant, ids ascending (the smallest wins); a NULL started_at with the same created_at as a
    //    started row; every row's created_at NULL -> now() (one transaction: all equal)
    for variant in 0..6u32 {
        let k = next_n();
        let s = server(k);
        for j in 0..3u32 {
            let mut r = Row::new(
                k * 8 + j,
                s,
                if variant % 2 == 0 {
                    At::Sec(50)
                } else {
                    At::Null
                },
                Some(shape(SHAPES[0], k, "default")),
            );
            r.created = if variant < 3 { At::Sec(50) } else { At::Null };
            rows.push(r);
        }
        subjects.push((s, keys_of(k)));
    }

    // C. forty rules on ONE server (and forty groups): every key asked
    {
        let s = server(next_n());
        let base = 1_000;
        let mut keys = Vec::new();
        for j in 0..40u32 {
            let k = base + j;
            rows.push(Row::new(
                9_000 + j,
                s,
                At::Sec(i64::from(j)),
                Some(shape(SHAPES[0], k, "default")),
            ));
            rows.push(Row::new(
                9_100 + j,
                s,
                At::Sec(i64::from(j)),
                Some(shape(SHAPES[6], k, "default")),
            ));
            keys.push(format!("rule:{}:default", rule(k)));
            keys.push(format!("group:{}", group(k)));
        }
        subjects.push((s, keys));
    }

    // D. the other rows a lookup must leave out, on one server: closed, keyed, another type (and its case), another cluster,
    //    NULL metadata, NULL server (never asked), acknowledged and Critical
    {
        let k = next_n();
        let s = server(k);
        let meta = shape(SHAPES[0], k, "default");
        let mut variants: Vec<Row> = Vec::new();
        for j in 0..12u32 {
            let mut r = Row::new(
                20_000 + j,
                s,
                At::Sec(10 + i64::from(j)),
                Some(meta.clone()),
            );
            match j {
                0 => r.ended = true,
                1 => r.key = Some(format!("rule:{}:default", rule(k))),
                2 => r.kind = "Offline",
                3 => r.kind = "metricalert",
                4 => r.cluster = OTHER_CLUSTER,
                5 => r.meta = None,
                6 => r.server = None,
                7 => {
                    r.severity = "Critical";
                    r.acked = true;
                }
                8 => r.meta = Some(String::new()),
                9 => r.meta = Some("null".into()),
                10 => r.meta = Some("{}".into()),
                _ => {}
            }
            variants.push(r);
        }
        rows.extend(variants);
        subjects.push((s, keys_of(k)));
    }

    // E. the bound: `decoys` older rows that hold the rule id as text but are judged out (another dimension), then the genuine row
    //    at rank `cap` (found) or `cap + 1` (not found)
    let mut bound_cases = 0usize;
    for cap in [7usize, 50, 500] {
        for rank in [cap, cap + 1] {
            let k = next_n();
            let s = server(k);
            for j in 0..rank - 1 {
                rows.push(Row::new(
                    100_000 + u32::try_from(bound_cases * 1_000 + j).unwrap(),
                    s,
                    At::Sec(i64::try_from(j).unwrap()),
                    Some(shape(SHAPES[0], k, "other")),
                ));
            }
            rows.push(Row::new(
                100_000 + u32::try_from(bound_cases * 1_000 + rank).unwrap(),
                s,
                At::Sec(i64::try_from(rank).unwrap()),
                Some(shape(SHAPES[0], k, "default")),
            ));
            subjects.push((s, vec![format!("rule:{}:default", rule(k))]));
            bound_cases += 1;
        }
    }

    // F. a seeded random fill on 10 servers
    let mut rng = Rng(0x00e8_1c07_dead_beef);
    for _ in 0..10 {
        let k = next_n();
        let s = server(k);
        for j in 0..40u32 {
            let template = SHAPES[rng.below(SHAPES.len())];
            let d = &dims[rng.below(dims.len().min(14))];
            let start = match rng.below(5) {
                0 => At::Null,
                v => At::Sec(i64::try_from(v * 10).unwrap()),
            };
            let mut r = Row::new(200_000 + k * 100 + j, s, start, Some(shape(template, k, d)));
            r.created = if rng.below(3) == 0 {
                At::Null
            } else {
                At::Sec(i64::try_from(rng.below(4)).unwrap())
            };
            r.ended = rng.below(6) == 0;
            r.severity = if rng.below(3) == 0 {
                "Critical"
            } else {
                "Warning"
            };
            r.acked = rng.below(4) == 0;
            if rng.below(9) == 0 {
                r.meta = None;
            }
            rows.push(r);
        }
        subjects.push((s, keys_of(k)));
    }
    (rows, subjects, attack_rows)
}

async fn oracle_answer(
    conn: &mut AsyncPgConnection,
    (cluster, server): (Uuid, Uuid),
    key: &str,
    cap: i64,
) -> Result<Option<Found>, String> {
    diesel::sql_query(oracle::LEGACY_INCIDENT_SQL)
        .bind::<SqlUuid, _>(cluster)
        .bind::<SqlUuid, _>(server)
        .bind::<Text, _>(key)
        .bind::<BigInt, _>(cap)
        .load::<Found>(conn)
        .await
        .map(|rows| rows.into_iter().next())
        .map_err(|e| e.to_string())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_e_inc_8_the_typed_lookup_answers_what_the_literal_answered_on_the_qas_own_table_of_over_1000_rows()
 {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    conn.batch_execute(&format!(
        "INSERT INTO app_users (id, email, password, name) VALUES ('{OWNER}', 'q8@x.test', 'x', 'q8');
         INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES
           ('{CLUSTER}', '{OWNER}', 'c', 120), ('{OTHER_CLUSTER}', '{OWNER}', 'c2', 120);"
    ))
    .await
    .expect("the clusters");
    let (rows, subjects, attack_rows) = table();
    assert!(
        attack_rows >= 150,
        "the attack table has {attack_rows} rows"
    );
    for chunk in rows.chunks(200) {
        let sql: String = chunk.iter().map(Row::sql).collect();
        conn.batch_execute(&sql).await.expect("the rows");
    }
    let reads = PgIncidentReads::new(db.pool(2));
    let cluster: Uuid = CLUSTER.parse().unwrap();
    let (mut cells, mut found, mut errors) = (0usize, 0usize, 0usize);
    let mut mismatches: Vec<String> = Vec::new();
    for (s, keys) in &subjects {
        for key in keys {
            // the thin slice of keys (3 per server) at two bounds, the full set at every bound
            let caps: &[i64] = if keys.len() > 10 {
                &[500, 50, 7, 1, 0]
            } else {
                &[500, 7, 100_000]
            };
            for &cap in caps {
                let want = oracle_answer(&mut conn, (cluster, *s), key, cap).await;
                let got = reads.legacy_open(cluster, *s, key, cap).await;
                cells += 1;
                match (&want, &got) {
                    (Ok(w), Ok(g)) => {
                        let g = g.as_ref().map(|g| Found {
                            id: g.id,
                            severity: g.severity.clone(),
                            acked: g.acked,
                        });
                        found += usize::from(w.is_some());
                        if *w != g {
                            mismatches.push(format!(
                                "{s} {key:.60?} cap {cap}: literal {w:?}, typed {g:?}"
                            ));
                        }
                    }
                    (Err(_), Err(_)) => errors += 1,
                    (w, g) => mismatches.push(format!(
                        "{s} {key:.60?} cap {cap}: literal {w:?}, typed {g:?}"
                    )),
                }
            }
        }
    }
    println!(
        "qaei8 differential: {} rows ({attack_rows} attack rows), {} servers, {cells} cells, {found} found a row, {errors} both errors, {} mismatches",
        rows.len(),
        subjects.len(),
        mismatches.len()
    );
    assert!(
        mismatches.is_empty(),
        "{} mismatches, first: {:#?}",
        mismatches.len(),
        &mismatches[..mismatches.len().min(5)]
    );
    assert!(
        found > 100,
        "the table must find rows ({found}) or it proves nothing"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_e_inc_8_what_the_server_refuses_is_an_error_in_both_never_a_row_and_never_none() {
    // a negative bound ("LIMIT must not be negative") and a NUL byte in the key (a text cannot hold it): the literal answers an error; the
    // typed lookup must too (the evaluator keeps the incident quiet on an error and would open a duplicate on `None`)
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    conn.batch_execute(&format!(
        "INSERT INTO app_users (id, email, password, name) VALUES ('{OWNER}', 'q8@x.test', 'x', 'q8');
         INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{CLUSTER}', '{OWNER}', 'c', 120);"
    ))
    .await
    .expect("the cluster");
    let s = server(1);
    let row = Row::new(1, s, At::Sec(1), Some(shape(SHAPES[0], 1, "default")));
    conn.batch_execute(&row.sql()).await.expect("the row");
    let reads = PgIncidentReads::new(db.pool(2));
    let cluster: Uuid = CLUSTER.parse().unwrap();
    for (key, cap) in [
        (format!("rule:{}:default", rule(1)), -1i64),
        (format!("group:{}", group(1)), -5),
        (format!("rule:{}:de\0fault", rule(1)), 500),
        (format!("rule:{}\0:default", rule(1)), 500),
    ] {
        let want = oracle_answer(&mut conn, (cluster, s), &key, cap).await;
        let got = reads.legacy_open(cluster, s, &key, cap).await;
        assert!(
            want.is_err(),
            "the literal answers an error for {key:.50?} cap {cap}: {want:?}"
        );
        assert!(
            got.is_err(),
            "the typed lookup answers an error for {key:.50?} cap {cap}, not {got:?}"
        );
    }
    // and the same pool is fine afterwards
    let key = format!("rule:{}:default", rule(1));
    assert!(
        reads
            .legacy_open(cluster, s, &key, 500)
            .await
            .expect("served")
            .is_some()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_e_inc_8_the_bound_finds_the_genuine_row_at_rank_cap_and_not_at_rank_cap_plus_one() {
    // the same boundary as the differential's group E, asserted on its own (the oracle could be wrong the same way): the oldest `cap` rows
    // are judged, so a genuine row at rank `cap` is found and one at `cap + 1` is not
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    conn.batch_execute(&format!(
        "INSERT INTO app_users (id, email, password, name) VALUES ('{OWNER}', 'q8@x.test', 'x', 'q8');
         INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{CLUSTER}', '{OWNER}', 'c', 120);"
    ))
    .await
    .expect("the cluster");
    let reads = PgIncidentReads::new(db.pool(2));
    let cluster: Uuid = CLUSTER.parse().unwrap();
    let mut rows = Vec::new();
    for (index, (_, rank)) in [
        (7usize, 7usize),
        (7, 8),
        (50, 50),
        (50, 51),
        (500, 500),
        (500, 501),
    ]
    .into_iter()
    .enumerate()
    {
        let k = 40_000 + u32::try_from(index).unwrap();
        let s = server(k);
        for j in 1..rank {
            rows.push(Row::new(
                300_000 + k * 1_000 + u32::try_from(j).unwrap(),
                s,
                At::Sec(i64::try_from(j).unwrap()),
                Some(shape(SHAPES[0], k, "other")),
            ));
        }
        rows.push(Row::new(
            300_000 + k * 1_000 + u32::try_from(rank).unwrap(),
            s,
            At::Sec(i64::try_from(rank).unwrap()),
            Some(shape(SHAPES[0], k, "default")),
        ));
    }
    for chunk in rows.chunks(200) {
        let sql: String = chunk.iter().map(Row::sql).collect();
        conn.batch_execute(&sql).await.expect("the rows");
    }
    for (index, (cap, rank)) in [
        (7i64, 7usize),
        (7, 8),
        (50, 50),
        (50, 51),
        (500, 500),
        (500, 501),
    ]
    .into_iter()
    .enumerate()
    {
        let k = 40_000 + u32::try_from(index).unwrap();
        let key = format!("rule:{}:default", rule(k));
        let got = reads
            .legacy_open(cluster, server(k), &key, cap)
            .await
            .expect("the lookup");
        let at_the_bound = usize::try_from(cap).unwrap() >= rank;
        assert_eq!(
            got.is_some(),
            at_the_bound,
            "cap {cap}, genuine row at rank {rank}"
        );
    }
}

/// The owner's rule is "no raw SQL, zero". The arch gate counts SQL-shaped literals outside the adapter and `sql_query`; it does NOT see a
/// statement hidden in a declared name or operator (planted by the QA: `#[sql_name = "now(); SELECT ..."]` and
/// `infix_operator!(X, " = 1; SELECT .. WHERE 1 = ", ..)` both pass the gate and the developer's own source test). This test is the
/// missing pin, on every file of the adapter: a `sql_name` is a plain identifier, an operator is operator characters only, and none of
/// the escape hatches that take text (`sql_query`, `dsl::sql`, `SqlLiteral`, `push_sql`, `prefix_operator!`, `postfix_operator!`) is
/// named in the adapter's `src` (the plan tests' `EXPLAIN` wrapper lives in `tests/`).
#[test]
fn qa_e_inc_8_the_adapter_declares_no_sql_text_beyond_plain_names_and_operators() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let (mut names, mut operators, mut postfix) = (0usize, 0usize, 0usize);
    for entry in std::fs::read_dir(&dir).expect("the adapter's src") {
        let path = entry.expect("an entry").path();
        if path.extension().is_none_or(|e| e != "rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("a source file");
        for (n, line) in text.lines().enumerate() {
            let code = line.trim_start();
            if code.starts_with("//") {
                continue;
            }
            let at = format!("{}:{}: {}", path.display(), n + 1, line.trim());
            for banned in [
                "sql_query",
                "dsl::sql",
                "SqlLiteral",
                "push_sql(",
                "prefix_operator!",
                "postfix_operator!",
                "build_sql",
            ] {
                // S-RAW-1c (the merge with S-RAW-2): the shared function library declares ONE postfix operator, the text-to-jsonb cast
                // (`TextAsJsonb`, the literal `"::jsonb"`, pinned below): the only file and the only operator allowed
                if banned == "postfix_operator!"
                    && code.contains(banned)
                    && path.file_name().is_some_and(|f| f == "functions.rs")
                {
                    postfix += 1;
                    continue;
                }
                assert!(!code.contains(banned), "{banned} in the adapter: {at}");
            }
            // a bare `sql::<T>(..)` (the escape hatch) is not `into_sql::<T>()` (a typed bind of a Rust value)
            for (index, _) in code.match_indices("sql::<") {
                assert!(
                    code[..index].ends_with('_'),
                    "a bare sql::<..> in the adapter: {at}"
                );
            }
            if let Some(rest) = code.strip_prefix("#[sql_name = \"") {
                let name = rest.split('"').next().unwrap_or_default();
                names += 1;
                assert!(
                    !name.is_empty()
                        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                        && !name.starts_with(|c: char| c.is_ascii_digit()),
                    "a sql_name that is not a plain identifier: {at}"
                );
            }
            if code.contains("infix_operator!(") {
                let operator = code.split('"').nth(1).unwrap_or_default().trim();
                operators += 1;
                assert!(
                    (1..=4).contains(&operator.len())
                        && operator.chars().all(|c| "!~<>=|&*/+@#%^-".contains(c)),
                    "an operator that is not operator characters: {at}"
                );
            }
        }
    }
    // the adapter declares some (the schema's `type` column, `now`, `lower`, `coalesce`; the two regular-expression operators): a scan
    // that found none would prove nothing
    assert!(
        names >= 5 && operators >= 2,
        "names {names}, operators {operators}"
    );
    assert_eq!(postfix, 1, "one postfix operator, in functions.rs");
    let library = std::fs::read_to_string(dir.join("functions.rs"))
        .expect("functions.rs")
        .replace("\r\n", "\n");
    assert!(
        library.contains("diesel::postfix_operator!(\n    TextAsJsonb,\n    \"::jsonb\","),
        "the one postfix operator is the cast to jsonb"
    );
}
