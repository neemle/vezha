//! VEZHA-208 E-INC-5: the findings of the E-INC-4 QA review. F-1 the bound of the legacy lookup counts the CONDITION's
//! rows (a dimension text filter in the candidate set), F-2 the stragglers an older release writes after the index is
//! built collapse into the keyed survivor (the owner-run script and the start-up block), N-1 the start-up read of the
//! one-open index is bounded. A child module of the evaluator tests.
//!
//! No test measures a duration. The bound of the start-up read is exercised on the PAUSED clock of the runtime (the
//! virtual time moves by itself when everything is waiting), never against a wall-clock threshold.

use super::dev133::{CPU, Feed};
use super::einc3::{old_incident, old_metadata};
use super::qa_einc::{events_of, fire, open_count, subjects};
use super::*;
use crate::pg_test_harness::TestDb;
use crate::{START_UP_READ_LIMIT, adoption_of, bounded_read, read_start_up_indexes};
use std::collections::BTreeMap;
use std::time::Duration;
use vezha_domain::alerting_incident::legacy_alert_key;

const R1: &str = "11111111-1111-4111-8111-111111111111";
const R1_LOOKALIKE: &str = "11111111-1111-4111-8111-111111111112";
const R3: &str = "33333333-3333-4333-8333-333333333333";
const G1: &str = "44444444-4444-4444-8444-444444444444";

/// The owner-run script of the one-open migration (read from the adapter crate that owns it).
const OWNER_SCRIPT: &str = include_str!(concat!(
    "../../../../vezha-adapter-postgres/migrations/business/",
    "00000000000008_incident_one_open/runbook-up-concurrently.sql"
));

/// The statements of a script: the comment lines gone, split at `;` (the script has no `;` inside a literal). The
/// owner-run script's retry passes are skipped and its `\gset` line ends its statement (`einc6::psql_code`, E-INC-7).
fn statements(script: &str) -> Vec<String> {
    super::einc6::psql_code(script)
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// The text of the production part of the evaluator (everything before its tests).
fn production() -> String {
    let source = include_str!("../../alert_eval.rs").replace("\r\n", "\n");
    source[..source.find("#[cfg(test)]").unwrap_or(source.len())].to_owned()
}

/// The failed checks of one scan, kept and reported TOGETHER (a planted mutation is seen by its own check).
#[derive(Default)]
struct Checks(Vec<String>);

impl Checks {
    fn that(&mut self, holds: bool, what: &str) {
        if !holds {
            self.0.push(what.to_string());
        }
    }

    fn all_hold(self) {
        assert!(
            self.0.is_empty(),
            "{} check(s) failed:\n  {}",
            self.0.len(),
            self.0.join("\n  ")
        );
    }
}

// ---------------------------------------------------------------------------
// Plain tier
// ---------------------------------------------------------------------------

#[test]
fn the_candidate_set_counts_the_conditions_rows_by_a_dimension_text_and_leaves_the_other_keys_alone()
 {
    // E-INC-8 (701.1): the statements are the adapter's typed ones now; the same facts are read from the text the
    // query builder generates (the statement and its bound values: the quoted-dimension patterns, the exempt ones)
    let (c, s) = (Uuid::nil(), Uuid::nil());
    let candidates = vezha_adapter_postgres::legacy_candidates_statement(c, s, "rule:x:d1", 500);
    let judge = vezha_adapter_postgres::legacy_judge_statement(vec![c], "rule:x:d1");
    let quoted_match =
        r#""incidents"."metadata_json" ILIKE (((($30 || split_part($31, $32, $33))) || $34))"#;
    let quoted_binds = r#""%\"", "rule:x:d1", ":", 3, "\"%""#;
    let translated = "translate(split_part($21, $22, $23), (($24 || chr($25))), $26) != split_part($27, $28, $29)";
    let exact = "= split_part($30, $31, $32))) AND (char_length(split_part($33, $34, $35)) <= $36)";
    let mut checks = Checks::default();
    checks.that(
        candidates.contains(quoted_match) && candidates.contains(quoted_binds),
        "the candidate set holds the text match on the QUOTED dimension (before the cut)",
    );
    checks.that(
        candidates.contains("split_part($13, $14, $15) = ANY($16)")
            && candidates.contains(r#"["", "default"]"#),
        "`default` and a group key (no dimension) filter nothing",
    );
    checks.that(
        candidates.contains("split_part($17, $18, $19) !~ $20")
            && candidates.contains(r#""^[ -~]+$""#),
        "a dimension that is not printable ASCII filters nothing (JSON may spell it differently)",
    );
    checks.that(
        candidates.contains(translated),
        "a dimension with a quote or a backslash filters nothing (JSON escapes both)",
    );
    checks.that(
        candidates.find(quoted_match) < candidates.find("ORDER BY"),
        "the dimension filter is applied BEFORE the cut",
    );
    checks.that(
        judge.contains(exact),
        "the judge still compares the dimension exactly",
    );
    checks.all_hold();
}

#[test]
fn the_keyed_statement_has_one_call_site_and_the_legacy_lookup_is_the_adapters_second_read() {
    // E-INC-5, ARCH (E-INC-8 701.1: the second read is the adapter's typed lookup, no longer a second statement of
    // this file): the architecture gate counts call sites; the keyed statement is sent first, the legacy lookup only
    // when the gates are open, and the driver's parameter type is named once
    let source = production();
    let find = source
        .split("async fn find_open(")
        .nth(1)
        .and_then(|rest| rest.split("\n}\n").next())
        .expect("find_open");
    let keyed = find.find("KEYED_INCIDENT_SQL");
    let legacy = find.find("legacy_open(reads");
    let mut checks = Checks::default();
    checks.that(
        find.matches("query_opt(").count() == 1,
        "ONE call site for the keyed statement",
    );
    checks.that(
        !source.contains("LEGACY_INCIDENT_SQL") && find.matches("legacy_open(").count() == 1,
        "the legacy lookup is ONE call of the adapter's read, with no statement text of its own",
    );
    checks.that(
        matches!((keyed, legacy), (Some(k), Some(l)) if k < l),
        "the keyed statement comes first",
    );
    for gate in [
        "if let Some(row)",
        "adoption == LegacyAdoption::Settled",
        "!may_hold_a_legacy_incident(key)",
    ] {
        checks.that(
            find.contains(gate),
            &format!("the function returns at `{gate}` before the second read"),
        );
    }
    checks.that(
        source.matches("tokio_postgres::types::ToSql").count() == 1
            && source.contains("type Param<'a> = &'a (dyn tokio_postgres::types::ToSql + Sync);"),
        "the driver's parameter type is named once, through the `Param` alias",
    );
    checks.that(
        include_str!("../../alert_eval.rs").lines().count() <= 2_000,
        "alert_eval.rs stays within the 2 000 lines of the architecture gate",
    );
    checks.all_hold();
}

#[test]
fn the_script_and_the_start_up_block_collapse_the_stragglers_before_they_key_and_keep_the_keyed_survivor()
 {
    // F-2 (the text; the database tests below run both forms): the collapse statement comes before the keying UPDATE,
    // ranks a keyed row before a keyless one, and a keyed survivor keeps its metadata
    let block = include_str!(
        "../../../../vezha-adapter-postgres/migrations/business/00000000000001_baseline/up.sql"
    );
    let mut checks = Checks::default();
    for (name, text) in [
        ("the owner-run script", OWNER_SCRIPT),
        ("the start-up block", block),
    ] {
        let collapse = text.find("WITH parsed AS (");
        let keying = text.find("UPDATE incidents i SET alert_key = CASE");
        checks.that(
            matches!((collapse, keying), (Some(c), Some(k)) if c < k),
            &format!("{name}: the collapse comes BEFORE the keying"),
        );
        checks.that(
            text.contains("ORDER BY alert_key IS NULL, t, id)"),
            &format!("{name}: a keyed row ranks before a keyless one, then the oldest"),
        );
        checks.that(
            text.contains("COALESCE(bool_or(keyed) FILTER (WHERE rn = 1), false) AS was_keyed"),
            &format!("{name}: the survivor says whether it was keyed"),
        );
        checks.that(
            text.contains("THEN CASE WHEN d.was_keyed AND jsonb_typeof(o.meta) = 'object'")
                && text.contains("THEN (o.meta || c.thr)::text")
                && text.contains("jsonb_build_object('threshold', m.meta -> 'threshold')"),
            &format!("{name}: a keyed survivor keeps its metadata and takes only the threshold"),
        );
        checks.that(
            text.contains("SET ended_at = r.t, alert_key = r.k FROM ranked r"),
            &format!("{name}: a closed duplicate carries the key it was closed under (as every collapse left it)"),
        );
        checks.that(
            text.contains("LEAST(s.repeat_count + d.repeats, 2147483647)")
                && text.contains("sum(GREATEST(repeat_count, 1)) FILTER (WHERE rn > 1)"),
            &format!("{name}: the repeats of the closed ones are ADDED to the survivor's own"),
        );
    }
    checks.all_hold();
}

#[tokio::test(start_paused = true)]
async fn a_start_up_read_that_never_answers_is_unreadable_at_the_limit_and_the_evaluator_reads_possible()
 {
    // a read that never answers: with no bound it would wait for ever, so the guard (one second AFTER the limit)
    // would fire first and the first expectation would fail. The clock is paused: the virtual time moves by itself.
    let started = tokio::time::Instant::now();
    let never = std::future::pending::<Result<(bool, bool, i64), String>>();
    let guard = START_UP_READ_LIMIT + Duration::from_secs(1);
    let read = tokio::time::timeout(guard, bounded_read(START_UP_READ_LIMIT, never))
        .await
        .expect("the read ended at its limit, before the guard");
    assert_eq!(read, None, "a read that ran out is unreadable");
    assert!(
        started.elapsed() >= START_UP_READ_LIMIT,
        "not before the limit"
    );
    assert!(started.elapsed() < guard, "at the limit, not at the guard");
    assert_eq!(adoption_of(read), LegacyAdoption::Possible);
    // a read that answers is returned as it is, a failed one is unreadable too
    let answered = bounded_read(START_UP_READ_LIMIT, async {
        Ok::<_, String>((true, false, 0))
    })
    .await;
    assert_eq!(answered, Some((true, false, 0)));
    let failed = bounded_read(START_UP_READ_LIMIT, async {
        Err::<(bool, bool, i64), _>("no".to_string())
    })
    .await;
    assert_eq!(failed, None);
}

#[test]
fn the_start_up_read_passes_its_limit_and_no_pooled_connection_is_put_back_busy() {
    // E-INC-6 (701.1, N-1): the read is the schema step's, on that step's own connection, which is dropped when the
    // step ends; the composition root of the evaluator takes no pooled connection for it any more (the discard that
    // stood here is gone with the connection: `modes.rs` holds no start-up read, see `einc6.rs`)
    let utility = &include_str!("../../bootstrap/utility.rs").replace("\r\n", "\n");
    let modes = &include_str!("../../bootstrap/modes.rs").replace("\r\n", "\n");
    // (whitespace collapsed: the formatter may break the call over several lines)
    let read = utility
        .split("fn read_start_up_indexes(")
        .nth(1)
        .and_then(|rest| rest.split("\n}\n").next())
        .expect("read_start_up_indexes")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let mut checks = Checks::default();
    checks.that(
        read.contains("bounded_read( START_UP_READ_LIMIT,")
            || read.contains("bounded_read(START_UP_READ_LIMIT,"),
        "the read of the start-up indexes is bounded by the named limit",
    );
    checks.that(
        (1..=60).contains(&START_UP_READ_LIMIT.as_secs()),
        "the limit is a named constant of a few seconds",
    );
    checks.that(
        utility.contains("tokio::time::timeout(limit, read)"),
        "the bound is a timeout of the runtime's clock",
    );
    checks.that(
        !modes.contains("conn.discard()") && !modes.contains("business_db.get()"),
        "the composition root of the evaluator takes no pooled connection for a start-up read",
    );
    checks.all_hold();
}

#[test]
fn no_line_this_slice_added_to_its_test_files_is_over_120_characters() {
    let mut checks = Checks::default();
    for (name, text) in [("einc5.rs", include_str!("einc5.rs"))] {
        for (number, line) in text.lines().enumerate() {
            let width = line.chars().count();
            checks.that(
                width <= 120,
                &format!("{name}:{}: {width} characters", number + 1),
            );
        }
    }
    checks.all_hold();
}

// ---------------------------------------------------------------------------
// Database tier: F-1, the bound counts the condition's rows
// ---------------------------------------------------------------------------

/// `n` rows of the fixture's server: `meta` is a SQL expression over `g` (1..=n), the row is started `20 + 60 g`
/// seconds ago (a larger `g` is older), of the type `typ`, closed or open, keyed (`key`, a SQL expression) or not.
async fn rows(w: &World, n: i32, (typ, closed, key): (&str, bool, &str), meta: &str) {
    let sql = format!(
        "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at, ended_at,
                                metadata_json, alert_key)
         SELECT gen_random_uuid(), $1, $2, 'crowd', $3, 'Warning', false, NOW() - make_interval(secs => 20.0 + 60 * g),
                CASE WHEN $4 THEN NOW() END, {meta}, {key}
         FROM generate_series(1, $5::INT) g"
    );
    w.biz
        .execute(
            &sql,
            &[&w.id("cluster_id"), &w.id("server_id"), &typ, &closed, &n],
        )
        .await
        .unwrap();
}

/// The incident the lookup answers for `key` with the bound `cap`.
async fn found(w: &World, key: &str, cap: i64) -> Option<Uuid> {
    w.find(key, LegacyAdoption::Possible, cap)
        .await
        .unwrap()
        .map(|open| open.id)
}

/// An open keyless `MetricAlert` of the fixture's server with `metadata`, started `age_secs` ago.
async fn keyless_with(w: &World, metadata: &str, age_secs: i32) -> Uuid {
    w.biz
        .query_one(
            "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at,
                                    metadata_json)
             VALUES (gen_random_uuid(), $1, $2, 'old', 'MetricAlert', 'Warning', false,
                     NOW() - make_interval(secs => $3), $4) RETURNING id",
            &[
                &w.id("cluster_id"),
                &w.id("server_id"),
                &f64::from(age_secs),
                &metadata,
            ],
        )
        .await
        .unwrap()
        .get(0)
}

fn dim(expr: &str) -> String {
    format!("substr(md5('dim' || {expr}), 1, 16)")
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn on_a_crowded_server_every_condition_is_found_at_the_bounds_500_50_and_7_like_an_oracle_in_rust()
 {
    // The shape the E-INC-4 QA review found a bound that hid 542 of 803 conditions on (F-1): 2 200 open keyless rows
    // hold the id of ONE rule on one server. 1 200 of them are the rule's own over 800 dimensions (16-digit hashes; the
    // older half of the dimensions has two rows), 300 belong to a rule whose id differs in the last digit, 200 are
    // another rule's that only MENTION the id, 100 are not JSON, 700 are ONE group's (they hold the id in `rule_ids`).
    // Around them the rows the lookup must never take: another type, closed, keyed, another cluster. The oracle is a
    // sort in Rust over the table as read back, with the key as the DOMAIN reads it (`legacy_alert_key`, the reading
    // the migration and the lookup are tested against), never the statement under test. For EVERY condition, at three
    // bounds, the lookup answers the condition's oldest row: none lost, none wrong, and the conditions that do not
    // exist are not found.
    let w = world().await;
    let hash = dim("(g % 800)::text");
    let own = format!(r#"'{{"rule_id":"{R1}","dim_hash":"' || {hash} || '","threshold":80}}'"#);
    rows(&w, 1_200, ("MetricAlert", false, "NULL"), &own).await;
    let other_hash = dim("('x' || g)");
    let lookalike =
        format!(r#"'{{"rule_id":"{R1_LOOKALIKE}","dim_hash":"' || {other_hash} || '"}}'"#);
    rows(&w, 300, ("MetricAlert", false, "NULL"), &lookalike).await;
    let mention = format!(
        r#"'{{"rule_id":"{R3}","dim_hash":"default","note":"mentions {R1} ' || g || '"}}'"#
    );
    rows(&w, 200, ("MetricAlert", false, "NULL"), &mention).await;
    rows(
        &w,
        100,
        ("MetricAlert", false, "NULL"),
        &format!("'not json, {R1} #' || g"),
    )
    .await;
    let group = format!(r#"'{{"group_id":"{G1}","rule_ids":["{R1}"],"threshold":1}}'"#);
    rows(&w, 700, ("MetricAlert", false, "NULL"), &group).await;
    // the rows that must never be taken
    rows(&w, 200, ("Connectivity", false, "NULL"), &own).await;
    rows(&w, 100, ("MetricAlert", true, "NULL"), &own).await;
    rows(
        &w,
        100,
        ("MetricAlert", false, &format!("'rule:{R1}:k' || g")),
        &own,
    )
    .await;
    w.biz
        .execute(
            "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at,
                                    metadata_json)
             SELECT gen_random_uuid(), $1, server_id, 'theirs', type, severity, is_global,
                    started_at - interval '1 day', metadata_json
             FROM incidents WHERE title = 'crowd' AND metadata_json LIKE '%dim_hash%'
                  AND type = 'MetricAlert' AND ended_at IS NULL AND alert_key IS NULL",
            &[&w.id("other_cluster_id")],
        )
        .await
        .unwrap();
    w.biz.batch_execute("ANALYZE incidents").await.unwrap();

    // the oracle: the keyless open metric alerts of this server, grouped by the key the domain reads from them
    let table = w
        .biz
        .query(
            "SELECT id, EXTRACT(EPOCH FROM COALESCE(started_at, created_at))::FLOAT8, type, metadata_json FROM incidents
             WHERE cluster_id = $1 AND server_id = $2 AND ended_at IS NULL AND alert_key IS NULL",
            &[&w.id("cluster_id"), &w.id("server_id")],
        )
        .await
        .unwrap();
    let mut truth: BTreeMap<String, (f64, Uuid)> = BTreeMap::new();
    for row in &table {
        let (id, started, kind, meta): (Uuid, f64, String, Option<String>) =
            (row.get(0), row.get(1), row.get(2), row.get(3));
        if let Some(key) = legacy_alert_key(&kind, meta.as_deref()) {
            let entry = truth.entry(key).or_insert((started, id));
            // the oldest row = the smallest start, ties by the smaller id
            if (started, id) < (entry.0, entry.1) {
                *entry = (started, id);
            }
        }
    }
    let conditions = truth.len();
    assert_eq!(
        conditions,
        800 + 300 + 1 + 1,
        "800 dimensions, 300 lookalike, the group, the mention rule"
    );
    let rule_conditions: Vec<&String> = truth
        .keys()
        .filter(|k| k.starts_with(&format!("rule:{R1}:")))
        .collect();
    assert_eq!(rule_conditions.len(), 800);

    // conditions that do not exist, asked for as well
    let nobody = [
        format!("rule:{R1}:default"),
        format!("rule:{R1}:{}", "0123456789abcdef"),
        format!("rule:{R3}:default"),
        format!("group:{}", "55555555-5555-4555-8555-555555555555"),
    ];
    for cap in [500_i64, 50, 7] {
        let (mut found_n, mut lost, mut wrong) = (0, 0, 0);
        for (key, (_, id)) in &truth {
            match found(&w, key, cap).await {
                Some(got) if got == *id => found_n += 1,
                Some(_) => wrong += 1,
                None => lost += 1,
            }
        }
        assert_eq!(
            (found_n, lost, wrong),
            (conditions, 0, 0),
            "bound {cap}: found / lost / wrong survivor over {conditions} conditions"
        );
        for key in &nobody {
            if !truth.contains_key(key) {
                assert_eq!(
                    found(&w, key, cap).await,
                    None,
                    "bound {cap}: {key} does not exist"
                );
            }
        }
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_dimension_that_is_a_prefix_of_hundreds_of_others_is_not_drowned_by_them() {
    // The QA's own spelling of the crowded server: the dimensions are `d0 .. d799`, so `d1` is contained in `d10`..
    // `d19` and `d100`..`d199` (111 dimensions hold its text). The filter matches the QUOTED dimension, so the 111 are
    // not its candidates: every one of the 800 conditions (one row each, `d799` the oldest) is found by its own row at
    // the bounds 500, 50 and 7. An unquoted text match found 803 of 803 at 500 but lost 6 at 50 and 27 at 7 here.
    let w = world().await;
    let meta = format!(r#"'{{"rule_id":"{R1}","dim_hash":"d' || (g - 1) || '","threshold":80}}'"#);
    rows(&w, 800, ("MetricAlert", false, "NULL"), &meta).await;
    let table = w
        .biz
        .query(
            "SELECT id, metadata_json::jsonb ->> 'dim_hash' FROM incidents WHERE title = 'crowd'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(table.len(), 800);
    for cap in [500_i64, 50, 7] {
        let mut missed = Vec::new();
        for row in &table {
            let (id, dim): (Uuid, String) = (row.get(0), row.get(1));
            if found(&w, &format!("rule:{R1}:{dim}"), cap).await != Some(id) {
                missed.push(dim);
            }
        }
        assert!(
            missed.is_empty(),
            "bound {cap}: not found by their own row: {missed:?}"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_dimension_that_json_could_spell_differently_filters_nothing_and_is_still_found() {
    // The text filter reads the raw text of `metadata_json`, so it is only sound for a dimension that JSON spells as it
    // is. A dimension with a quote, a backslash, a character outside printable ASCII (JSON may write it as an escape
    // sequence), or an ILIKE wildcard is either filtered nothing at all (so the exact judge decides) or matches as a
    // superset: none is lost, none makes the statement fail. Ten rows in all and a bound of 20: nothing is cut, so only
    // the filter can lose a row, and none may.
    let w = world().await;
    let raw = [
        (r#"a"b"#, r#"{"rule_id":"R","dim_hash":"a\"b"}"#),
        (r"a\b", r#"{"rule_id":"R","dim_hash":"a\\b"}"#),
        (r"x\", r#"{"rule_id":"R","dim_hash":"x\\"}"#),
        // stored with the JSON escape `é` (the backslash is `\u{5c}`): the raw text never holds the character
        (
            "caf\u{e9}",
            "{\"rule_id\":\"R\",\"dim_hash\":\"caf\u{5c}u00e9\"}",
        ),
        ("a%b", r#"{"rule_id":"R","dim_hash":"a%b"}"#),
        ("a_b", r#"{"rule_id":"R","dim_hash":"a_b"}"#),
        ("disk-b", r#"{"rule_id":"R","dim_hash":"disk-b"}"#),
    ];
    for g in 1..=3 {
        let meta = format!(r#"{{"rule_id":"{R1}","dim_hash":"other{g}"}}"#);
        keyless_with(&w, &meta, 10_000 + g).await;
    }
    for (dim, json) in raw {
        let meta = json.replace('R', R1);
        let id = keyless_with(&w, &meta, 100).await;
        assert_eq!(
            found(&w, &format!("rule:{R1}:{dim}"), 20).await,
            Some(id),
            "the dimension {dim:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Database tier: F-2, the stragglers of an older release, with the real evaluator
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_real_evaluator_opens_a_second_incident_beside_an_old_keyless_one_and_the_script_collapses_them()
 {
    // The QA's straggler shape: the index is built and the evaluator is `Settled`; an older release has left a keyless
    // incident of the condition. The real evaluator (`evaluate`) opens a NEW keyed one beside it (announced once).
    // The owner-run script, run again, used to fail (`duplicate key ...`, rc 3); now it folds the straggler into the
    // KEYED incident: one open incident, the keyed one (same id, same metadata), its counter ADDING the straggler's
    // one notice, the straggler closed with a `Superseded` event; a second run changes nothing.
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), None, 300, None)
        .await;
    old_incident(
        &w,
        "Warning",
        3_600,
        Some(&old_metadata(&rule, Some("default"))),
    )
    .await;
    let mut agent = Feed::start(&w, vec![rule]).await;
    LEGACY_ADOPTION
        .scope(LegacyAdoption::Settled, agent.send_n(3, &[CPU]))
        .await;
    assert_eq!(open_count(&w).await, 2, "the old one and the new keyed one");
    assert_eq!(events_of(&w, "AlertTriggered").await, 1, "announced once");
    // the open keyed incident: (id, repeat_count, severity, metadata_json)
    async fn keyed(w: &World) -> (Uuid, i32, String, String) {
        let row = w
            .biz
            .query_one(
                "SELECT id, repeat_count, severity, metadata_json FROM incidents
                 WHERE alert_key IS NOT NULL AND ended_at IS NULL",
                &[],
            )
            .await
            .unwrap();
        (row.get(0), row.get(1), row.get(2), row.get(3))
    }
    let (id, repeats, severity, metadata) = keyed(&w).await;
    assert_eq!(
        (repeats, severity.as_str()),
        (0, "Warning"),
        "no repeat yet"
    );
    for _ in 0..2 {
        for statement in statements(OWNER_SCRIPT) {
            w.biz.batch_execute(&statement).await.unwrap();
        }
        assert_eq!(
            open_count(&w).await,
            1,
            "one open incident after the script"
        );
        assert_eq!(
            keyed(&w).await,
            (id, 1, severity.clone(), metadata.clone()),
            "the keyed survivor: the same incident and metadata, plus the straggler's one notice"
        );
        assert_eq!(
            events_of(&w, "Superseded").await,
            1,
            "the straggler is closed, once"
        );
    }
    assert_eq!(
        w.count(
            "SELECT count(*) FROM incidents WHERE alert_key IS NOT NULL AND ended_at IS NOT NULL"
        )
        .await,
        1,
        "the straggler is the closed one, under the key it was closed with; nothing was deleted"
    );
}

// ---------------------------------------------------------------------------
// Database tier: N-4, the raise of a Warning incident counted exactly once
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sixty_four_racers_raise_a_warning_incident_exactly_once_whichever_critical_one_wins() {
    // N-4 of the E-INC-4 QA review, the deterministic half: the creator is a WARNING breach (opened before the race, so
    // that no racer's luck decides it; `qa_sixty_four_racers_...` leaves the creator to the lock). 64 racers then
    // breach at once, one in three Critical, the rest Warning, all inside the cooldown: whichever Critical racer takes
    // the lock first RAISES the incident, and nobody else does. A dropped raise leaves a Warning, a doubled one counts
    // twice.
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    fire(&w, &rule, Severity::Warn, 85.0).await;
    let mut tasks = Vec::new();
    for i in 0..64 {
        let (biz, met, bus, rule) = (
            w.biz_pool.clone(),
            w.met_pool.clone(),
            w.bus.clone(),
            rule.clone(),
        );
        let (server, cluster) = (w.id("server_id"), w.id("cluster_id"));
        let severity = if i % 3 == 0 {
            Severity::Crit
        } else {
            Severity::Warn
        };
        tasks.push(tokio::spawn(async move {
            fire_incident(
                &biz, &met, &bus, &rule, server, cluster, severity, 97.0, "default",
            )
            .await;
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    assert_eq!(open_count(&w).await, 1, "one open incident");
    assert_eq!(
        events_of(&w, "SeverityRaised").await,
        1,
        "raised exactly once"
    );
    assert_eq!(events_of(&w, "AlertTriggered").await, 1);
    assert_eq!(
        events_of(&w, "AlertRepeated").await,
        0,
        "no repeat inside the cooldown"
    );
    let (severity, repeats): (String, i32) = {
        let row = w
            .biz
            .query_one("SELECT severity, repeat_count FROM incidents", &[])
            .await
            .unwrap();
        (row.get(0), row.get(1))
    };
    assert_eq!(severity, "Critical", "the incident ends Critical");
    assert_eq!(repeats, 1, "the raise counts as ONE repeat");
    assert_eq!(
        subjects(&w).await.len(),
        4,
        "the opening and the raise, two channels each"
    );
}

// ---------------------------------------------------------------------------
// Database tier: N-1, the start-up read against a server that does not answer
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_start_up_read_against_a_locked_incidents_table_is_unreadable_not_stuck() {
    // The count of open incidents (asked while the one-open index is absent) waits behind an ACCESS EXCLUSIVE lock
    // another connection holds: the server never answers. The read is given up at its limit, the evaluator is told
    // `Possible`. The clock is PAUSED after the set-up (the virtual time jumps while the runtime waits on the socket),
    // so the test waits no real time and asserts no duration; the lock is held until the read has given up.
    let db = TestDb::create().await.expect("business database");
    let _fixture = crate::cluster_fixture::seed(&db).await;
    let reader = crate::connect_postgres(db.url(), "einc5-reader")
        .await
        .unwrap();
    let holder = crate::connect_postgres(db.url(), "einc5-holder")
        .await
        .unwrap();
    holder
        .batch_execute("DROP INDEX idx_incidents_one_open_per_alert")
        .await
        .unwrap();
    assert_eq!(
        crate::adoption_of(read_start_up_indexes(&reader).await),
        LegacyAdoption::Possible,
        "the index is absent: possible (and the read, with no lock, answers)"
    );
    holder
        .batch_execute("BEGIN; LOCK TABLE incidents IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    tokio::time::pause();
    let started = tokio::time::Instant::now();
    let guard = START_UP_READ_LIMIT + Duration::from_secs(5);
    let read = tokio::time::timeout(guard, read_start_up_indexes(&reader))
        .await
        .expect("the read gave up at its limit, before the guard");
    assert_eq!(read, None, "the server did not answer: unreadable");
    assert!(started.elapsed() >= START_UP_READ_LIMIT);
    assert_eq!(adoption_of(read), LegacyAdoption::Possible);
    tokio::time::resume();
    holder.batch_execute("ROLLBACK").await.unwrap();
}
