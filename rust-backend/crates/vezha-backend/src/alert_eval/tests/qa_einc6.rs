//! VEZHA-208 E-INC-6, QA attack tests (rulebook 701.4) on the exclusion of the legacy candidate set (F-QA5-1) and on the
//! one start-up read (N-1), on top of the developer's `einc6.rs`. Same rules as `qa_einc5.rs`: no test waits, none reads
//! a duration, none asserts on a process-global counter. The tests named `qa6_pin_` pin what the statement does TODAY
//! where the review judges it a note (`## VEZHA-208 E-INC-6 QA` in rust-backend/TESTING.md): a change has to change
//! them on purpose.

use super::*;
use crate::{START_UP_READ_LIMIT, adoption_of, check_start_up_indexes};
use serde_json::json;

/// A group id with hex LETTERS (the upper-case spelling differs from the lower-case one).
const GROUP: &str = "7a7a7a7a-7a7a-4a7a-8a7a-00000000000a";

fn rule_n(n: u32) -> String {
    format!("88888888-8888-4888-8888-{n:012}")
}

/// One open keyless row with `metadata` (verbatim), started `age` seconds ago.
async fn row_with(w: &World, metadata: &str, age: i32) -> Uuid {
    w.biz
        .query_one(
            "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at,
                                    metadata_json)
             VALUES (gen_random_uuid(), $1, $2, 'row', 'MetricAlert', 'Warning', false,
                     NOW() - make_interval(secs => $3), $4) RETURNING id",
            &[
                &w.id("cluster_id"),
                &w.id("server_id"),
                &f64::from(age),
                &metadata,
            ],
        )
        .await
        .unwrap()
        .get(0)
}

/// `n` older open rows of the group `GROUP` that list `rule`, written the way the evaluator writes a group incident
/// (`serde_json`, compact), `10_000 + g` seconds old.
async fn group_pile(w: &World, rule: &str, n: i32) {
    w.biz
        .execute(
            "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at,
                                    metadata_json)
             SELECT gen_random_uuid(), $1, $2, 'group pile', 'MetricAlert', 'Warning', false,
                    NOW() - make_interval(secs => 10000.0 + g),
                    '{\"group_id\":\"' || $3::text || '\",\"rule_ids\":[\"' || $4::text
                        || '\"],\"metric_keys\":[\"cpu\"]}'
             FROM generate_series(1, $5::INT) g",
            &[
                &w.id("cluster_id"),
                &w.id("server_id"),
                &GROUP,
                &rule,
                &n,
            ],
        )
        .await
        .unwrap();
}

async fn lookup(w: &World, key: &str, cap: i64) -> Option<Uuid> {
    find_open(
        &w.biz,
        (w.id("cluster_id"), w.id("server_id"), key),
        LegacyAdoption::Possible,
        cap,
    )
    .await
    .unwrap_or_else(|()| panic!("the statement failed for the key {key:?}"))
    .map(|open| open.id)
}

// ---------------------------------------------------------------------------
// Plain tier
// ---------------------------------------------------------------------------

/// Every place in `text` where `"group_id"` (with its quotes) is followed, after optional JSON whitespace, by a colon.
fn quoted_group_id_keys(text: &str) -> usize {
    let needle = "\"group_id\"";
    let mut found = 0;
    let mut from = 0;
    while let Some(at) = text[from..].find(needle) {
        let after = from + at + needle.len();
        let rest = text[after..].trim_start_matches([' ', '\t', '\r', '\n']);
        if rest.starts_with(':') {
            found += 1;
        }
        from = after;
    }
    found
}

#[test]
fn qa6_the_metadata_a_rule_incident_is_written_with_has_five_scalar_keys_and_never_a_group_id() {
    // The soundness of the exclusion (F-QA5-1) rests on this: a rule's metadata is a flat object of exactly these keys
    // with scalar values, so the text `"group_id": "<uuid>"` can only be the key of a GROUP's metadata. A new field
    // (a label map, a nested object) would make a rule incident that holds such text invisible to a rule key's
    // candidate set: this test has to change with it, on purpose.
    let rule = rule_with(">", Some(80), Some(95));
    let text = IncidentMetadata::text(&rule, Severity::Warn, 91.5, "0123456789abcdef");
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    let object = value.as_object().expect("an object");
    let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "avg_value",
            "dim_hash",
            "metric_key",
            "rule_id",
            "threshold"
        ],
        "the keys of a rule incident's metadata"
    );
    assert!(
        object
            .values()
            .all(|v| v.is_string() || v.is_number() || v.is_boolean()),
        "every value is a scalar: nothing is nested: {text}"
    );
    // and the keys a GROUP's metadata has: the one that carries the group id at the top level
    let group = serde_json::to_value(GroupIncidentMetadata {
        group_id: GROUP.to_string(),
        rule_ids: vec![rule_n(1)],
        metric_keys: vec!["cpu".to_string()],
    })
    .unwrap();
    let mut keys: Vec<&str> = group
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(keys, ["group_id", "metric_keys", "rule_ids"]);
}

#[test]
fn qa6_no_metric_key_or_dimension_can_make_serde_json_write_a_quoted_group_id_key() {
    // A rule's own name is not in its metadata, but its metric key (user-set text) is. Whatever it holds, the quotes
    // inside a JSON string are escaped, so `"group_id"` followed by a colon can never be written by a value.
    let hostile = [
        format!("x\"group_id\": \"{GROUP}\""),
        format!("\"group_id\":\"{GROUP}\""),
        "x\"group_id".to_string(),
        format!("\\\"group_id\\\": \\\"{GROUP}\\\""),
        format!("\\\\\"group_id\":\"{GROUP}\""),
        format!("a\"group_id\"\n:\t\"{GROUP}\""),
        "group_id".to_string(),
    ];
    for metric_key in hostile {
        let mut rule = rule_with(">", Some(80), Some(95));
        rule.metric_key = metric_key.clone();
        let text = IncidentMetadata::text(&rule, Severity::Crit, 1.0, "default");
        assert_eq!(
            quoted_group_id_keys(&text),
            0,
            "a metric key {metric_key:?} wrote a quoted group_id key: {text}"
        );
    }
    assert_eq!(
        quoted_group_id_keys(&format!("{{\"group_id\":\"{GROUP}\"}}")),
        1,
        "the scanner sees the key of a group"
    );
}

#[test]
fn qa6_the_flag_the_evaluator_gets_from_every_start_up_read() {
    // (the trial index is there, the one-open index is absent or invalid, open incidents)
    assert_eq!(adoption_of(None), LegacyAdoption::Possible, "unreadable");
    assert_eq!(
        adoption_of(Some((true, false, 0))),
        LegacyAdoption::Settled,
        "the index is built"
    );
    assert_eq!(
        adoption_of(Some((false, false, 0))),
        LegacyAdoption::Settled,
        "the trial index is another matter"
    );
    for open in [0_i64, 1, 2_000, 2_001, 1_000_000] {
        assert_eq!(
            adoption_of(Some((true, true, open))),
            LegacyAdoption::Possible,
            "the index is absent ({open} open)"
        );
    }
}

// ---------------------------------------------------------------------------
// Database tier
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa6_a_rule_with_more_own_rows_than_the_bound_behind_a_group_pile_finds_its_oldest() {
    // 700 older open rows of a group that lists the rule, then 650 OWN open keyless rows of the rule (the same
    // condition, a legacy duplicate pile): the cut takes the 500 OLDEST candidates, the group rows are not candidates
    // for a rule key, so the oldest own row is found at 500, at 50 and at 7 (the E-INC-5 statement found nothing: its
    // cut was the 500 group rows).
    let w = world().await;
    let rule = rule_n(1);
    group_pile(&w, &rule, 700).await;
    w.biz
        .execute(
            "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at,
                                    metadata_json)
             SELECT ('e6000000-0000-4000-8000-' || lpad(g::text, 12, '0'))::uuid, $1, $2, 'own', 'MetricAlert',
                    'Warning', false, NOW() - make_interval(secs => 5000.0 - g), $3
             FROM generate_series(1, 650) g",
            &[
                &w.id("cluster_id"),
                &w.id("server_id"),
                &json!({"rule_id": rule, "dim_hash": "default", "threshold": 80}).to_string(),
            ],
        )
        .await
        .unwrap();
    let oldest_own = Uuid::parse_str("e6000000-0000-4000-8000-000000000001").unwrap();
    for cap in [650_i64, 500, 50, 7, 1] {
        assert_eq!(
            lookup(&w, &format!("rule:{rule}:default"), cap).await,
            Some(oldest_own),
            "the oldest own row of the rule is found at the bound {cap}"
        );
    }
    let oldest_group: Uuid = w
        .biz
        .query_one(
            "SELECT id FROM incidents WHERE title = 'group pile' ORDER BY started_at, id LIMIT 1",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    for cap in [500_i64, 7] {
        assert_eq!(
            lookup(&w, &format!("group:{GROUP}"), cap).await,
            Some(oldest_group),
            "the group key still finds the oldest row of the group (bound {cap})"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa6_a_metric_key_that_spells_the_pair_cannot_hide_the_rules_own_incident() {
    // The attack of the review: a rule whose user-set text carries `"group_id": "<uuid>"`. The metadata is written by
    // `serde_json` as the evaluator writes it (the quotes of a value are escaped), so the text match does not see a
    // quoted pair and the rule's own incident stays a candidate, found behind a pile at every bound.
    let w = world().await;
    let hostile = [
        format!("x\"group_id\": \"{GROUP}\""),
        format!("\"group_id\":\"{GROUP}\""),
        format!("a\"group_id\"\n:\t\"{GROUP}\""),
        "x\"group_id".to_string(),
        format!("\\\"group_id\\\": \\\"{GROUP}\\\""),
    ];
    for (i, metric_key) in hostile.iter().enumerate() {
        let rule = rule_n(100 + i as u32);
        group_pile(&w, &rule, 520).await;
        let own = row_with(
            &w,
            &json!({"rule_id": rule, "metric_key": metric_key, "avg_value": 1.5, "threshold": 80,
                    "dim_hash": "default"})
            .to_string(),
            300,
        )
        .await;
        for cap in [500_i64, 50, 7] {
            assert_eq!(
                lookup(&w, &format!("rule:{rule}:default"), cap).await,
                Some(own),
                "metric key {metric_key:?}, bound {cap}"
            );
        }
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa6_a_rule_row_with_a_group_id_key_in_another_case_is_a_candidate_as_the_judge_takes_it() {
    // F-QA6-1, FLIPPED by E-INC-7 (it was `qa6_pin_a_rule_row_with_a_group_id_key_in_another_case_is_not_a_candidate`):
    // the exclusion matches the key name case-SENSITIVELY, so the key `GROUP_ID` (a key JSON does not equate with
    // `group_id`; the judge takes a row that has only that one) no longer hides a rule row from a rule key's candidates.
    // Unreachable from the writers (`serde_json` writes the key in lower case), pinned the other way now.
    let w = world().await;
    let rule = rule_n(200);
    for (i, key) in ["GROUP_ID", "Group_Id", "group_ID"].iter().enumerate() {
        let r = rule_n(210 + i as u32);
        let own = row_with(
            &w,
            &format!(r#"{{"rule_id":"{r}","{key}":"{GROUP}","dim_hash":"default"}}"#),
            300,
        )
        .await;
        for cap in [500_i64, 7] {
            assert_eq!(
                lookup(&w, &format!("rule:{r}:default"), cap).await,
                Some(own),
                "the judge takes the row with the key {key}, so it is a candidate (bound {cap})"
            );
        }
        // behind a pile of real group rows too (a pile of 520 rows with the key in lower case)
        let pile_rule = rule_n(230 + i as u32);
        group_pile(&w, &pile_rule, 520).await;
        let behind = row_with(
            &w,
            &format!(r#"{{"rule_id":"{pile_rule}","{key}":"{GROUP}","dim_hash":"default"}}"#),
            300,
        )
        .await;
        for cap in [500_i64, 50, 7] {
            assert_eq!(
                lookup(&w, &format!("rule:{pile_rule}:default"), cap).await,
                Some(behind),
                "behind a pile, key {key}, bound {cap}"
            );
        }
    }
    // the same row with the key in LOWER case is refused by the judge (a group's), and a plain one is found
    let lower = rule_n(220);
    row_with(
        &w,
        &format!(r#"{{"rule_id":"{lower}","group_id":"{GROUP}","dim_hash":"default"}}"#),
        300,
    )
    .await;
    assert_eq!(
        lookup(&w, &format!("rule:{lower}:default"), 500).await,
        None
    );
    let plain = row_with(
        &w,
        &json!({"rule_id": rule, "dim_hash": "default"}).to_string(),
        300,
    )
    .await;
    assert_eq!(
        lookup(&w, &format!("rule:{rule}:default"), 500).await,
        Some(plain)
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa6_a_group_id_with_the_shape_of_a_uuid_that_is_not_one_leaves_the_row_a_candidate() {
    // The exclusion takes a row out of a rule key's candidates only when its `group_id` is a UUID, the pattern the judge
    // refuses. A string of 36 characters with dashes where a uuid has them, or of 36 characters of any kind, is not one:
    // the judge takes the row, so it has to stay a candidate behind a pile at every bound. (A mutation that loosened the
    // pattern to "36 characters between the quotes" passed every test of the E-INC-6 developer.)
    let w = world().await;
    let spellings = [
        "7a7a7a7a-7a7a-4a7a-8a7a-00000000000g",
        "zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz",
        "7a7a7a7a7-a7a-4a7a-8a7a-00000000000a",
        "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        "7a7a7a7a-7a7a-4a7a-8a7a-0000000000 0",
    ];
    for (i, group_id) in spellings.iter().enumerate() {
        assert_eq!(group_id.chars().count(), 36, "{group_id}");
        let rule = rule_n(300 + i as u32);
        group_pile(&w, &rule, 520).await;
        let own = row_with(
            &w,
            &json!({"rule_id": rule, "group_id": group_id, "dim_hash": "default"}).to_string(),
            300,
        )
        .await;
        for cap in [500_i64, 50, 7] {
            assert_eq!(
                lookup(&w, &format!("rule:{rule}:default"), cap).await,
                Some(own),
                "a group id {group_id:?} that is no uuid keeps the row a candidate (bound {cap})"
            );
        }
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa6_the_exclusion_is_not_limited_to_the_default_dimension() {
    // A pile of rows that hold the rule id, a HASH dimension and a quoted uuid group id (the judge refuses every one of
    // them for a rule key) must not hide the rule's own incident of that dimension either: the exclusion is not behind a
    // `default` test. (No writer makes such a row; the plant that limited the exclusion to `default` passed every test of
    // the E-INC-6 developer.)
    let w = world().await;
    let rule = rule_n(400);
    let dim = "0123456789abcdef";
    w.biz
        .execute(
            "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at,
                                    metadata_json)
             SELECT gen_random_uuid(), $1, $2, 'hybrid pile', 'MetricAlert', 'Warning', false,
                    NOW() - make_interval(secs => 10000.0 + g),
                    '{\"rule_id\":\"' || $3::text || '\",\"group_id\":\"' || $4::text
                        || '\",\"dim_hash\":\"' || $5::text || '\"}'
             FROM generate_series(1, 520) g",
            &[
                &w.id("cluster_id"),
                &w.id("server_id"),
                &rule,
                &GROUP,
                &dim,
            ],
        )
        .await
        .unwrap();
    let own = row_with(
        &w,
        &json!({"rule_id": rule, "dim_hash": dim, "threshold": 80}).to_string(),
        300,
    )
    .await;
    for cap in [500_i64, 50, 7] {
        assert_eq!(
            lookup(&w, &format!("rule:{rule}:{dim}"), cap).await,
            Some(own),
            "the hash condition is found behind 520 refused rows (bound {cap})"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa6_a_start_up_read_whose_connection_is_gone_reads_possible_and_the_check_ends() {
    // N-1, the ERROR path of the one read (the timeout path is the developer's): the connection of the schema step is
    // killed by the server before the read; the read fails, the check hands back `None` (and reports nothing), the
    // evaluator's flag from it is `Possible`. A database with the index built would otherwise read `Settled`.
    let db = TestDb::create().await.expect("business database");
    let _fixture = crate::cluster_fixture::seed(&db).await;
    let reader = crate::connect_postgres(db.url(), "qa6-reader")
        .await
        .unwrap();
    let killer = crate::connect_postgres(db.url(), "qa6-killer")
        .await
        .unwrap();
    assert_eq!(
        adoption_of(check_start_up_indexes(&reader).await),
        LegacyAdoption::Settled,
        "the index is built: settled while the connection lives"
    );
    let pid: i32 = reader
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .unwrap()
        .get(0);
    killer
        .query_one("SELECT pg_terminate_backend($1)", &[&pid])
        .await
        .unwrap();
    // (the backend leaves when it handles the signal: ask the server until it has gone, with no timer)
    for _ in 0..1_000_000 {
        let alive: i64 = killer
            .query_one(
                "SELECT count(*) FROM pg_stat_activity WHERE pid = $1",
                &[&pid],
            )
            .await
            .unwrap()
            .get(0);
        if alive == 0 {
            break;
        }
        tokio::task::yield_now().await;
    }
    let read = check_start_up_indexes(&reader).await;
    assert_eq!(read, None, "the read failed: unreadable");
    assert_eq!(adoption_of(read), LegacyAdoption::Possible);
    // (the bound is the named limit: a read that fails costs no time against it)
    assert_eq!(START_UP_READ_LIMIT.as_secs(), 10);
}
