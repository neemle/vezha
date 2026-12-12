//! VEZHA-208 E-INC-5, QA attack tests (rulebook 701.4) on the dimension filter of the legacy lookup (F-1), on top of
//! the developer's `einc5.rs`. Same rules as `qa_einc4.rs`: no test waits, none reads a duration, none asserts on a
//! process-global counter. The tests named `qa5_pin_` pin what the statement does TODAY where the review judges it a
//! note (`## VEZHA-208 E-INC-5 QA and TL review` in rust-backend/TESTING.md): a change has to change them on purpose.
//! The rows are written the way the evaluator writes them (`serde_json`), never with a SQL builder, except where a
//! test says it is a hand-written one.

use super::*;
use serde_json::json;
use vezha_domain::alerting_filter::compute_dim_hash;

/// A rule id of its own for every probe, so that one pile never hides another probe's rows.
fn rule_n(n: u32) -> String {
    format!("55555555-5555-4555-8555-{n:012}")
}

/// `n` open keyless rows of `rule` on the fixture's server, older than every other row of the test (`10_000 + g`
/// seconds ago); the dimension of row `g` is the SQL expression `dim` over `g` (an integer).
async fn pile(w: &World, rule: &str, n: i32, dim: &str) {
    let sql = format!(
        "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at, metadata_json)
         SELECT gen_random_uuid(), $1, $2, 'pile', 'MetricAlert', 'Warning', false,
                NOW() - make_interval(secs => 10000.0 + g),
                jsonb_build_object('rule_id', $3::text, 'dim_hash', {dim})::text
         FROM generate_series(1, $4::INT) g"
    );
    w.biz
        .execute(&sql, &[&w.id("cluster_id"), &w.id("server_id"), &rule, &n])
        .await
        .unwrap();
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

/// A row as the evaluator writes it: `serde_json`, compact.
async fn serde_row(w: &World, rule: &str, dim: &serde_json::Value, age: i32) -> Uuid {
    let meta = json!({"rule_id": rule, "dim_hash": dim, "threshold": 80}).to_string();
    row_with(w, &meta, age).await
}

async fn lookup(w: &World, key: &str, cap: i64) -> Option<Uuid> {
    find_open(
        &w.biz,
        (w.id("cluster_id"), w.id("server_id"), key),
        LegacyAdoption::Possible,
        cap,
    )
    .await
    .unwrap_or_else(|()| {
        panic!(
            "the statement failed for the key {:?}",
            key.chars().take(80).collect::<String>()
        )
    })
    .map(|open| open.id)
}

// ---------------------------------------------------------------------------
// Plain tier: what the evaluator can ever put in a key's dimension
// ---------------------------------------------------------------------------

#[test]
fn qa5_the_dimension_of_every_key_the_evaluator_writes_is_default_or_sixteen_lower_case_hex_digits()
{
    // The exempt branches of the dimension filter (a quote, a backslash, a character outside printable ASCII) and its
    // ILIKE wildcards can only matter for a dimension that is neither `default` nor a hash. `compute_dim_hash` is the
    // ONE source of the evaluator's dimensions (`alert_eval.rs` passes nothing else to `rule_alert_key`): this checks
    // the shapes it can produce, so that the review's reading "the hostile-token branches are not reachable from the
    // evaluator's own keys" is a tested fact and not a belief.
    use std::collections::HashMap;
    assert_eq!(compute_dim_hash(&HashMap::new()), "default");
    let mut state = 0x2545_f491_4f6c_dd1d_u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let alphabet: Vec<char> = "ab\"\\%_:.é日\t \u{1}xyz09".chars().collect();
    for _ in 0..3_000 {
        let mut labels = HashMap::new();
        for _ in 0..=(next() % 4) {
            let word = |n: &mut dyn FnMut() -> u64| -> String {
                (0..=(n() % 12))
                    .map(|_| alphabet[(n() % alphabet.len() as u64) as usize])
                    .collect()
            };
            labels.insert(word(&mut next), word(&mut next));
        }
        let hash = compute_dim_hash(&labels);
        assert!(
            hash.len() == 16 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "{labels:?} -> {hash:?}"
        );
    }
    // and the source reads it from nowhere else
    let source = include_str!("../../alert_eval.rs");
    let production = &source[..source.find("#[cfg(test)]").unwrap_or(source.len())];
    assert_eq!(
        production.matches("rule_alert_key(").count(),
        1,
        "one writer of a rule key in the evaluator"
    );
    assert!(
        production.contains("let key = rule_alert_key(rule.id, dim_hash);"),
        "its dimension is the dim_hash the trigger computed"
    );
}

// ---------------------------------------------------------------------------
// Database tier: the hostile dimensions
// ---------------------------------------------------------------------------

const HIDING_PILE: i32 = 520;

/// Tokens the filter DOES apply to: printable ASCII, no quote, no backslash, no ILIKE wildcard, 1..=64 characters, not
/// `default`. A pile of 520 other dimensions of the same rule must not hide them at the bounds 500, 50 and 7.
fn filtered_tokens() -> Vec<String> {
    let mut tokens: Vec<String> = [
        "abc123",
        "0123456789abcdef",
        "a",
        "a.b",
        "a*b",
        "a+b",
        "[a]",
        "[",
        "]",
        "(a)",
        "^a$",
        "a|b",
        "a?b",
        "{1}",
        "a'b",
        "$1",
        "a b",
        " ",
        "a/b",
        "a-b",
        "~",
        "!",
        "#",
        "^",
        "$",
        "(",
        ")",
        "Default",
        "DEFAULT",
        "defaul",
        "default ",
        ".*",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    // the longest dimension the judge accepts
    tokens.push("x".repeat(64));
    tokens
}

/// Tokens the filter leaves alone (the exact judge decides): a quote or a backslash (JSON escapes both), a character
/// outside printable ASCII (JSON may write it as an escape), a control character.
fn exempt_tokens() -> Vec<String> {
    [
        "a\"b",
        "a\\b",
        "\\",
        "\"",
        "a\\\"b",
        "trailing\\",
        "\"quoted\"",
        "\u{e9}",
        "e\u{301}",
        "\u{65e5}\u{672c}\u{8a9e}",
        "\u{1f600}",
        "a\tb",
        "a\nb",
        "a\u{1}b",
        "\u{7f}",
        "tail\n",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa5_every_filtered_dimension_is_found_behind_a_pile_of_other_dimensions_at_the_bounds_500_50_and_7()
 {
    // 33 hostile-looking but filterable tokens (regex, SQL and path metacharacters, spaces, case lookalikes of
    // `default`, the 64-character limit), each its own rule with 520 older rows of other dimensions in front of it, the
    // rows written by serde_json: the oldest row of the token is found at every bound.
    let w = world().await;
    for (n, token) in (1_u32..).zip(filtered_tokens()) {
        let rule = rule_n(n);
        pile(&w, &rule, HIDING_PILE, "'pad' || g").await;
        let oldest = serde_row(&w, &rule, &json!(token), 300).await;
        serde_row(&w, &rule, &json!(token), 200).await;
        serde_row(&w, &rule, &json!(token), 100).await;
        let key = format!("rule:{rule}:{token}");
        for cap in [500_i64, 50, 7] {
            assert_eq!(
                lookup(&w, &key, cap).await,
                Some(oldest),
                "the token {token:?} at the bound {cap}"
            );
        }
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa5_pin_a_dimension_the_filter_leaves_alone_is_hidden_by_a_pile_beyond_the_bound() {
    // PIN (the review's note on F-1): a dimension with a quote, a backslash, a character outside printable ASCII or a
    // control character filters NOTHING, so the old per-RULE bound applies to it: 520 older rows of the rule hide it at
    // 500, and a bound of 600 (the whole pile fits) finds it. The evaluator never asks for such a key (its dimension is
    // `default` or 16 hex digits, `qa5_the_dimension_of_every_key...`), so this is the price of an exemption nothing
    // reaches; if the exemption is ever narrowed, this test changes on purpose.
    let w = world().await;
    for (n, token) in (100_u32..).zip(exempt_tokens()) {
        let rule = rule_n(n);
        pile(&w, &rule, HIDING_PILE, "'pad' || g").await;
        let oldest = serde_row(&w, &rule, &json!(token), 300).await;
        let key = format!("rule:{rule}:{token}");
        assert_eq!(
            lookup(&w, &key, 500).await,
            None,
            "the token {token:?} is hidden by 520 older rows at the bound 500"
        );
        assert_eq!(
            lookup(&w, &key, 600).await,
            Some(oldest),
            "the token {token:?} is found when the whole pile fits"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa5_pin_an_ilike_wildcard_in_the_dimension_widens_the_match_and_a_pile_it_matches_hides_the_row()
 {
    // PIN: `%` and `_` in the token are ILIKE wildcards of the quoted match. They only WIDEN it (nothing is lost
    // because of them: the three-row probe is found), but a pile of other dimensions that the pattern also matches
    // counts against the bound like a pile of the same dimension, so the row is hidden at 500. Not reachable by a key
    // the evaluator writes.
    let w = world().await;
    for (n, (token, pad)) in (200_u32..).zip([
        ("a%b", "'a' || g || 'b'"),
        ("a_b", "'a' || (g % 10) || 'b'"),
        ("%", "'p' || g"),
        ("_", "(g % 10)::text"),
    ]) {
        let rule = rule_n(n);
        // no pile: found (the wildcard only widens)
        let alone = serde_row(&w, &rule, &json!(token), 300).await;
        let key = format!("rule:{rule}:{token}");
        assert_eq!(lookup(&w, &key, 7).await, Some(alone), "{token:?} alone");
        // the pile the pattern matches, older than the row
        pile(&w, &rule, HIDING_PILE, pad).await;
        assert_eq!(
            lookup(&w, &key, 500).await,
            None,
            "{token:?}: hidden behind 520 older rows that the pattern also matches"
        );
        assert_eq!(lookup(&w, &key, 600).await, Some(alone));
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa5_a_dimension_that_is_a_substring_of_another_quoted_dimension_is_not_confused_with_it() {
    // `"a"` is not inside the JSON text `"a\"b"` (a backslash follows the `a`), so 520 rows of the dimension `a"b` do
    // not hide the one row of `a`; the other way round the exempt `a"b` is hidden by 520 rows of `a` (the pin above).
    let w = world().await;
    let rule = rule_n(300);
    pile(&w, &rule, HIDING_PILE, "'a\"b'").await;
    let a = serde_row(&w, &rule, &json!("a"), 300).await;
    for cap in [500_i64, 50, 7] {
        assert_eq!(lookup(&w, &format!("rule:{rule}:a"), cap).await, Some(a));
    }
    let other = rule_n(301);
    pile(&w, &other, HIDING_PILE, "'a'").await;
    let quoted = serde_row(&w, &other, &json!("a\"b"), 300).await;
    assert_eq!(lookup(&w, &format!("rule:{other}:a\"b"), 500).await, None);
    assert_eq!(
        lookup(&w, &format!("rule:{other}:a\"b"), 600).await,
        Some(quoted)
    );
    // and a prefix: `ab` is not in `abc`
    let third = rule_n(302);
    pile(&w, &third, HIDING_PILE, "'abc' || (g % 7)").await;
    let ab = serde_row(&w, &third, &json!("ab"), 300).await;
    assert_eq!(lookup(&w, &format!("rule:{third}:ab"), 7).await, Some(ab));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa5_the_stored_spelling_of_the_json_does_not_decide_the_quoted_match() {
    // The match reads the quoted VALUE, not `"dimension": "x"`: compact, jsonb-style spaces, pretty-printed over lines
    // with tabs, the keys reversed, other fields before and after, a nested object that mentions another dimension.
    // Each form sits behind a pile of 20 older rows of other dimensions and is found at the bound 7.
    let w = world().await;
    let forms = |rule: &str| -> Vec<(&'static str, String)> {
        vec![
            (
                "compact",
                format!(r#"{{"rule_id":"{rule}","dim_hash":"feedfacecafebeef","threshold":80}}"#),
            ),
            (
                "spaced",
                format!(r#"{{"rule_id": "{rule}", "dim_hash": "feedfacecafebeef"}}"#),
            ),
            (
                "pretty",
                format!(
                    "{{\n\t\"rule_id\" :\t\"{rule}\",\n\t\"dim_hash\"\n\t:\n\t\"feedfacecafebeef\"\n}}"
                ),
            ),
            (
                "reversed",
                format!(r#"{{"dim_hash":"feedfacecafebeef","avg_value":91.5,"rule_id":"{rule}"}}"#),
            ),
            (
                "nested-mention",
                format!(
                    r#"{{"labels":{{"x":"0000000000000000"}},"rule_id":"{rule}","dim_hash":"feedfacecafebeef"}}"#
                ),
            ),
        ]
    };
    for (n, name) in (400_u32..).zip(["compact", "spaced", "pretty", "reversed", "nested-mention"])
    {
        let rule = rule_n(n);
        pile(&w, &rule, 20, "'0123456789abcde' || (g % 10)").await;
        let meta = forms(&rule)
            .into_iter()
            .find(|(f, _)| *f == name)
            .map(|(_, m)| m)
            .unwrap();
        let id = row_with(&w, &meta, 300).await;
        assert_eq!(
            lookup(&w, &format!("rule:{rule}:feedfacecafebeef"), 7).await,
            Some(id),
            "the form {name}"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa5_pin_a_dimension_written_by_hand_with_a_json_escape_for_a_plain_character_is_never_found()
 {
    // PIN (the developer's residual b, and sharper than its wording): the filter reads the RAW text, which never holds
    // `abc` when the row was written with the JSON escape for its first letter (backslash, u, 0061), so the row is
    // not a CANDIDATE at all, at any bound, although the exact judge (jsonb decodes the escape) accepts it: the
    // E-INC-4 statement found it, this one does not, and a new, announced incident opens beside it. The same for a
    // `/` written `\/` by a writer that escapes it. The evaluator (serde_json) never writes either, and its
    // dimensions are 16 hex digits, so the pin is for a row another writer left.
    let w = world().await;
    let rule = rule_n(500);
    // the backslash is spelled out (`char::from(92)`) so that no tool in between can read it as the start of an escape
    let bs = char::from(92_u8);
    let meta = format!(r#"{{"rule_id":"{rule}","dim_hash":"{bs}u0061bc"}}"#);
    let id = row_with(&w, &meta, 300).await;
    let decoded: String = w
        .biz
        .query_one(
            "SELECT metadata_json::jsonb ->> 'dim_hash' FROM incidents WHERE id = $1",
            &[&id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        decoded, "abc",
        "the row IS the condition `abc` for the judge"
    );
    let key = format!("rule:{rule}:abc");
    for cap in [500_i64, 50, 7, 1] {
        assert_eq!(
            lookup(&w, &key, cap).await,
            None,
            "bound {cap}: not a candidate"
        );
    }
    // `/` escaped by a writer that escapes it (not serde_json): the same family
    let slash = rule_n(501);
    row_with(
        &w,
        &format!(r#"{{"rule_id":"{slash}","dim_hash":"a{bs}/b"}}"#),
        300,
    )
    .await;
    assert_eq!(lookup(&w, &format!("rule:{slash}:a/b"), 500).await, None);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa5_pin_a_default_condition_is_hidden_by_a_pile_of_other_dimensions_of_its_rule_in_every_spelling_of_default()
 {
    // PIN (the developer's residual a, measured): the bound for `default` is the rule's, not the condition's. 520
    // older rows of other dimensions hide the youngest `default` row at 500; 499 do not (the cut is exactly at the
    // bound). A `default` row is one with no `dim_hash`, `"default"`, null or a non-string.
    let w = world().await;
    for (n, (name, meta)) in (600_u32..).zip([
        ("absent", r#"{"rule_id":"RULE","threshold":80}"#),
        ("literal", r#"{"rule_id":"RULE","dim_hash":"default"}"#),
        ("null", r#"{"rule_id":"RULE","dim_hash":null}"#),
        ("number", r#"{"rule_id":"RULE","dim_hash":5}"#),
        ("array", r#"{"rule_id":"RULE","dim_hash":["a"]}"#),
    ]) {
        let rule = rule_n(n);
        pile(&w, &rule, HIDING_PILE, "'pad' || g").await;
        let id = row_with(&w, &meta.replace("RULE", &rule), 300).await;
        let key = format!("rule:{rule}:default");
        assert_eq!(lookup(&w, &key, 500).await, None, "{name}: hidden at 500");
        assert_eq!(
            lookup(&w, &key, 600).await,
            Some(id),
            "{name}: found at 600"
        );
        // the cut is exact: with 499 of the pile in front it is the 500th candidate
        let rule = rule_n(n + 50);
        pile(&w, &rule, 499, "'pad' || g").await;
        let id = row_with(&w, &meta.replace("RULE", &rule), 300).await;
        assert_eq!(
            lookup(&w, &format!("rule:{rule}:default"), 500).await,
            Some(id),
            "{name}: 499 rows in front, it is the 500th"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa5_a_dimension_longer_than_the_judge_accepts_is_found_by_nothing_and_never_makes_the_statement_fail()
 {
    // 65 characters, 1 KiB and 64 KiB (+) dimensions, in the key and in a stored row: the statement answers `None`
    // (the judge accepts at most 64 characters, the migration does not key such a row either) and does not fail on the
    // size of its own pattern.
    let w = world().await;
    for (n, len) in (700_u32..).zip([65_usize, 1_024, 70_000]) {
        let rule = rule_n(n);
        let token = "z".repeat(len);
        serde_row(&w, &rule, &json!(token), 300).await;
        let key = format!("rule:{rule}:{token}");
        for cap in [500_i64, 7] {
            assert_eq!(lookup(&w, &key, cap).await, None, "{len} characters");
        }
        // a short key asked on a server that holds the long row
        let short = format!("rule:{rule}:abc");
        assert_eq!(lookup(&w, &short, 500).await, None);
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa5_a_pile_of_group_incidents_that_list_a_rule_no_longer_hides_its_default_condition() {
    // E-INC-6 (701.1: this was the QA's PIN of F-QA5-1): the likeliest pile in front of a `default` condition is not
    // "other dimensions of the rule" but the open duplicates of an AND-GROUP that lists the rule in `rule_ids`: they
    // hold the rule's id, they are older, and the filter exempts `default`, so 520 of them filled the cut of 500 and
    // the rule's own incident was not found (a new, announced one opened). The judge never accepts a group row for a
    // rule key, so the candidate set of a rule key now leaves such rows out (a negative filter on the raw text of a
    // group id, measured in the review): the incident is found at 500 and at 7. The same pile never hid a
    // hash-dimension condition of the rule (its quoted dimension is not in a group's metadata).
    let w = world().await;
    let rule = rule_n(800);
    let group = "77777777-7777-4777-8777-000000000001";
    w.biz
        .execute(
            "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at,
                                    metadata_json)
             SELECT gen_random_uuid(), $1, $2, 'group pile', 'MetricAlert', 'Warning', false,
                    NOW() - make_interval(secs => 10000.0 + g),
                    jsonb_build_object('group_id', $3::text, 'rule_ids', jsonb_build_array($4::text))::text
             FROM generate_series(1, $5::INT) g",
            &[
                &w.id("cluster_id"),
                &w.id("server_id"),
                &group,
                &rule,
                &HIDING_PILE,
            ],
        )
        .await
        .unwrap();
    let own_default = row_with(
        &w,
        &json!({"rule_id": rule, "threshold": 80}).to_string(),
        300,
    )
    .await;
    let own_hash = serde_row(&w, &rule, &json!("feedfacecafebeef"), 300).await;
    for cap in [600_i64, 500, 50, 7] {
        assert_eq!(
            lookup(&w, &format!("rule:{rule}:default"), cap).await,
            Some(own_default),
            "the default condition is not hidden behind 520 group incidents (bound {cap})"
        );
    }
    for cap in [500_i64, 7] {
        assert_eq!(
            lookup(&w, &format!("rule:{rule}:feedfacecafebeef"), cap).await,
            Some(own_hash),
            "a hash condition of the same rule is not hidden by the group pile (bound {cap})"
        );
    }
}
