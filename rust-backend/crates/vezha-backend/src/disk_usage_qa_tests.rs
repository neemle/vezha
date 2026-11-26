//! QA of VEZHA-2 S2 (run8-v2-qa): added by the independent reviewer, a child module of
//! `disk_usage_tests`. The S4 half of this file (the new statement against the old one on random
//! data, the pinned differences, the plan on a 1M-row table) was deleted when S4 was withdrawn
//! (run8-v2fix).
//!
//! * S2: the schema fingerprint sees every change of an option that matters, and the line-based
//!   comment stripper is exact for the schema as it is written (no code before a `--`).

use super::*;

// ---------------------------------------------------------------------------
// S2
// ---------------------------------------------------------------------------

/// The stripper cuts a line at its first `--`. That is exact only while no line of the schema carries
/// code before a `--` (a `--` inside a string literal would hide the rest of its line from the
/// fingerprint) and the schema has no `/* */` comment (which the stripper does not know).
#[test]
fn qa_the_schema_has_no_code_before_a_line_comment_and_no_block_comment() {
    for (n, line) in crate::METRICS_SCHEMA_SQL.lines().enumerate() {
        if let Some((code, _)) = line.split_once("--") {
            assert!(
                code.trim().is_empty(),
                "line {n} of METRICS_SCHEMA_SQL has code before `--`: {line:?}"
            );
        }
        assert!(
            !line.contains("/*") && !line.contains("*/"),
            "line {n}: {line:?}"
        );
    }
}

/// The known limit of the stripper, pinned: a `--` inside a literal hides the rest of the line. The
/// test above is what keeps that from mattering for the real schema.
#[test]
fn qa_the_stripper_cuts_inside_a_literal_which_is_why_the_schema_must_have_none() {
    assert_eq!(
        executable_text("SELECT 'a -- b', 1 -- c\nFROM t"),
        "SELECT 'a FROM t"
    );
}

/// Every change of an option or an interval of the schema's policies changes the fingerprint: the
/// real-time flip of the aggregate in particular, spelled the three ways it can be written.
#[test]
fn qa_the_fingerprint_sees_each_policy_and_option_change() {
    let real = fingerprint(&executable_text(crate::METRICS_SCHEMA_SQL));
    assert_eq!(real, SCHEMA_FINGERPRINT);
    let changes: [(&str, &str); 9] = [
        (
            "WITH NO DATA;",
            "WITH NO DATA;\nALTER MATERIALIZED VIEW metric_samples_1m SET (timescaledb.materialized_only = false);",
        ),
        (
            "WITH (timescaledb.continuous)",
            "WITH (timescaledb.continuous, timescaledb.materialized_only=false)",
        ),
        ("WITH NO DATA;", "WITH DATA;"),
        (
            "start_offset      => INTERVAL '12 hours'",
            "start_offset      => INTERVAL '13 hours'",
        ),
        (
            "end_offset        => INTERVAL '1 minute'",
            "end_offset        => INTERVAL '2 minutes'",
        ),
        (
            "schedule_interval => INTERVAL '5 minutes'",
            "schedule_interval => INTERVAL '6 minutes'",
        ),
        (
            "compress_after => INTERVAL '1 day'",
            "compress_after => INTERVAL '2 days'",
        ),
        (
            "drop_after    => INTERVAL '90 days'",
            "drop_after    => INTERVAL '91 days'",
        ),
        (
            "add_compression_policy('metric_samples', INTERVAL '1 day'",
            "add_compression_policy('metric_samples', INTERVAL '2 days'",
        ),
    ];
    for (from, to) in changes {
        assert!(
            crate::METRICS_SCHEMA_SQL.contains(from),
            "`{from}` is not in the schema"
        );
        let changed = crate::METRICS_SCHEMA_SQL.replacen(from, to, 1);
        assert_ne!(
            fingerprint(&executable_text(&changed)),
            real,
            "`{from}` -> `{to}` did not change the fingerprint"
        );
    }
    // and a comment-only change, even one with SQL-looking words in it, does not
    let commented = crate::METRICS_SCHEMA_SQL.replacen(
        "-- Continuous aggregate:",
        "-- ALTER MATERIALIZED VIEW x SET (timescaledb.materialized_only = false); Continuous aggregate:",
        1,
    );
    assert_eq!(fingerprint(&executable_text(&commented)), real);
}
