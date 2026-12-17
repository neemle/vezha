//! VEZHA-2 slices S2, S3 and the withdrawn S4 (see `disk_usage.rs`).
//!
//! * S2: the comment above the continuous aggregate in `METRICS_SCHEMA_SQL` was wrong (it claimed
//!   real-time aggregation); the fix must change no SQL. Pinned by a fingerprint of the schema text
//!   without its comments, computed on the commit before the fix.
//! * S3: the retention that `disk-usage` shows is the retention the schema applies.
//! * S4 (withdrawn, run8-v2fix): the per-server statement over the 1-minute aggregate measured 2 to 5
//!   times slower than the original on a real TimescaleDB; the handler runs the original again, pinned
//!   by a guard on the source of the handler. Its stand-in database tests were deleted with it.

use sha2::{Digest, Sha256};

use super::disk_usage::RAW_RETENTION_DAYS;

// ---------------------------------------------------------------------------
// S2: the schema text
// ---------------------------------------------------------------------------

/// The schema without its `--` comments, whitespace collapsed: what the database is told to do.
fn executable_text(sql: &str) -> String {
    sql.lines()
        .map(|line| line.split("--").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join(" ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn fingerprint(text: &str) -> String {
    Sha256::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Computed from `METRICS_SCHEMA_SQL` of commit ebfd9738 (before the comment fix) with the same
/// function: the fix changed comments only.
const SCHEMA_FINGERPRINT: &str = "4aad6d487f570ae9fddb16be33d19f1520de5585578feeb90529327a790a40a0";

#[test]
fn the_comment_fix_changed_no_sql_of_the_metrics_schema() {
    assert_eq!(
        fingerprint(&executable_text(crate::METRICS_SCHEMA_SQL)),
        SCHEMA_FINGERPRINT,
        "the executable text of METRICS_SCHEMA_SQL changed: a change of the schema is not a comment fix"
    );
}

/// VEZHA-14 round 1: the comment above the composite index names VEZHA-31 as the owner of the end
/// state, and the script holds no `CREATE INDEX CONCURRENTLY` (it runs as one `batch_execute`, where
/// that statement cannot run). A future edit of the index or of its comment has to notice both.
#[test]
fn the_metrics_schema_comment_names_vezha_31_and_no_concurrent_index_is_in_the_script() {
    let sql = crate::METRICS_SCHEMA_SQL;
    assert!(
        !executable_text(sql)
            .to_uppercase()
            .contains("INDEX CONCURRENTLY"),
        "CREATE INDEX CONCURRENTLY cannot run in the one-batch metrics script: use an explicit migrate step or an owner-run runbook (VEZHA-14)"
    );
    let comment_line = sql
        .lines()
        .find(|line| line.trim_start().starts_with("--") && line.contains("VEZHA-31"));
    assert!(
        comment_line.is_some(),
        "the comment above idx_metric_samples_server_metric_time must name VEZHA-31, which decides the end state of the index (VEZHA-14)"
    );
    let index_at = sql
        .find("CREATE INDEX IF NOT EXISTS idx_metric_samples_server_metric_time")
        .expect("the composite index stays until the VEZHA-31 cutover");
    let comment_at = sql.find("VEZHA-31").expect("checked above");
    assert!(
        comment_at < index_at,
        "the VEZHA-31 note belongs above the composite index it is about"
    );
}

/// VEZHA-14 review: the pin above finds "VEZHA-31" anywhere before the index, so the note could move to
/// an unrelated comment higher up and stay green. This one binds the note to the comment block that is
/// DIRECTLY above the composite index (the contiguous `--` lines before the statement) and checks that
/// the section of TESTING.md the block points at exists (a renamed heading leaves a dangling pointer).
#[test]
fn the_vezha_31_note_is_in_the_comment_block_directly_above_the_composite_index() {
    let lines: Vec<&str> = crate::METRICS_SCHEMA_SQL.lines().collect();
    let index_at = lines
        .iter()
        .position(|line| {
            line.trim_start()
                .starts_with("CREATE INDEX IF NOT EXISTS idx_metric_samples_server_metric_time")
        })
        .expect("the composite index stays until the VEZHA-31 cutover");
    let block: Vec<&str> = lines[..index_at]
        .iter()
        .rev()
        .take_while(|line| line.trim_start().starts_with("--"))
        .copied()
        .collect();
    assert!(
        block.iter().any(|line| line.contains("VEZHA-31")),
        "the comment block directly above idx_metric_samples_server_metric_time must name VEZHA-31 (VEZHA-14)"
    );
    let section = "VEZHA-14 index decision and measurement recipe";
    assert!(
        block.iter().any(|line| line.contains(section)),
        "the comment block above the composite index must point at the TESTING.md section {section:?}"
    );
    assert!(
        include_str!("../../../TESTING.md")
            .replace("\r\n", "\n")
            .contains(&format!("\n## {section}\n")),
        "rust-backend/TESTING.md has no section {section:?}: the pointer of the index comment dangles"
    );
}

#[test]
fn the_fingerprint_sees_a_changed_statement_but_not_a_changed_comment() {
    let real = executable_text(crate::METRICS_SCHEMA_SQL);
    let comment_only =
        crate::METRICS_SCHEMA_SQL.replace("-- Continuous aggregate:", "-- Another comment:");
    assert_ne!(comment_only, crate::METRICS_SCHEMA_SQL);
    assert_eq!(
        fingerprint(&executable_text(&comment_only)),
        fingerprint(&real)
    );
    // the planted changes: a real-time aggregate, another interval
    let realtime = crate::METRICS_SCHEMA_SQL.replace(
        "WITH (timescaledb.continuous)",
        "WITH (timescaledb.continuous, timescaledb.materialized_only = false)",
    );
    assert_ne!(realtime, crate::METRICS_SCHEMA_SQL);
    assert_ne!(fingerprint(&executable_text(&realtime)), fingerprint(&real));
    let interval = crate::METRICS_SCHEMA_SQL.replace("INTERVAL '7 days'", "INTERVAL '8 days'");
    assert_ne!(fingerprint(&executable_text(&interval)), fingerprint(&real));
}

#[test]
fn the_comment_above_the_aggregate_says_what_the_aggregate_is() {
    let sql = crate::METRICS_SCHEMA_SQL;
    let comment: String = sql
        .split("CREATE MATERIALIZED VIEW IF NOT EXISTS metric_samples_1m")
        .next()
        .expect("text before the statement")
        .lines()
        .rev()
        .take_while(|line| line.trim_start().starts_with("--"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(comment.contains("MATERIALIZED-ONLY"), "{comment}");
    assert!(
        comment.contains("real-time aggregation) is OFF") || comment.contains("is OFF"),
        "{comment}"
    );
    // the false claim is gone, and nothing of the SQL sets the option
    assert!(!comment.contains("materialized_only = false"), "{comment}");
    assert!(
        !comment.contains("include\n-- the freshest minute"),
        "{comment}"
    );
    assert!(!executable_text(sql).contains("materialized_only"));
}

// ---------------------------------------------------------------------------
// S3: the retention shown
// ---------------------------------------------------------------------------

/// The days of `add_retention_policy('metric_samples', INTERVAL 'N days')` in a schema text.
fn schema_retention_days(sql: &str) -> Option<i64> {
    let (_, rest) = sql.split_once("add_retention_policy('metric_samples', INTERVAL '")?;
    rest.split_once(" days'")?.0.parse().ok()
}

#[test]
fn the_retention_shown_is_the_retention_the_schema_applies() {
    assert_eq!(
        schema_retention_days(crate::METRICS_SCHEMA_SQL),
        Some(RAW_RETENTION_DAYS),
        "disk_usage::RAW_RETENTION_DAYS and the retention policy of METRICS_SCHEMA_SQL must change together"
    );
    assert_eq!(RAW_RETENTION_DAYS, 7);
    // the planted failures: a schema of another retention, or one without the policy
    let thirty = crate::METRICS_SCHEMA_SQL.replace("INTERVAL '7 days'", "INTERVAL '30 days'");
    assert_eq!(schema_retention_days(&thirty), Some(30));
    assert_ne!(schema_retention_days(&thirty), Some(RAW_RETENTION_DAYS));
    assert_eq!(schema_retention_days("SELECT 1"), None);
}

/// Lines of `text` (not a comment line) that mention the variable.
fn code_mentions(text: &str, name: &str) -> Vec<String> {
    text.lines()
        .filter(|line| line.contains(name) && !line.trim_start().starts_with("//"))
        .map(str::to_string)
        .collect()
}

#[test]
fn no_production_code_reads_the_retention_variable() {
    let variable = ["VEZHA_TIMESCALE", "RETENTION_DAYS"].join("_");
    let short = ["TIMESCALE", "RETENTION_DAYS"].join("_");
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut checked = 0;
    for entry in std::fs::read_dir(&src).expect("the source directory") {
        let path = entry.expect("an entry").path();
        let file = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_string();
        // the test files and the environment guard of the snapshot suites name the variable on purpose;
        // `metrics_retention.rs` (VEZHA-31, integration of run8-t31fix with run8-v2fix) is the one
        // library module that names it as the LEGACY fallback of `METRICS_RAW_RETENTION_DAYS`: it is
        // not wired into the service (pinned by the test below the retention-variable test), so no
        // running code reads the variable
        if path.extension().is_none_or(|e| e != "rs")
            || file.ends_with("_tests.rs")
            || file == "characterization.rs"
            || file == "metrics_retention.rs"
        {
            continue;
        }
        checked += 1;
        let text = std::fs::read_to_string(&path).expect("read a source file");
        for name in [&variable, &short] {
            let lines = code_mentions(&text, name);
            assert!(lines.is_empty(), "{file} reads {name}: {lines:?}");
        }
    }
    assert!(checked > 50, "only {checked} files were checked");
    // the planted failure: the old read is found
    let old = format!("    let retention_days: i64 = env::var(\"{variable}\")\n        .ok()");
    assert_eq!(code_mentions(&old, &variable).len(), 1);
    assert!(code_mentions(&format!("// a comment about {variable}"), &variable).is_empty());
}

/// Integration pin (VEZHA-2 x VEZHA-31): the exemption above holds only while the partition
/// retention library is not called from the service, and its default raw retention equals the
/// constant the TimescaleDB schema and the admin disk-usage handler use. Wiring it is a decision:
/// the legacy variable then comes back as a production read, and this test must be revisited.
#[test]
fn the_t31_retention_module_is_not_wired_and_agrees_with_the_storage_health_constant() {
    assert_eq!(
        i64::from(crate::metrics_retention::DEFAULT_RAW_DAYS),
        RAW_RETENTION_DAYS,
        "keep the two equal until the Timescale code is gone"
    );
    let main = crate::source_corpus::MAIN;
    let calls: Vec<&str> = main
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .filter(|line| line.contains("metrics_retention::"))
        .collect();
    assert!(
        calls.is_empty(),
        "main.rs calls the retention library: {calls:?}"
    );
}

// ---------------------------------------------------------------------------
// S4 withdrawn: the handler runs the original per-server statement
// ---------------------------------------------------------------------------

/// The text of `async fn <name>(` up to the next top-level item, from a source file.
fn function_text<'a>(source: &'a str, name: &str) -> Option<&'a str> {
    let start = source.find(&format!("async fn {name}("))?;
    let rest = &source[start..];
    let end = rest[1..]
        .find("\nasync fn ")
        .or_else(|| rest[1..].find("\nfn "))
        .map_or(rest.len(), |e| e + 1);
    Some(&rest[..end])
}

/// The per-server statement of `disk-usage` before VEZHA-2 S4, as the handler wrote it (a Rust string
/// literal with `\` line continuations), byte for byte.
const ORIGINAL_PER_SERVER_STATEMENT: &str = "\"SELECT server_id, \\
                    COUNT(*) AS row_count, \\
                    MIN(recorded_at) AS oldest, \\
                    MAX(recorded_at) AS newest \\
             FROM metric_samples \\
             GROUP BY server_id\"";

/// Measured on a real TimescaleDB 2.32.1 the aggregate-based statement (S4) was 2 to 5 times slower than
/// this one (711 ms to 1.48 s against 147 to 307 ms), so it was withdrawn (see `disk_usage.rs`). The
/// handler must keep the original statement and must not read the aggregate.
#[test]
fn the_disk_usage_handler_runs_the_original_statement_and_not_the_aggregate_one() {
    let main = crate::source_corpus::MAIN;
    let handler = function_text(main, "admin_server_disk_usage").expect("the handler");
    assert!(
        handler.contains(ORIGINAL_PER_SERVER_STATEMENT),
        "the per-server statement of admin_server_disk_usage is not the original one:\n{handler}"
    );
    for word in ["metric_samples_1m", "PER_SERVER_USAGE_SQL", "LATERAL"] {
        assert!(
            !handler.contains(word),
            "admin_server_disk_usage mentions `{word}`: the aggregate-based statement is back"
        );
    }
    // S3 stays: the retention shown is the constant
    assert!(handler.contains("disk_usage::RAW_RETENTION_DAYS"));
}

/// The planted failures of the guard above: the extraction finds a function and only that function,
/// and the S4 statement written the way the withdrawn version had it is rejected.
#[test]
fn the_guard_of_the_disk_usage_statement_catches_the_withdrawn_statement() {
    let source = "async fn a(\n) {\n    x\n}\n\nasync fn admin_server_disk_usage(\n) {\n    one\n}\n\nasync fn b(\n) {\n    two\n}\n";
    let text = function_text(source, "admin_server_disk_usage").expect("found");
    assert!(text.contains("one") && !text.contains("two") && !text.contains("    x"));
    assert!(function_text(source, "missing").is_none());
    // the S4 shape: `.query(disk_usage::PER_SERVER_USAGE_SQL, &[])`, or the statement inline with the aggregate
    let s4_call = "async fn admin_server_disk_usage(\n) {\n    .query(disk_usage::PER_SERVER_USAGE_SQL, &[])\n}\n";
    let t = function_text(s4_call, "admin_server_disk_usage").expect("found");
    assert!(!t.contains(ORIGINAL_PER_SERVER_STATEMENT) && t.contains("PER_SERVER_USAGE_SQL"));
    let s4_inline = format!(
        "async fn admin_server_disk_usage(\n) {{\n    FROM metric_samples_1m a {ORIGINAL_PER_SERVER_STATEMENT}\n}}\n"
    );
    let t = function_text(&s4_inline, "admin_server_disk_usage").expect("found");
    assert!(t.contains("metric_samples_1m"));
    // a changed original (a column dropped) no longer matches the pinned text
    assert!(!"MIN(recorded_at) AS oldest".contains(ORIGINAL_PER_SERVER_STATEMENT));
}

// QA of VEZHA-2 (run8-v2-qa): the reviewer's tests, a child module that uses the helpers above
#[path = "disk_usage_qa_tests.rs"]
mod qa;
