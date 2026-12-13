//! VEZHA-208 E-INC QA: the wiring of the offline pass (no test of the developer's reaches it) and the hostile database
//! message of the SQLSTATE logging. A child module of the evaluator tests.

use super::*;

/// The text of the function that starts at `signature` and ends at the next top-level item.
fn function_text<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source
        .find(signature)
        .unwrap_or_else(|| panic!("{signature}"));
    let rest = &source[start + signature.len()..];
    let end = ["\nasync fn ", "\nfn ", "\nconst ", "\nstruct ", "\n/// "]
        .iter()
        .filter_map(|next| rest.find(next))
        .min()
        .unwrap_or(rest.len());
    &source[start..start + signature.len() + end]
}

#[test]
fn qa_the_evaluator_starts_the_offline_watch_with_the_documented_grace_and_cadence() {
    // QA finding F-4: nothing tested the wiring. A `run` that never starts the watch, a grace of 0 (the claimed defence
    // against a false offline incident per server after a restart of the whole stack) or another cadence passed every
    // test of the slice. These are source scans, the weakest kind of pin: they only make such a change visible.
    let source = include_str!("../../alert_eval.rs");
    let run = function_text(source, "pub async fn run(");
    assert!(
        run.contains("spawn_offline_watch(business_pool.clone(), nats.clone())"),
        "run must start the offline watch on the BUSINESS pool"
    );
    assert!(
        run.contains("let _offline ="),
        "the handle must be held for the life of the evaluator (an `_` drops it at once and aborts the task)"
    );
    let watch = function_text(source, "fn spawn_offline_watch(");
    assert!(
        watch.contains("OFFLINE_START_DELAY_SECS"),
        "the first pass waits for the start delay"
    );
    assert!(
        watch.contains("interval_at(first, OFFLINE_PASS_INTERVAL)"),
        "the first tick is the delayed one, not the immediate tick of `interval`"
    );
    // E-INC-3 (QF-6, flipped from the E-INC-2 form that read `datetime::now()` here): the loop never reads the
    // process's wall clock. Every pass is made by `offline_tick` at the DATABASE's clock (`database_clock`), given only
    // the age of the evaluator (a monotonic duration), and the one watch of the loop is the one every tick is given
    assert!(
        !watch.contains("datetime::now()") && !watch.contains("unix_now"),
        "the loop reads no process wall clock"
    );
    assert!(
        watch.contains("booted.elapsed()"),
        "the evaluator's age is a monotonic duration"
    );
    assert!(
        watch.contains("offline_tick(&db, &nats, &mut watch,"),
        "every tick is given the one watch of the loop"
    );
    let tick = function_text(source, "async fn offline_tick(");
    assert!(
        tick.contains("database_clock(db)") && tick.contains("offline_tick_at("),
        "the pass is made at the database's clock"
    );
    let at = function_text(source, "async fn offline_tick_at(");
    assert!(
        at.contains("OfflineWatch::started_ago(datetime::unix_secs(now), age_secs)"),
        "the start of the watch is the database's reading minus the age of the evaluator"
    );
    for text in [tick, at] {
        assert!(
            !text.contains("datetime::now()") && !text.contains("unix_now"),
            "the tick reads no process wall clock"
        );
    }
    let clock = function_text(source, "async fn database_clock(");
    // E-INC-8 (701.1): the clock is the adapter's typed read of `now()` (a declared function), no statement text here
    assert!(clock.contains("reads.database_time()") && !clock.contains("SELECT"));
    assert!(source.contains(
        "const OFFLINE_PASS_INTERVAL: std::time::Duration = std::time::Duration::from_secs(15);"
    ));
    assert_eq!(
        vezha_domain::alerting_incident::OFFLINE_START_DELAY_SECS,
        60
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_hostile_database_message_is_one_bounded_line_without_the_detail_or_the_escape() {
    // A trigger that raises an exception whose message is 5000 characters, then a newline, an ANSI escape, a forged log
    // line and a line separator, and whose DETAIL carries a row value: what the log line may carry is the SQLSTATE and
    // at most 160 characters of the PRIMARY message with every control character turned into a space, never the detail.
    let w = world().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), None, 300, None)
        .await;
    w.biz
        .batch_execute(
            "CREATE FUNCTION qa_boom() RETURNS trigger LANGUAGE plpgsql AS $f$
             BEGIN
               RAISE EXCEPTION USING ERRCODE = 'P0001',
                 MESSAGE = repeat('A', 5000) || E'\\n\\u001b[31mFORGED level=ERROR secret=hunter2',
                 DETAIL = 'row value secret-row-value';
             END $f$;
             CREATE TRIGGER qa_boom BEFORE INSERT ON incidents FOR EACH ROW EXECUTE FUNCTION qa_boom();",
        )
        .await
        .unwrap();
    let (log, _guard) = crate::auth_db_outage_tests::capture_warnings();
    fire_incident(
        &w.biz_pool,
        &w.met_pool,
        &w.bus,
        &rule,
        w.id("server_id"),
        w.id("cluster_id"),
        Severity::Warn,
        90.0,
        "default",
    )
    .await;
    let text = log.text();
    assert!(text.contains("sqlstate=P0001"), "{text}");
    assert!(
        !text.contains("secret-row-value"),
        "the detail leaked: {text}"
    );
    assert!(!text.contains('\u{1b}'), "an escape reached the log");
    for line in text.lines() {
        assert!(
            !line.trim_start().starts_with("FORGED"),
            "a forged line: {line}"
        );
    }
    let failure = text
        .lines()
        .find(|l| l.contains("failed to create incident"))
        .expect("the failure line");
    assert!(
        failure.len() < 400,
        "the message is bounded: {} bytes",
        failure.len()
    );
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 0);
}
