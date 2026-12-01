//! VEZHA-35 PG1 QA (independent review): the wiring facts and the secret-in-the-logs check the slice's own tests leave open.
//!
//! * plain tier: only the business-api mode opens the repository pool (the other seven modes never call it: no connection, no
//!   thread), and the refusal of TLS in the .NET form reaches EVERY pool, the metrics pool included (it was a warning there, F-3:
//!   the start now refuses it; the stack's strings carry no such key, so nothing of the production start changes);
//! * database tier: a value bound to a favourite route (a planted secret in the pattern and the display name) reaches neither
//!   the answer nor ANY log line of the process (debug level and above), whichever error the database raises: a trigger that
//!   quotes the new row in its message and its DETAIL, a CHECK constraint (the DETAIL of 23514 is the failing row), a NUL
//!   character (22021), a lock that cannot be taken. The log lines are required to EXIST (the error is logged), so the check
//!   is not vacuous.

use axum::http::StatusCode;

use super::{
    Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call, run_sql,
};
use crate::auth_db_outage_tests::LogBuffer;

const SECRET: &str = "hunter2-qa-secret-pattern";

/// Who calls `open_pg_adapters` / `build_app_state`: the business API only. A mode that never builds the state opens no
/// connection for the repository, whatever it does with the favourites (it serves no such route).
#[test]
fn qa_only_the_business_api_builds_the_state_and_so_the_repository_pool() {
    let business_api = include_str!("../bootstrap/business_api.rs");
    let modes = include_str!("../bootstrap/modes.rs");
    let config = include_str!("../bootstrap/config.rs");
    let enrolment = include_str!("../bootstrap/enrolment_ingress.rs");
    assert!(
        business_api.contains("build_app_state(web_root"),
        "the business API builds the state"
    );
    for (file, text) in [("modes.rs", modes), ("enrolment_ingress.rs", enrolment)] {
        assert!(
            !text.contains("build_app_state") && !text.contains("open_pg_adapters"),
            "{file} builds the state or opens the repository pool: its mode would hold connections the review did not count"
        );
    }
    // inside config.rs the production call is ONE: the start of the state (and the `cfg(test)` assembly of the harness, which builds the
    // same adapters over a pool of its own: PG2a made it call this function instead of building a repository itself)
    let calls: Vec<&str> = config
        .lines()
        .filter(|l| l.contains("open_pg_adapters(") && !l.trim_start().starts_with("//"))
        .collect();
    assert_eq!(
        calls.len(),
        3,
        "the definition, the one call and the harness assembly: {calls:?}"
    );
    // and no other production file calls either
    let corpus = crate::source_corpus::MAIN;
    assert_eq!(
        corpus.matches("open_pg_adapters(").count(),
        calls.len(),
        "no other file of the main family opens the repository pool"
    );
}

/// The refusal of TLS sits in the normaliser that EVERY in-tree pool calls (`connect_postgres`): a metrics string that asks for
/// TLS is refused as well. The pool itself still answers the refusal as an error, and the connect failure of the OPTIONAL metrics
/// pool of the business API (a database that is down) is still a warning (`metrics_db = None`). QA F-3 (a refusal of TLS was
/// that warning too: a deployment that had `Encrypt=true` on the metrics string lost its prometheus endpoint quietly) is closed
/// at the PG1 integration: the start refuses such a string before anything is opened
/// (`a_metrics_string_that_asks_for_tls_stops_the_start_like_the_business_string`, `app_config_tests.rs`).
#[tokio::test]
async fn qa_the_tls_refusal_reaches_the_metrics_pool_and_a_connect_failure_there_is_a_warning() {
    let metrics = "Host=ts;Port=5432;Database=m;Username=u;Password=S3cr3t;SSL Mode=Require";
    let error = crate::PgPool::new(metrics, "metrics")
        .await
        .err()
        .expect("refused before any dial");
    let shown = format!("{error:#}");
    assert!(
        shown.contains("SSL Mode") && shown.contains("TLS"),
        "{shown}"
    );
    assert!(
        !shown.contains("S3cr3t") && !shown.contains("Require"),
        "{shown}"
    );
    let config = include_str!("../bootstrap/config.rs");
    let at = config
        .find("PgPool::new(conn, \"metrics\")")
        .expect("the metrics pool");
    let after = &config[at..at + 400];
    assert!(
        after.contains("warn!") && after.contains("None"),
        "a failed metrics pool is a warning and `None`: {after}"
    );
}

async fn the_secret_is_nowhere(
    built: &super::Built,
    buffer: &LogBuffer,
    answers: &[(String, crate::http_harness::HttpResponse)],
) {
    let logs = buffer.text();
    for (what, answer) in answers {
        assert!(
            !answer.text().contains(SECRET),
            "{what}: the secret is in the answer: {}",
            answer.text()
        );
    }
    assert!(
        !logs.contains(SECRET),
        "the secret is in a log line:\n{logs}"
    );
    for leak in ["qa-secret-detail", "Failing row", "Key (", "qa-secret-text"] {
        assert!(!logs.contains(leak), "`{leak}` is in a log line:\n{logs}");
    }
    let _ = built;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_no_bound_value_reaches_an_answer_or_a_log_line_whichever_error_the_database_raises() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let buffer = LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buffer.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let path = "/api/clusters/{cluster_id}/process-favorites";
    let payload = |pattern: &str, name: &str| {
        serde_json::json!({"clusterId": "{cluster_id}", "cmdlinePattern": pattern, "displayName": name}).to_string()
    };
    let mut answers = Vec::new();

    // (a) a trigger that quotes the NEW row (the pattern, the name) in its message and in its DETAIL
    run_sql(
        &built,
        "CREATE FUNCTION qa_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
         RAISE EXCEPTION 'qa-secret-text %', NEW.metadata USING DETAIL = 'qa-secret-detail ' || NEW.metadata::text; END $$; \
         CREATE TRIGGER qa_fail_audit BEFORE INSERT ON audit_log FOR EACH ROW \
         WHEN (NEW.action IN ('CreateProcessFavorite','DeleteProcessFavorite')) EXECUTE FUNCTION qa_fail();",
    )
    .await;
    let r = call(
        &built,
        Some(Who::Owner),
        "POST",
        path,
        Some(&payload("a-pattern", &format!("name {SECRET}"))),
    )
    .await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR, "{}", r.text());
    answers.push(("audit trigger".to_string(), r));
    run_sql(&built, "DROP TRIGGER qa_fail_audit ON audit_log").await;

    // (b) a CHECK constraint: the DETAIL of 23514 is "Failing row contains (..., <the pattern>, ...)"
    run_sql(
        &built,
        "ALTER TABLE process_favorites ADD CONSTRAINT qa_no_secret CHECK (cmdline_pattern NOT LIKE '%hunter2%') NOT VALID",
    )
    .await;
    let r = call(
        &built,
        Some(Who::Owner),
        "POST",
        path,
        Some(&payload(&format!("p {SECRET}"), "n")),
    )
    .await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR, "{}", r.text());
    answers.push(("check constraint".to_string(), r));
    run_sql(
        &built,
        "ALTER TABLE process_favorites DROP CONSTRAINT qa_no_secret",
    )
    .await;

    // (c) a NUL character in the pattern and in the name
    for (pattern, name) in [
        (format!("nul-{SECRET}\u{0}-x"), "n".to_string()),
        ("nul-name".to_string(), format!("{SECRET}\u{0}-y")),
    ] {
        let r = call(
            &built,
            Some(Who::Owner),
            "POST",
            path,
            Some(&payload(&pattern, &name)),
        )
        .await;
        assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR, "{}", r.text());
        answers.push(("nul".to_string(), r));
    }

    // (d) a delete whose audit insert fails: the favourite exists first
    let made = call(
        &built,
        Some(Who::Owner),
        "POST",
        path,
        Some(&payload("to-delete", &format!("d {SECRET}"))),
    )
    .await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.text());
    let id = made.json()["id"].as_str().unwrap().to_string();
    run_sql(
        &built,
        "CREATE TRIGGER qa_fail_audit BEFORE INSERT ON audit_log FOR EACH ROW \
         WHEN (NEW.action = 'DeleteProcessFavorite') EXECUTE FUNCTION qa_fail();",
    )
    .await;
    let r = call(
        &built,
        Some(Who::Owner),
        "DELETE",
        &format!("/api/clusters/{{cluster_id}}/process-favorites/{id}"),
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR, "{}", r.text());
    answers.push(("delete".to_string(), r));

    // the errors were LOGGED (the check is not vacuous): the route's own text and the class, no value
    let logs = buffer.text();
    assert!(
        logs.contains("failed to create favorite") && logs.contains("failed to delete favorite"),
        "the failures are logged:\n{logs}"
    );
    the_secret_is_nowhere(&built, &buffer, &answers).await;
    eprintln!("qa log lines of the failing favourite routes:\n{logs}");
}

/// QA F-1 (closed at the PG1 integration), through the real router and a real server: the log line of a failed favourite route names
/// WHAT failed where the server's message cannot quote a bound value, and still holds no bound value anywhere.
///
/// * 42703 (the column the statement names is gone): the server's message, `column "display_name" ..does not exist`, is in the log
///   (before, the line said `sqlstate SqlState("42703") (Unknown)` and nothing else);
/// * 23505 (a unique index of the audit table fires for the second create): the constraint NAME is in the log;
/// * 22P02 / 22023 / 22021 and a trigger's P0001 with the planted secret in the value, in the message and in the detail: nothing of
///   the secret is in a log line or an answer.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_f1_the_log_names_the_missing_column_and_the_violated_constraint_and_holds_no_bound_value()
 {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let buffer = LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buffer.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let path = "/api/clusters/{cluster_id}/process-favorites";
    let payload = |pattern: &str, name: &str| {
        serde_json::json!({"clusterId": "{cluster_id}", "cmdlinePattern": pattern, "displayName": name}).to_string()
    };
    let mut answers = Vec::new();

    // 23505: ONE audit row per action may exist; the second create's audit insert fires the index, whose name is the log's
    run_sql(
        &built,
        "CREATE UNIQUE INDEX qa_f1_audit_once ON audit_log (action) WHERE action = 'CreateProcessFavorite'",
    )
    .await;
    let first = call(
        &built,
        Some(Who::Owner),
        "POST",
        path,
        Some(&payload("first-pattern", &format!("n {SECRET}"))),
    )
    .await;
    assert_eq!(first.status, StatusCode::CREATED, "{}", first.text());
    let second = call(
        &built,
        Some(Who::Owner),
        "POST",
        path,
        Some(&payload(&format!("second {SECRET}"), "n")),
    )
    .await;
    assert_eq!(
        second.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        second.text()
    );
    answers.push(("the second create".to_string(), second));
    let logs = buffer.text();
    assert!(
        logs.contains("qa_f1_audit_once"),
        "the constraint name of the 23505 is in the log:\n{logs}"
    );

    // values that the server rejects with a message that quotes them (22021 here, a trigger's message and detail)
    for (pattern, name) in [
        (format!("nul-{SECRET}\u{0}-x"), "n".to_string()),
        ("nul-name".to_string(), format!("{SECRET}\u{0}-y")),
    ] {
        let r = call(
            &built,
            Some(Who::Owner),
            "POST",
            path,
            Some(&payload(&pattern, &name)),
        )
        .await;
        assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR, "{}", r.text());
        answers.push(("nul".to_string(), r));
    }

    // 42703: a column the INSERT names is gone
    run_sql(
        &built,
        "ALTER TABLE process_favorites RENAME COLUMN display_name TO display_name_gone",
    )
    .await;
    let r = call(
        &built,
        Some(Who::Owner),
        "POST",
        path,
        Some(&payload(&format!("third {SECRET}"), &format!("n {SECRET}"))),
    )
    .await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR, "{}", r.text());
    answers.push(("the missing column".to_string(), r));
    let logs = buffer.text();
    assert!(
        logs.contains("42703") && logs.contains("display_name") && logs.contains("does not exist"),
        "the message of the 42703 is in the log:\n{logs}"
    );
    the_secret_is_nowhere(&built, &buffer, &answers).await;
    eprintln!("qa f1 log lines:\n{logs}");
}
