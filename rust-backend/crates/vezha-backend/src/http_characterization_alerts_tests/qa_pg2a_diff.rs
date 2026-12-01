//! VEZHA-35 PG2a QA: the old-against-new differential of the three favourites routes (P8 of the PG1 QA, which the PG2a slice did not repeat).
//!
//! The test prints a TRANSCRIPT, one line per input: the answer (status, `Retry-After`, the error code and text, the body with every id and
//! time scrubbed), the state of the favourites and of the audit rows after the request (counts and the newest audit row), and the log lines
//! of the backend and the adapter at every level, scrubbed the same way. It uses nothing of the repository's ports, only the router and
//! the database, so the SAME file compiles and runs on the tree of `d9c7eb10` (before PG2a) and on the tree under review; the two
//! transcripts are compared with `diff`. Every difference must be in the slice's list (a lock timeout or a serialization failure is a 503
//! instead of a 500, which no input here provokes; the `warn` instead of the `error` for the same two failures).
//!
//! `QA_DIFF_OUT` names the file the transcript is written to (it is printed too).

use std::fmt::Write as _;

use axum::http::StatusCode;
use uuid::Uuid;

use super::{
    Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call, run_sql,
    scalar, world_id,
};
use crate::auth_db_outage_tests::LogBuffer;

/// Every UUID and every RFC 3339 time replaced, so two runs on two databases print the same.
pub(super) fn scrub(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 36 <= bytes.len() && is_uuid(&bytes[i..i + 36]) {
            out.extend_from_slice(b"<uuid>");
            i += 36;
        } else if i + 19 <= bytes.len() && is_time(&bytes[i..i + 19]) {
            out.extend_from_slice(b"<time>");
            i += 19;
            while i < bytes.len() && matches!(bytes[i], b'0'..=b'9' | b'.' | b'Z' | b'+' | b':') {
                i += 1;
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn is_uuid(b: &[u8]) -> bool {
    b.iter().enumerate().all(|(n, c)| match n {
        8 | 13 | 18 | 23 => *c == b'-',
        _ => c.is_ascii_hexdigit(),
    })
}

fn is_time(b: &[u8]) -> bool {
    let digit = |n: usize| b[n].is_ascii_digit();
    digit(0)
        && digit(1)
        && digit(2)
        && digit(3)
        && b[4] == b'-'
        && digit(5)
        && digit(6)
        && b[7] == b'-'
        && digit(8)
        && digit(9)
        && (b[10] == b'T' || b[10] == b' ')
        && digit(11)
        && digit(12)
        && b[13] == b':'
        && digit(14)
        && digit(15)
        && b[16] == b':'
        && digit(17)
        && digit(18)
}

/// The favourites rows, the audit rows of the favourites and the newest of those.
pub(super) async fn state(built: &Built) -> String {
    scalar(
        built,
        "SELECT (SELECT count(*) FROM process_favorites)::text || ' favourites, ' || \
         (SELECT count(*) FROM audit_log WHERE resource_type = 'ProcessFavorite')::text || ' audit, newest ' || \
         coalesce((SELECT action || ' ' || actor_type || ' ' || resource_type || ' ' || coalesce(metadata::text, '-') || ' ' || (ip IS NOT NULL)::text \
                   FROM audit_log WHERE resource_type = 'ProcessFavorite' ORDER BY created_at DESC, id DESC LIMIT 1), '-')",
    )
    .await
}

pub(super) struct Transcript {
    pub(super) text: String,
}

/// What a request answers and what the backend and the adapter log while it runs (every level), the log lines scrubbed and sorted.
pub(super) async fn capture(
    request: impl std::future::Future<Output = crate::http_harness::HttpResponse>,
) -> (crate::http_harness::HttpResponse, Vec<String>) {
    let buffer = LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buffer.clone())
        .with_ansi(false)
        .without_time()
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let response = {
        let _guard = tracing::subscriber::set_default(subscriber);
        request.await
    };
    let mut logs: Vec<String> = buffer
        .text()
        .lines()
        .filter(|line| line.contains("vezha_backend") || line.contains("vezha_adapter"))
        .map(scrub)
        .collect();
    logs.sort();
    (response, logs)
}

impl Transcript {
    pub(super) async fn record(
        &mut self,
        built: &Built,
        label: &str,
        response: &crate::http_harness::HttpResponse,
        logs: Vec<String>,
    ) {
        let status: StatusCode = response.status;
        let _ = writeln!(
            self.text,
            "{label} | {status} | retry-after={} | content-type={} | body={}",
            response.header("retry-after").unwrap_or("-"),
            response.header("content-type").unwrap_or("-"),
            scrub(&response.text())
        );
        let _ = writeln!(self.text, "    state: {}", scrub(&state(built).await));
        for line in logs {
            let _ = writeln!(self.text, "    log: {line}");
        }
    }

    async fn run(
        &mut self,
        built: &Built,
        label: &str,
        who: Option<Who>,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) {
        let (response, logs) = capture(call(built, who, method, path, body)).await;
        self.record(built, label, &response, logs).await;
    }
}

async fn cluster(built: &Built, owner: &str, full: bool) -> String {
    let id = Uuid::new_v4().to_string();
    let sql = if full {
        format!(
            "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds, metric_window_config_json, \
             selected_charts_json, enabled_collectors_json) VALUES ('{id}', '{owner}', 'qa full', 600, '{{}}', '[\"cpu\"]', '[\"cpu\"]')"
        )
    } else {
        format!(
            "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{id}', '{owner}', 'qa bare', 90)"
        )
    };
    run_sql(built, &sql).await;
    id
}

const WHOS: [(&str, Option<Who>); 10] = [
    ("anonymous", None),
    ("user", Some(Who::User)),
    ("admin", Some(Who::Admin)),
    ("blocked", Some(Who::Blocked)),
    ("deleted", Some(Who::Deleted)),
    ("owner", Some(Who::Owner)),
    ("clusteradmin", Some(Who::ClusterAdmin)),
    ("manager", Some(Who::Manager)),
    ("viewer", Some(Who::Viewer)),
    ("outsider", Some(Who::Outsider)),
];

fn body(pattern: &str) -> String {
    format!(r#"{{"clusterId":"x","cmdlinePattern":"{pattern}","displayName":"qa diff"}}"#)
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_favourites_routes_answer_the_same_before_and_after_the_clusters_port() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let outsider = world_id(&built, "outsider_user_id");
    let owner = world_id(&built, "owner_user_id");
    let fixture_cluster = world_id(&built, "cluster_id");
    let favorite = world_id(&built, "favorite_id");
    let viewer_favorite = world_id(&built, "viewer_favorite_id");
    let foreign_favorite = world_id(&built, "foreign_favorite_id");

    let bare = cluster(&built, &outsider, false).await;
    let full = cluster(&built, &outsider, true).await;
    let gone = cluster(&built, &outsider, false).await;
    let nobody = "00000000-0000-4000-8000-00000000dead";
    let mut t = Transcript {
        text: String::new(),
    };

    // 1. the fixture cluster, every kind of caller, list and create
    let path = format!("/api/clusters/{fixture_cluster}/process-favorites");
    for (name, who) in WHOS {
        t.run(
            &built,
            &format!("list fixture as {name}"),
            who,
            "GET",
            &path,
            None,
        )
        .await;
    }
    for (name, who) in WHOS {
        let b = body(&format!("qa create {name}"));
        t.run(
            &built,
            &format!("create fixture as {name}"),
            who,
            "POST",
            &path,
            Some(&b),
        )
        .await;
    }
    for name in ["owner", "manager"] {
        let who = WHOS.iter().find(|(n, _)| *n == name).unwrap().1;
        t.run(
            &built,
            &format!("create duplicate of the stored pattern as {name}"),
            who,
            "POST",
            &path,
            Some(&body("nginx: master")),
        )
        .await;
    }
    let again = body("qa create owner");
    t.run(
        &built,
        "create the same pattern twice (owner)",
        Some(Who::Owner),
        "POST",
        &path,
        Some(&again),
    )
    .await;

    // 2. a cluster nobody has, the nil id, a path that is no uuid
    for (name, who) in [
        ("anonymous", None),
        ("admin", Some(Who::Admin)),
        ("outsider", Some(Who::Outsider)),
        ("viewer", Some(Who::Viewer)),
    ] {
        let p = format!("/api/clusters/{nobody}/process-favorites");
        t.run(
            &built,
            &format!("list unknown as {name}"),
            who,
            "GET",
            &p,
            None,
        )
        .await;
        t.run(
            &built,
            &format!("create unknown as {name}"),
            who,
            "POST",
            &p,
            Some(&body("qa unknown")),
        )
        .await;
    }
    let nil = format!("/api/clusters/{}/process-favorites", Uuid::nil());
    t.run(
        &built,
        "list nil as admin",
        Some(Who::Admin),
        "GET",
        &nil,
        None,
    )
    .await;
    t.run(
        &built,
        "create nil as admin",
        Some(Who::Admin),
        "POST",
        &nil,
        Some(&body("qa nil")),
    )
    .await;
    t.run(
        &built,
        "list not-a-uuid as admin",
        Some(Who::Admin),
        "GET",
        "/api/clusters/not-a-uuid/process-favorites",
        None,
    )
    .await;
    t.run(
        &built,
        "create not-a-uuid as admin",
        Some(Who::Admin),
        "POST",
        "/api/clusters/not-a-uuid/process-favorites",
        Some(&body("qa bad")),
    )
    .await;

    // 3. clusters of another maker: every optional column empty, and filled
    for (shape, id) in [("bare", &bare), ("full", &full)] {
        let p = format!("/api/clusters/{id}/process-favorites");
        for (name, who) in [
            ("anonymous", None),
            ("owner-of-another", Some(Who::Owner)),
            ("admin", Some(Who::Admin)),
            ("maker", Some(Who::Outsider)),
        ] {
            t.run(
                &built,
                &format!("list {shape} as {name}"),
                who,
                "GET",
                &p,
                None,
            )
            .await;
            let b = body(&format!("qa {shape} {name}"));
            t.run(
                &built,
                &format!("create {shape} as {name}"),
                who,
                "POST",
                &p,
                Some(&b),
            )
            .await;
        }
    }

    // 4. a deleted cluster takes its favourites with it
    let p = format!("/api/clusters/{gone}/process-favorites");
    t.run(
        &built,
        "create in the cluster about to be deleted",
        Some(Who::Outsider),
        "POST",
        &p,
        Some(&body("qa soon gone")),
    )
    .await;
    run_sql(&built, &format!("DELETE FROM clusters WHERE id = '{gone}'")).await;
    for (name, who) in [
        ("admin", Some(Who::Admin)),
        ("maker", Some(Who::Outsider)),
        ("owner", Some(Who::Owner)),
    ] {
        t.run(
            &built,
            &format!("list deleted as {name}"),
            who,
            "GET",
            &p,
            None,
        )
        .await;
        t.run(
            &built,
            &format!("create deleted as {name}"),
            who,
            "POST",
            &p,
            Some(&body("qa deleted")),
        )
        .await;
    }

    // 5. a change of maker
    run_sql(
        &built,
        &format!("UPDATE clusters SET owner_id = '{outsider}' WHERE id = '{fixture_cluster}'"),
    )
    .await;
    for (name, who) in [("former", Some(Who::Owner)), ("new", Some(Who::Outsider))] {
        t.run(
            &built,
            &format!("list after the hand-over as {name}"),
            who,
            "GET",
            &path,
            None,
        )
        .await;
        t.run(
            &built,
            &format!("create after the hand-over as {name}"),
            who,
            "POST",
            &path,
            Some(&body(&format!("qa handover {name}"))),
        )
        .await;
    }
    run_sql(
        &built,
        &format!("UPDATE clusters SET owner_id = '{owner}' WHERE id = '{fixture_cluster}'"),
    )
    .await;
    t.run(
        &built,
        "list after the hand-back as owner",
        Some(Who::Owner),
        "GET",
        &path,
        None,
    )
    .await;

    // 6. deletes
    let del = |id: &str| format!("{path}/{id}");
    t.run(
        &built,
        "delete own as owner",
        Some(Who::Owner),
        "DELETE",
        &del(&favorite),
        None,
    )
    .await;
    t.run(
        &built,
        "delete own again as owner",
        Some(Who::Owner),
        "DELETE",
        &del(&favorite),
        None,
    )
    .await;
    t.run(
        &built,
        "delete the viewer's as owner",
        Some(Who::Owner),
        "DELETE",
        &del(&viewer_favorite),
        None,
    )
    .await;
    t.run(
        &built,
        "delete a foreign cluster's favourite under this cluster as admin",
        Some(Who::Admin),
        "DELETE",
        &del(&foreign_favorite),
        None,
    )
    .await;
    t.run(
        &built,
        "delete a favourite nobody has",
        Some(Who::Admin),
        "DELETE",
        &del(nobody),
        None,
    )
    .await;
    t.run(
        &built,
        "delete anonymous",
        None,
        "DELETE",
        &del(&favorite),
        None,
    )
    .await;
    t.run(
        &built,
        "delete not-a-uuid",
        Some(Who::Admin),
        "DELETE",
        &del("not-a-uuid"),
        None,
    )
    .await;
    let b = body("qa to delete as viewer");
    let made = call(&built, Some(Who::Owner), "POST", &path, Some(&b)).await;
    let made_id = made.json()["id"].as_str().unwrap_or_default().to_string();
    t.run(
        &built,
        "delete the owner's as viewer",
        Some(Who::Viewer),
        "DELETE",
        &del(&made_id),
        None,
    )
    .await;
    t.run(
        &built,
        "delete the owner's as manager",
        Some(Who::Manager),
        "DELETE",
        &del(&made_id),
        None,
    )
    .await;

    // 7. odd bodies
    let long = "x".repeat(5000);
    for (label, b) in [
        ("malformed json", "{".to_string()),
        (
            "missing display name",
            r#"{"clusterId":"x","cmdlinePattern":"qa missing"}"#.to_string(),
        ),
        ("empty pattern", body("")),
        ("5000 characters", body(&long)),
        (
            "a NUL character",
            r#"{"clusterId":"x","cmdlinePattern":"qa\u0000nul","displayName":"qa"}"#.to_string(),
        ),
        ("unicode", body("qa \u{1F600} \u{00e9}")),
    ] {
        t.run(
            &built,
            &format!("create {label}"),
            Some(Who::Owner),
            "POST",
            &path,
            Some(&b),
        )
        .await;
    }

    if let Ok(file) = std::env::var("QA_DIFF_OUT") {
        std::fs::write(&file, &t.text).expect("write the transcript");
    }
    println!("{}", t.text);
    let lines = t.text.lines().filter(|l| !l.starts_with("    ")).count();
    assert!(lines >= 60, "the transcript has {lines} inputs");
}
