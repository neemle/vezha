//! VEZHA-29 S-RAW-13: the differential of the AUDIT pipeline, recorded on the tree BEFORE its SQL moved behind the `AuditLog` and
//! `AuditRetention` ports (`abe1e8dc`: `http/audit.rs` and `audit_retention.rs` still holding their 7 statements on a
//! `tokio_postgres::Client`) and committed as `sraw13_audit_xdiff_matrix.txt`. The tree that moves the statements runs the SAME file
//! against that transcript, so a line that changes is a line the move owns (TESTING.md `## VEZHA-29 S-RAW-13` lists every one: none was
//! expected). The file uses nothing of the audit module's own functions: only the HTTP stack, the websocket of the terminal, the fake
//! agent, the worker's cycle (`audit_retention::run_cycle` / `run_cycle_reporting`, reached through the SHIM below, the one place the
//! two trees differ) and probe connections.
//!
//! What it covers, per situation of the database:
//!
//! * the ROWS the audit table holds after every call of every route that writes through `write_audit_log` / `write_audit_log_on_pool` /
//!   `audit_server_write` (the join and the reconnect OTP, the service, container, prune and log routes, the integrity and forensic
//!   writes, a terminal session with a typed line), for seven callers: the row's cluster, actor, action, resource, metadata and
//!   address, scrubbed of the ids nobody named and the instants;
//! * the ANSWER of every call (status and body) next to the rows: a lost audit row must not change what the caller is told;
//! * the audit READ (`GET /clusters/{id}/audit`) for seven callers and ten queries (pages, the window with both ends inclusive, a bad
//!   date, an empty window), with the rows of the actors the join knows and does not know, an MCP token's rows (the name as the actor,
//!   an unfinished call shown as unknown) and a row with no metadata;
//! * the RETENTION worker (`run_cycle`) over a table of ordinary and `Mcp` rows of many ages: what is left, how long the worker waits
//!   next (a failed, a capped and a clean run wait differently), dry run, the first-run report, a locked row, a table that cannot be
//!   read.
//!
//! Situations: healthy; every insert fails (a planted trigger); the audit table missing; the `ip` and the `metadata` columns missing.
//! `QA_SRAW13_OUT=<file>` names the transcript to write instead of comparing.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::time::Duration;

use super::*;
use crate::audit_retention::{RunLimits, Settings};

// SHIM: the ONLY lines of this file that differ between the tree before the move and the tree after it. The worker's cycle took the
// connection string of the database and now takes the store port the composition root builds from it; the shim says how the file reaches
// the cycle on this tree.
async fn cycle_reporting(
    url: &str,
    settings: Settings,
    limits: &RunLimits,
    first: bool,
) -> (Duration, bool) {
    crate::audit_retention_test_support::run_cycle_reporting(url, settings, limits, first).await
}

async fn cycle(url: &str, settings: Settings, limits: &RunLimits, first: bool) -> Duration {
    crate::audit_retention_test_support::run_cycle(url, settings, limits, first).await
}

const MATRIX_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/src/http_characterization_streaming_tests/sraw13_audit_xdiff_matrix.txt"
);

struct Situation {
    label: &'static str,
    /// SQL the probe runs after the rows are seeded.
    set: &'static str,
    /// What the audit table is called while the situation lasts.
    table: &'static str,
}

const SITUATIONS: &[Situation] = &[
    Situation {
        label: "healthy",
        set: "",
        table: "audit_log",
    },
    Situation {
        label: "every-insert-fails",
        set: "CREATE FUNCTION sraw13_fail() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN RAISE EXCEPTION 'planted audit failure'; END $f$; \
              CREATE TRIGGER sraw13_fail BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION sraw13_fail();",
        table: "audit_log",
    },
    Situation {
        label: "audit-table-missing",
        set: "ALTER TABLE audit_log RENAME TO qa_audit_gone",
        table: "qa_audit_gone",
    },
    Situation {
        label: "audit-ip-column-missing",
        set: "ALTER TABLE audit_log RENAME COLUMN ip TO qa_ip",
        table: "audit_log",
    },
    Situation {
        label: "audit-metadata-column-missing",
        set: "ALTER TABLE audit_log RENAME COLUMN metadata TO qa_meta",
        table: "audit_log",
    },
];

/// The callers of every route: nobody, then the roles of the fixture.
const CALLERS: &[Option<Who>] = &[
    None,
    Some(Who::Owner),
    Some(Who::ClusterAdmin),
    Some(Who::Manager),
    Some(Who::Viewer),
    Some(Who::Admin),
    Some(Who::Outsider),
];

fn caller_label(who: Option<Who>) -> &'static str {
    who.map_or("anonymous", Who::short)
}

/// `(name, method, path, body)`: the routes that write an audit row (or must not).
const WRITE_ROUTES: &[(&str, &str, &str, Option<&str>)] = &[
    (
        "join-otp",
        "POST",
        "/api/clusters/{cluster_id}/servers/generate-otp",
        None,
    ),
    (
        "reconnect-otp",
        "POST",
        "/api/clusters/{cluster_id}/servers/{server_id}/reconnect-otp",
        None,
    ),
    ("service-restart", "POST", SERVICE_RESTART, None),
    ("container-restart", "POST", CONTAINER_RESTART, None),
    ("container-logs", "GET", CONTAINER_LOGS, None),
    ("images-prune", "POST", PRUNE, None),
    (
        "integrity-watch-create",
        "POST",
        "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches",
        Some(WATCH_JSON),
    ),
    (
        "forensic-start",
        "POST",
        "/api/clusters/{cluster_id}/servers/{server_id}/web-stats/forensic-report",
        Some(r#"{"days":14}"#),
    ),
];

const AUDIT_PATH: &str = "/api/clusters/{cluster_id}/audit";

/// The queries of the read; `{from}`, `{to}` and `{edge}` are filled from the seeded rows.
const QUERIES: &[&str] = &[
    "",
    "?page=2&pageSize=3",
    "?pageSize=1000",
    "?page=0&pageSize=0",
    "?page=99",
    "?from={from}&to={to}",
    "?from={edge}&to={edge}",
    "?from=garbage",
    "?to=2000-01-01T00:00:00Z",
    "?pageSize=2&from={from}",
];

/// The rows the read is exercised on (cluster A, B and C get theirs from the fixture too).
const SEED_ROWS: &str = "\
INSERT INTO audit_log (id, cluster_id, actor_type, actor_id, action, resource_type, resource_id, metadata, ip, created_at) VALUES \
 (gen_random_uuid(), '{cluster_id}', 'User', '{owner_user_id}', 'SrawEdge', 'Server', '{server_id}', '{\"k\":\"edge\"}', '10.1.1.1', now() - interval '35 minutes'), \
 (gen_random_uuid(), '{cluster_id}', 'User', '{admin_user_id}', 'SrawPlain', 'Cluster', '{cluster_id}', NULL, NULL, now() - interval '10 minutes'), \
 (gen_random_uuid(), '{cluster_id}', 'User', gen_random_uuid(), 'SrawGhostActor', 'Server', NULL, '{\"a\":[1,2,{\"b\":null}]}', '::1', now() - interval '20 minutes'), \
 (gen_random_uuid(), '{cluster_id}', 'User', '{deleted_user_id}', 'SrawDeletedActor', 'Server', '{server_id}', '{}', '10.1.1.2', now() - interval '50 minutes'), \
 (gen_random_uuid(), '{cluster_id}', 'McpToken', '{owner_user_id}', 'McpCall', 'McpToken', gen_random_uuid(), '{\"status\":\"started\",\"tokenName\":\"ci bot\",\"tool\":\"read_file\"}', '10.2.2.2', now() - interval '2 hours'), \
 (gen_random_uuid(), '{cluster_id}', 'McpToken', '{owner_user_id}', 'McpCall', 'McpToken', gen_random_uuid(), '{\"status\":\"started\"}', NULL, now() - interval '5 seconds'), \
 (gen_random_uuid(), '{cluster_id}', 'McpToken', '{owner_user_id}', 'McpCall', 'McpToken', gen_random_uuid(), '{\"status\":\"ok\",\"tokenName\":\"\"}', NULL, now() - interval '3 hours'), \
 (gen_random_uuid(), '{cluster_id}', 'User', '{owner_user_id}', 'SrawNumbers', 'Cluster', NULL, '{\"n\":\"\\u00e9 \\\"quoted\\\"\",\"big\":12345678901234567890,\"f\":1.50,\"t\":true}', NULL, now() - interval '25 minutes'), \
 (gen_random_uuid(), '{other_cluster_id}', 'User', '{other_owner_user_id}', 'SrawOther', 'Cluster', NULL, NULL, NULL, now() - interval '15 minutes')";

fn situation_probe_url(built: &Built) -> String {
    built
        .app
        .db
        .as_ref()
        .expect("a database app")
        .url()
        .to_string()
}

async fn probe(built: &Built) -> tokio_postgres::Client {
    connect_postgres(&situation_probe_url(built), "sraw13-xdiff-probe")
        .await
        .expect("connect the probe")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw13_the_audit_pipeline_answers_and_stores_the_same_before_and_after_its_statements_moved_behind_the_ports()
 {
    let mut out = String::new();
    let mut requests = 0usize;
    for situation in SITUATIONS {
        let (lines, n) = http_situation(situation).await;
        out.push_str(&lines);
        requests += n;
    }
    for situation in RETENTION_SITUATIONS {
        let (lines, n) = retention_situation(situation).await;
        out.push_str(&lines);
        requests += n;
    }
    let out = scrub(&out);
    eprintln!(
        "qa sraw13 xdiff: {requests} cells, {} lines",
        out.lines().count()
    );
    if let Ok(path) = std::env::var("QA_SRAW13_OUT") {
        std::fs::write(&path, &out).expect("write the transcript");
        return;
    }
    // The committed transcript is the one of the code BEFORE S-RAW-13: a line that differs is a line this slice owns.
    let recorded = std::fs::read_to_string(MATRIX_FILE).expect("the committed transcript");
    let (recorded, now): (Vec<_>, Vec<_>) = (recorded.lines().collect(), out.lines().collect());
    let different: Vec<_> = recorded
        .iter()
        .zip(now.iter())
        .filter(|(a, b)| a != b)
        .take(12)
        .collect();
    assert!(
        different.is_empty() && recorded.len() == now.len(),
        "the transcript differs from the committed one ({} lines recorded, {} now); first differences (recorded, now): {different:#?}",
        recorded.len(),
        now.len()
    );
}

/// What nothing about a run decides: an id nobody named is `<uuid>`, an instant is `<ts>`, a join code is `<otp>`.
fn scrub(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        if i + 36 <= chars.len() && looks_like_uuid(&chars[i..i + 36]) {
            out.push_str("<uuid>");
            i += 36;
            continue;
        }
        if let Some(len) = timestamp_len(&chars[i..]) {
            out.push_str("<ts>");
            i += len;
            continue;
        }
        // the address the harness gives a request (`next_client_ip`: `10.a.b.c` of a counter of the process, so a run beside other
        // tests numbers it differently and the counter's high octets move with the number of tests that ran before); the rows still
        // say WHETHER an address was recorded. The three planted addresses of the seed rows are not the counter's and stay as written.
        if let Some(end) =
            harness_ip_len(&chars[i..]).filter(|_| i == 0 || !chars[i - 1].is_ascii_digit())
        {
            out.push_str("<ip>");
            i += end;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// The length of a `10.a.b.c` address at the start of `rest` that is not one of the planted ones (`10.1.1.1`, `10.1.1.2`, `10.2.2.2`).
fn harness_ip_len(rest: &[char]) -> Option<usize> {
    const PLANTED: [&str; 3] = ["10.1.1.1", "10.1.1.2", "10.2.2.2"];
    if !rest.starts_with(&['1', '0', '.']) {
        return None;
    }
    let mut end = 3;
    for part in 0..3 {
        let from = end;
        while end < rest.len() && rest[end].is_ascii_digit() {
            end += 1;
        }
        if end == from {
            return None;
        }
        if part < 2 {
            if rest.get(end) != Some(&'.') {
                return None;
            }
            end += 1;
        }
    }
    let text: String = rest[..end].iter().collect();
    // an address that goes on (`10.1.1.12`, `10.1.1.1.5`) is not a planted one
    (!PLANTED.contains(&text.as_str())).then_some(end)
}

fn looks_like_uuid(window: &[char]) -> bool {
    window.iter().enumerate().all(|(n, c)| match n {
        8 | 13 | 18 | 23 => *c == '-',
        _ => c.is_ascii_hexdigit(),
    })
}

/// `2026-12-13T10:20:30.123456Z`, `2026-12-13 10:20:30.12+00`, `2026-12-13T10:20:30+00:00`: the length of the instant at the start of
/// `rest`, if there is one.
fn timestamp_len(rest: &[char]) -> Option<usize> {
    let digits = |from: usize, n: usize| {
        rest.len() >= from + n && rest[from..from + n].iter().all(char::is_ascii_digit)
    };
    if !(digits(0, 4)
        && rest.get(4) == Some(&'-')
        && digits(5, 2)
        && rest.get(7) == Some(&'-')
        && digits(8, 2)
        && matches!(rest.get(10), Some('T' | ' '))
        && digits(11, 2)
        && rest.get(13) == Some(&':')
        && digits(14, 2)
        && rest.get(16) == Some(&':')
        && digits(17, 2))
    {
        return None;
    }
    let mut at = 19;
    if rest.get(at) == Some(&'.') {
        at += 1;
        while rest.get(at).is_some_and(char::is_ascii_digit) {
            at += 1;
        }
    }
    match rest.get(at) {
        Some('Z') => at += 1,
        Some('+' | '-') if digits(at + 1, 2) => {
            at += 3;
            if rest.get(at) == Some(&':') && digits(at + 1, 2) {
                at += 3;
            }
        }
        _ => {}
    }
    Some(at)
}

/// The id of a row or user named by the fixture's label, else the text as it is (the scrub makes the rest `<uuid>`).
fn name_ids(built: &Built, text: &str) -> String {
    let mut shown = text.to_string();
    if let Some(fixture) = built.fixture.as_ref() {
        for (id, label) in fixture.name_pairs() {
            shown = shown.replace(&id, &format!("<{label}>"));
        }
    }
    shown
}

/// The body of an answer, shortened and with the join codes removed.
fn answer(built: &Built, response: &crate::http_harness::HttpResponse) -> String {
    let mut value = serde_json::from_slice::<serde_json::Value>(&response.body)
        .unwrap_or_else(|_| serde_json::Value::String(response.text()));
    hide_codes(&mut value);
    let shown = name_ids(built, &value.to_string());
    format!("{} {}", response.status.as_u16(), clip(&shown, 900))
}

fn clip(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((at, _)) => format!("{}..", &text[..at]),
        None => text.to_string(),
    }
}

fn hide_codes(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, child) in map.iter_mut() {
                if key == "otp" {
                    *child = serde_json::Value::String("<otp>".into());
                } else {
                    hide_codes(child);
                }
            }
        }
        serde_json::Value::Array(items) => items.iter_mut().for_each(hide_codes),
        _ => {}
    }
}

/// The rows of the audit table that are new since the last look, one line each. A table that cannot be read says so (the code of the
/// database's refusal), which is also a fact of the situation.
async fn new_rows(
    built: &Built,
    client: &tokio_postgres::Client,
    table: &str,
    seen: &mut HashSet<String>,
) -> Vec<String> {
    let rows = match client
        .query(
            &format!(
                "SELECT a.id::text, to_jsonb(a)::text FROM {table} a ORDER BY a.created_at, a.action, a.id::text"
            ),
            &[],
        )
        .await
    {
        Ok(rows) => rows,
        Err(e) => {
            return vec![format!(
                "    rows: unreadable ({})",
                e.code().map_or("no code", |c| c.code())
            )];
        }
    };
    let mut lines = Vec::new();
    for row in rows {
        let id: String = row.get(0);
        if !seen.insert(id) {
            continue;
        }
        let json: serde_json::Value =
            serde_json::from_str(&row.get::<_, String>(1)).expect("the row as JSON");
        let field = |name: &str| -> String {
            match json.get(name) {
                None => "-".to_string(),
                Some(serde_json::Value::Null) => "NULL".to_string(),
                Some(serde_json::Value::String(s)) => s.clone(),
                Some(other) => other.to_string(),
            }
        };
        let meta = ["metadata", "qa_meta"]
            .iter()
            .find_map(|k| json.get(*k).map(|v| v.to_string()))
            .unwrap_or_else(|| "-".to_string());
        let ip = ["ip", "qa_ip"]
            .iter()
            .find_map(|k| json.get(*k).map(|v| v.to_string()))
            .unwrap_or_else(|| "-".to_string());
        lines.push(name_ids(
            built,
            &format!(
                "    row: cluster={} actor_type={} actor={} action={} resource={}:{} meta={} ip={}",
                field("cluster_id"),
                field("actor_type"),
                field("actor_id"),
                field("action"),
                field("resource_type"),
                field("resource_id"),
                clip(&meta, 400),
                ip,
            ),
        ));
    }
    lines
}

async fn http_situation(situation: &Situation) -> (String, usize) {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let client = probe(&built).await;
    let fixture = built.fixture.as_ref().expect("a fixture");
    // the rows of the read
    client
        .batch_execute(&fixture.resolve(SEED_ROWS))
        .await
        .expect("seed the audit rows");
    let instant = |sql: &'static str| {
        let client = &client;
        async move {
            client
                .query_one(sql, &[])
                .await
                .expect("an instant")
                .get::<_, String>(0)
        }
    };
    let from = instant(
        "SELECT to_char((now() - interval '45 minutes') AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')",
    )
    .await;
    let to = instant(
        "SELECT to_char((now() - interval '8 minutes') AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')",
    )
    .await;
    let edge = instant(
        "SELECT to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') FROM audit_log WHERE action = 'SrawEdge'",
    )
    .await;
    // the rows that are there before anything is called are not part of the transcript of a call
    let mut seen = HashSet::new();
    let _ = new_rows(&built, &client, "audit_log", &mut seen).await;
    if !situation.set.is_empty() {
        client
            .batch_execute(situation.set)
            .await
            .expect("set the situation");
    }
    let mut out = format!("## situation {}\n", situation.label);
    let mut cells = 0usize;

    // the read
    for query in QUERIES {
        let query = query
            .replace("{from}", &from)
            .replace("{to}", &to)
            .replace("{edge}", &edge);
        for who in CALLERS {
            let path = format!("{AUDIT_PATH}{query}");
            let response = call(&built, *who, "GET", &path, None).await;
            // the page is shown as the list of what it holds, so the line stays readable
            let body = match serde_json::from_slice::<serde_json::Value>(&response.body) {
                Ok(json) if json.get("items").is_some() => {
                    let items: Vec<String> = json["items"]
                        .as_array()
                        .map(|items| {
                            items
                                .iter()
                                .map(|item| {
                                    format!(
                                        "{}/{}/{}/{}",
                                        item["action"].as_str().unwrap_or("?"),
                                        item["actorType"].as_str().unwrap_or("?"),
                                        item["actorId"].as_str().unwrap_or("?"),
                                        item["metadata"]
                                    )
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    format!(
                        "{} total={} page={} pageSize={} items={:?} (every field: {})",
                        response.status.as_u16(),
                        json["total"],
                        json["page"],
                        json["pageSize"],
                        items,
                        name_ids(&built, &clip(&json["items"].to_string(), 3000))
                    )
                }
                _ => answer(&built, &response),
            };
            let _ = writeln!(
                out,
                "  GET audit{query} as {} -> {}",
                caller_label(*who),
                name_ids(&built, &body)
            );
            cells += 1;
        }
    }

    // the writes
    for (name, method, path, body) in WRITE_ROUTES {
        for who in CALLERS {
            let response = call(&built, *who, method, path, *body).await;
            let _ = writeln!(
                out,
                "  {method} {name} as {} -> {}",
                caller_label(*who),
                answer(&built, &response)
            );
            for line in new_rows(&built, &client, situation.table, &mut seen).await {
                let _ = writeln!(out, "{line}");
            }
            cells += 1;
        }
    }

    // a terminal session with a typed line: the rows of its open, its command and its close
    let healthy = situation.set.is_empty();
    // (the handshake of a caller who may not open a terminal is refused by `open_tunnel` itself: only the owner's session is driven; the
    // refusals of the other roles are the routes' own tests)
    for who in [Who::Owner] {
        let (mut ws, _session) = open_tunnel(&built, who, TERMINAL, 8).await;
        ws.send_binary(b"whoami\r").await;
        if who == Who::Owner && healthy {
            wait_for_count(
                &built,
                "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalCommand'",
                "1",
            )
            .await;
        }
        ws.send_close(1000, "bye").await;
        let end = ws.expect_end("the server's side of the close", STEP).await;
        let _ = writeln!(
            out,
            "  terminal as {} -> ended {}",
            who.short(),
            matches!(end, WsEvent::Ended | WsEvent::Error(_) | WsEvent::Close(_))
        );
        if who == Who::Owner && healthy {
            for action in ["TerminalOpen", "TerminalClose", "TerminalCommand"] {
                wait_for_count(
                    &built,
                    &format!("SELECT count(*)::text FROM audit_log WHERE action = '{action}'"),
                    "1",
                )
                .await;
            }
        }
        for line in new_rows(&built, &client, situation.table, &mut seen).await {
            let _ = writeln!(out, "{line}");
        }
        cells += 1;
    }
    (out, cells)
}

// ---------------------------------------------------------------------------------------------------------------------
// the retention worker
// ---------------------------------------------------------------------------------------------------------------------

struct RetentionSituation {
    label: &'static str,
    /// SQL run after the rows are seeded.
    set: &'static str,
    days: u32,
    batch: i64,
    cap: i64,
    dry_run: bool,
    first: bool,
}

const RETENTION_SITUATIONS: &[RetentionSituation] = &[
    RetentionSituation {
        label: "30-days",
        set: "",
        days: 30,
        batch: 1000,
        cap: 100_000,
        dry_run: false,
        first: false,
    },
    RetentionSituation {
        label: "30-days-first-run",
        set: "",
        days: 30,
        batch: 1000,
        cap: 100_000,
        dry_run: false,
        first: true,
    },
    RetentionSituation {
        label: "30-days-dry-run",
        set: "",
        days: 30,
        batch: 1000,
        cap: 100_000,
        dry_run: true,
        first: true,
    },
    RetentionSituation {
        label: "1-day",
        set: "",
        days: 1,
        batch: 1000,
        cap: 100_000,
        dry_run: false,
        first: false,
    },
    RetentionSituation {
        label: "7-days-small-batches",
        set: "",
        days: 7,
        batch: 7,
        cap: 100_000,
        dry_run: false,
        first: false,
    },
    RetentionSituation {
        label: "365-days",
        set: "",
        days: 365,
        batch: 1000,
        cap: 100_000,
        dry_run: false,
        first: false,
    },
    RetentionSituation {
        label: "36500-days",
        set: "",
        days: 36_500,
        batch: 1000,
        cap: 100_000,
        dry_run: false,
        first: false,
    },
    RetentionSituation {
        label: "30-days-capped",
        set: "",
        days: 30,
        batch: 5,
        cap: 12,
        dry_run: false,
        first: false,
    },
    RetentionSituation {
        label: "30-days-capped-inside-the-mcp-class",
        set: "",
        days: 30,
        batch: 4,
        cap: 30,
        dry_run: false,
        first: false,
    },
    RetentionSituation {
        label: "30-days-a-row-locked-by-another-session",
        set: "LOCK_ONE_ORDINARY_AND_ONE_MCP_ROW",
        days: 30,
        batch: 1000,
        cap: 100_000,
        dry_run: false,
        first: false,
    },
    RetentionSituation {
        label: "30-days-table-missing",
        set: "ALTER TABLE audit_log RENAME TO qa_audit_gone",
        days: 30,
        batch: 1000,
        cap: 100_000,
        dry_run: false,
        first: false,
    },
    RetentionSituation {
        label: "30-days-first-run-table-missing",
        set: "ALTER TABLE audit_log RENAME TO qa_audit_gone",
        days: 30,
        batch: 1000,
        cap: 100_000,
        dry_run: false,
        first: true,
    },
    RetentionSituation {
        label: "30-days-created-at-column-missing",
        set: "ALTER TABLE audit_log RENAME COLUMN created_at TO qa_created",
        days: 30,
        batch: 1000,
        cap: 100_000,
        dry_run: false,
        first: false,
    },
    RetentionSituation {
        label: "30-days-every-delete-fails",
        set: "CREATE FUNCTION sraw13_fail_del() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN RAISE EXCEPTION 'planted'; END $f$; \
              CREATE TRIGGER sraw13_fail_del BEFORE DELETE ON audit_log FOR EACH ROW EXECUTE FUNCTION sraw13_fail_del();",
        days: 30,
        batch: 1000,
        cap: 100_000,
        dry_run: false,
        first: false,
    },
    RetentionSituation {
        label: "zero-days-refused",
        set: "",
        days: 0,
        batch: 1000,
        cap: 100_000,
        dry_run: false,
        first: false,
    },
];

/// Ages in days, ordinary and `Mcp` actions: the boundaries of 1, 7, 30, 180 and 365 days from both sides.
const AGES: &[f64] = &[
    0.5, 0.99, 1.01, 3.0, 6.9, 7.1, 20.0, 29.9, 30.1, 45.0, 90.0, 179.0, 181.0, 200.0, 364.0,
    366.0, 700.0,
];

fn retention_seed(cluster: &str, owner: &str) -> String {
    let mut sql = String::new();
    for (n, age) in AGES.iter().enumerate() {
        for action in [
            "TerminalOpen",
            "McpCall",
            "McpTokenCreate",
            "ServiceRestart",
        ] {
            let _ = write!(
                sql,
                "INSERT INTO audit_log (id, cluster_id, actor_type, actor_id, action, resource_type, metadata, created_at) \
                 VALUES (gen_random_uuid(), '{cluster}', '{}', '{owner}', '{action}', 'Server', '{{\"n\":{n}}}', \
                 now() - make_interval(secs => {}));",
                if action.starts_with("Mcp") {
                    "McpToken"
                } else {
                    "User"
                },
                age * 86_400.0
            );
        }
    }
    sql
}

async fn retention_situation(situation: &RetentionSituation) -> (String, usize) {
    let (built, _dirs) = {
        let dirs = TestDirs::create();
        let built = build_database_app(&SUITE, Env::Plain, &dirs).await;
        (built, dirs)
    };
    let client = probe(&built).await;
    let fixture = built.fixture.as_ref().expect("a fixture");
    client
        .batch_execute("DELETE FROM audit_log")
        .await
        .expect("an empty table");
    client
        .batch_execute(&retention_seed(
            &fixture.id("cluster_id").to_string(),
            &fixture.id("owner_user_id").to_string(),
        ))
        .await
        .expect("seed");
    // (a locked row: another session holds `FOR UPDATE` on the OLDEST ordinary and the OLDEST `Mcp` row for the whole run)
    let mut holder: Option<tokio_postgres::Client> = None;
    if situation.set == "LOCK_ONE_ORDINARY_AND_ONE_MCP_ROW" {
        let other = connect_postgres(&situation_probe_url(&built), "sraw13-lock-holder")
            .await
            .expect("connect");
        other.batch_execute("BEGIN").await.expect("begin");
        other
            .batch_execute(
                "SELECT id FROM audit_log WHERE action = 'TerminalOpen' ORDER BY created_at LIMIT 1 FOR UPDATE; \
                 SELECT id FROM audit_log WHERE action = 'McpCall' ORDER BY created_at LIMIT 1 FOR UPDATE;",
            )
            .await
            .expect("lock");
        holder = Some(other);
    } else if !situation.set.is_empty() {
        client
            .batch_execute(situation.set)
            .await
            .expect("set the situation");
    }
    let limits = RunLimits {
        batch_rows: situation.batch,
        max_rows_per_run: situation.cap,
        pause: Duration::ZERO,
        statement_timeout: Duration::from_secs(30),
    };
    let settings = Settings {
        days: situation.days,
        dry_run: situation.dry_run,
    };
    let url = situation_probe_url(&built);
    let mut out = format!("## retention {}\n", situation.label);
    let (waited, reported) = cycle_reporting(&url, settings, &limits, situation.first).await;
    let _ = writeln!(out, "  cycle: wait {waited:?} reported {reported}");
    // the plain `run_cycle` too, for the dry-run and the first-run reports it logs
    let waited_again = cycle(&url, settings, &limits, false).await;
    let _ = writeln!(out, "  second cycle: wait {waited_again:?}");
    drop(holder);
    // what is left, by action and age band
    let table = if situation.set.contains("RENAME TO") {
        "qa_audit_gone"
    } else {
        "audit_log"
    };
    let column = if situation.set.contains("created_at TO qa_created") {
        "qa_created"
    } else {
        "created_at"
    };
    match client
        .query(
            &format!(
                "SELECT action, count(*)::text, round(max(EXTRACT(EPOCH FROM (now() - {column})) / 86400)::numeric, 2)::text, \
                        round(min(EXTRACT(EPOCH FROM (now() - {column})) / 86400)::numeric, 2)::text \
                 FROM {table} GROUP BY action ORDER BY action"
            ),
            &[],
        )
        .await
    {
        Ok(rows) => {
            for row in rows {
                let _ = writeln!(
                    out,
                    "  left: {} x{} oldest {} days youngest {} days",
                    row.get::<_, String>(0),
                    row.get::<_, String>(1),
                    row.get::<_, String>(2),
                    row.get::<_, String>(3),
                );
            }
        }
        Err(e) => {
            let _ = writeln!(out, "  left: unreadable ({})", e.code().map_or("-", |c| c.code()));
        }
    }
    (out, 1)
}
