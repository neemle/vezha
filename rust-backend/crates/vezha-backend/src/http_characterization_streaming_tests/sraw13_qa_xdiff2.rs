//! VEZHA-29 S-RAW-13 QA: the EXTENDED differential of the audit pipeline. The SAME file runs on the tree before the move and on the tree
//! after it (the only lines that differ are the retention SHIM); it writes a transcript (`QA_SRAW13_X2_OUT=<file>`) and the two
//! transcripts must be byte-identical. Situations the dev's differential (`sraw13_audit_xdiff.rs`) does not include:
//!
//!  H1 a failing agent: the rows of a mutation that FAILED (and what the caller is told), for six callers incl. a blocked and a deleted one
//!  H2 an agent whose log carries a secret: the audit row of the log read must not hold it (VEZHA-217)
//!  H3 concurrent mutations by two callers: the multiset of answers and of rows
//!  H4 subjects that are gone: the server removed, a member removed, an actor's account removed
//!  H5 a terminal session typing a 6,000-character line, Unicode, quotes and backslashes, an HTML tag, a NUL byte (which JSONB refuses),
//!     then a marker: the rows and their exact length and md5
//!  H6 the audit READ over rows of every odd kind: a metadata that is not an object, system actors, an empty actor type, a 600-character
//!     address, instants in the future and in the far past, identical instants, a resource type in Unicode
//!  H7 the audit READ over a row stamped `infinity` and one `-infinity` (a clock a database can hold and the application never writes)
//!  H8 the window edges: offsets, a window the wrong way round, a huge page number, a negative size
//!  R1.. the retention worker over: the cutoffs +-1 s and +-5 s, 31 rows with the SAME instant under a batch of 7, the names that merely
//!     contain `Mcp`, a delete that is slower than the run's statement bound, a table of rows with NULL metadata and address.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::time::Duration;

use super::*;
use crate::audit_retention::{RunLimits, Settings};

// SHIM: the ONLY lines of this file that differ between the trees (how the worker's cycle is reached).
async fn cycle_reporting(
    url: &str,
    settings: Settings,
    limits: &RunLimits,
    first: bool,
) -> (Duration, bool) {
    crate::audit_retention_test_support::run_cycle_reporting(url, settings, limits, first).await
}

const OUT_ENV: &str = "QA_SRAW13_X2_OUT";
const MATRIX_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/src/http_characterization_streaming_tests/sraw13_qa_xdiff2_matrix.txt"
);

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

// ---------------------------------------------------------------------------------------------------------------------------------
// the situations
// ---------------------------------------------------------------------------------------------------------------------------------

const ROUTES: &[(&str, &str, &str, Option<&str>)] = &[
    (
        "join-otp",
        "POST",
        "/api/clusters/{cluster_id}/servers/generate-otp",
        None,
    ),
    ("service-restart", "POST", SERVICE_RESTART, None),
    ("container-restart", "POST", CONTAINER_RESTART, None),
    ("container-logs", "GET", CONTAINER_LOGS, None),
    ("images-prune", "POST", PRUNE, None),
];

const H1_CALLERS: &[Option<Who>] = &[
    Some(Who::Owner),
    Some(Who::ClusterAdmin),
    Some(Who::Manager),
    Some(Who::Viewer),
    Some(Who::Blocked),
    Some(Who::Deleted),
];

fn label(who: Option<Who>) -> &'static str {
    who.map_or("anonymous", Who::short)
}

async fn fresh(script: AgentScript) -> (Built, TestDirs, tokio_postgres::Client, HashSet<String>) {
    let (built, dirs) = agent_app(script).await;
    let client = probe(&built).await;
    let mut seen = HashSet::new();
    let _ = new_rows(&built, &client, "audit_log", &mut seen).await;
    (built, dirs, client, seen)
}

async fn routes_with_rows(
    built: &Built,
    client: &tokio_postgres::Client,
    seen: &mut HashSet<String>,
    callers: &[Option<Who>],
    out: &mut String,
) -> usize {
    let mut cells = 0;
    for (name, method, path, body) in ROUTES {
        for who in callers {
            let response = call(built, *who, method, path, *body).await;
            let _ = writeln!(
                out,
                "  {method} {name} as {} -> {}",
                label(*who),
                answer(built, &response)
            );
            for line in new_rows(built, client, "audit_log", seen).await {
                let _ = writeln!(out, "{line}");
            }
            cells += 1;
        }
    }
    cells
}

async fn h1_failing_agent() -> (String, usize) {
    let (built, _dirs, client, mut seen) = fresh(AgentScript::Failing).await;
    let mut out = String::from("## H1 failing-agent\n");
    let n = routes_with_rows(&built, &client, &mut seen, H1_CALLERS, &mut out).await;
    (out, n)
}

async fn h2_secret_logs() -> (String, usize) {
    let (built, _dirs, client, mut seen) = fresh(AgentScript::Secret).await;
    let mut out = String::from("## H2 secret-in-the-agent-log\n");
    let n = routes_with_rows(
        &built,
        &client,
        &mut seen,
        &[Some(Who::Owner), Some(Who::ClusterAdmin)],
        &mut out,
    )
    .await;
    // nothing of the secret anywhere in the table
    let hits: i64 = client
        .query_one(
            &format!(
                "SELECT count(*) FROM audit_log WHERE to_jsonb(audit_log)::text LIKE '%{}%'",
                crate::fake_agent::SECRET_LOG_LINE.replace('\'', "''")
            ),
            &[],
        )
        .await
        .map(|r| r.get(0))
        .unwrap_or(-1);
    let _ = writeln!(out, "  rows holding the secret line: {hits}");
    (out, n)
}

async fn h3_concurrent() -> (String, usize) {
    let (built, _dirs, client, mut seen) = fresh(AgentScript::Obliging).await;
    let mut out = String::from("## H3 concurrent-mutations\n");
    let calls: Vec<_> = (0..12)
        .map(|i| {
            let who = if i % 2 == 0 {
                Who::Owner
            } else {
                Who::ClusterAdmin
            };
            let path = if i % 3 == 0 {
                SERVICE_RESTART
            } else {
                CONTAINER_RESTART
            };
            call(&built, Some(who), "POST", path, None)
        })
        .collect();
    let responses = futures_util::future::join_all(calls).await;
    let mut answers: Vec<String> = responses.iter().map(|r| answer(&built, r)).collect();
    answers.sort();
    for a in &answers {
        let _ = writeln!(out, "  answer {a}");
    }
    let mut rows = new_rows(&built, &client, "audit_log", &mut seen).await;
    rows.sort();
    let _ = writeln!(out, "  rows written: {}", rows.len());
    for r in rows {
        let _ = writeln!(out, "{r}");
    }
    (out, 12)
}

async fn h4_subjects_gone() -> (String, usize) {
    let (built, _dirs, client, mut seen) = fresh(AgentScript::Obliging).await;
    let fixture = built.fixture.as_ref().expect("a fixture");
    let mut out = String::from("## H4 subjects-that-are-gone\n");
    let mut cells = 0;
    // a row first, by a caller who is then removed
    let r = call(&built, Some(Who::Manager), "POST", SERVICE_RESTART, None).await;
    let _ = writeln!(
        out,
        "  restart as manager (before) -> {}",
        answer(&built, &r)
    );
    for l in new_rows(&built, &client, "audit_log", &mut seen).await {
        let _ = writeln!(out, "{l}");
    }
    for (what, sql) in [
        (
            "manager account removed",
            format!(
                "DELETE FROM app_users WHERE id = '{}'",
                fixture.id("manager_user_id")
            ),
        ),
        (
            "member removed",
            format!(
                "DELETE FROM cluster_members WHERE cluster_id = '{}' AND user_id = '{}'",
                fixture.id("cluster_id"),
                fixture.id("admin_user_id")
            ),
        ),
        (
            "server removed",
            format!(
                "DELETE FROM servers WHERE id = '{}'",
                fixture.id("server_id")
            ),
        ),
    ] {
        let outcome = match client.batch_execute(&sql).await {
            Ok(()) => "ok".to_string(),
            Err(e) => format!("refused {}", e.code().map_or("-", |c| c.code())),
        };
        let _ = writeln!(out, "  {what}: {outcome}");
        for (name, method, path, body) in &ROUTES[1..3] {
            for who in [
                Some(Who::ClusterAdmin),
                Some(Who::Owner),
                Some(Who::Manager),
            ] {
                let response = call(&built, who, method, path, *body).await;
                let _ = writeln!(
                    out,
                    "    {method} {name} as {} -> {}",
                    label(who),
                    answer(&built, &response)
                );
                for l in new_rows(&built, &client, "audit_log", &mut seen).await {
                    let _ = writeln!(out, "  {l}");
                }
                cells += 1;
            }
        }
    }
    // the read, as the owner, over the rows of the removed actor
    let response = call(
        &built,
        Some(Who::Owner),
        "GET",
        "/api/clusters/{cluster_id}/audit?pageSize=50",
        None,
    )
    .await;
    let body = serde_json::from_slice::<serde_json::Value>(&response.body).unwrap_or_default();
    let items: Vec<String> = body["items"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|i| {
                    format!(
                        "{}/{}/{}",
                        i["action"].as_str().unwrap_or("?"),
                        i["actorType"].as_str().unwrap_or("?"),
                        i["actorId"].as_str().unwrap_or("?")
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    let _ = writeln!(
        out,
        "  audit read as owner -> {} total={} {}",
        response.status.as_u16(),
        body["total"],
        name_ids(&built, &format!("{items:?}"))
    );
    (out, cells + 1)
}

async fn h5_terminal_lines() -> (String, usize) {
    let (built, _dirs, client, mut seen) = fresh(AgentScript::Obliging).await;
    let mut out = String::from("## H5 terminal-lines\n");
    let long = "x".repeat(6000);
    let lines: Vec<(&str, Vec<u8>)> = vec![
        ("long-6000", format!("{long}\r").into_bytes()),
        (
            "unicode",
            "echo \u{e9}\u{2603} \u{65e5}\u{672c}\u{8a9e} \u{1f680} \u{202e}rtl\r"
                .as_bytes()
                .to_vec(),
        ),
        (
            "quotes-backslash",
            b"echo \"a\\\"b\" 'c' \\\\ \\n \\u0041\r".to_vec(),
        ),
        ("html", b"echo </script><b onload=x>\r".to_vec()),
        ("nul-byte", b"echo before\x00after\r".to_vec()),
        ("tab-and-escape", b"echo a\tb \x1b[31mred\x1b[0m\r".to_vec()),
        ("marker", b"marker\r".to_vec()),
    ];
    let (mut ws, _session) = open_tunnel(&built, Who::Owner, TERMINAL, 8).await;
    for (_, bytes) in &lines {
        ws.send_binary(bytes).await;
    }
    // the marker is the last line: when its row is there the earlier ones have been decided (a row the store refuses never comes)
    wait_for_count(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalCommand' AND metadata::text LIKE '%marker%'",
        "1",
    )
    .await;
    ws.send_close(1000, "bye").await;
    let end = ws.expect_end("the server's side of the close", STEP).await;
    let _ = writeln!(
        out,
        "  terminal ended {}",
        matches!(end, WsEvent::Ended | WsEvent::Error(_) | WsEvent::Close(_))
    );
    for action in ["TerminalOpen", "TerminalClose"] {
        wait_for_count(
            &built,
            &format!("SELECT count(*)::text FROM audit_log WHERE action = '{action}'"),
            "1",
        )
        .await;
    }
    for l in new_rows(&built, &client, "audit_log", &mut seen).await {
        let _ = writeln!(out, "{l}");
    }
    // the exact content of every command row
    let rows = client
        .query(
            "SELECT length(metadata::text), md5(metadata::text), left(metadata::text, 70), right(metadata::text, 40) \
             FROM audit_log WHERE action = 'TerminalCommand' ORDER BY length(metadata::text), md5(metadata::text)",
            &[],
        )
        .await
        .expect("command rows");
    for r in rows {
        let _ = writeln!(
            out,
            "  command row: len={} md5={} head={:?} tail={:?}",
            r.get::<_, i32>(0),
            r.get::<_, String>(1),
            r.get::<_, String>(2),
            r.get::<_, String>(3)
        );
    }
    (out, lines.len())
}

const ODD_ROWS: &str = "\
INSERT INTO audit_log (id, cluster_id, actor_type, actor_id, action, resource_type, resource_id, metadata, ip, created_at) VALUES \
 (gen_random_uuid(), '{cluster_id}', 'McpToken', '{owner_user_id}', 'McpCall', 'McpToken', NULL, '\"just a string\"', NULL, now() - interval '3 hours'), \
 (gen_random_uuid(), '{cluster_id}', 'McpToken', '{owner_user_id}', 'McpCall', 'McpToken', NULL, '[1,2,3]', NULL, now() - interval '3 hours 1 minute'), \
 (gen_random_uuid(), '{cluster_id}', 'McpToken', '{owner_user_id}', 'McpCall', 'McpToken', NULL, 'null', NULL, now() - interval '3 hours 2 minutes'), \
 (gen_random_uuid(), '{cluster_id}', 'McpToken', '{owner_user_id}', 'McpCall', 'McpToken', NULL, '{\"status\":\"started\",\"tokenName\":\"\\u00e9\\u2603 bot\"}', NULL, now() - interval '3 hours 3 minutes'), \
 (gen_random_uuid(), '{cluster_id}', 'McpToken', '{owner_user_id}', 'McpCall', 'McpToken', NULL, '{\"status\":\"started\"}', NULL, now() + interval '1 day'), \
 (gen_random_uuid(), '{cluster_id}', 'McpToken', '{owner_user_id}', 'McpCall', 'McpToken', NULL, '{\"status\":5}', NULL, now() - interval '9 hours'), \
 (gen_random_uuid(), '{cluster_id}', 'System', '{owner_user_id}', 'SystemSweep', 'Cluster', NULL, '{\"by\":\"system\"}', NULL, now() - interval '2 minutes'), \
 (gen_random_uuid(), '{cluster_id}', 'Agent', '{owner_user_id}', 'AgentReport', 'Server', '{server_id}', NULL, '::1', now() - interval '3 minutes'), \
 (gen_random_uuid(), '{cluster_id}', '', '{owner_user_id}', 'EmptyActorType', 'Server', NULL, NULL, '', now() - interval '4 minutes'), \
 (gen_random_uuid(), '{cluster_id}', 'User', '00000000-0000-0000-0000-000000000000', 'NilActor', 'Server', NULL, NULL, NULL, now() - interval '5 minutes'), \
 (gen_random_uuid(), '{cluster_id}', 'User', '{owner_user_id}', 'LongAddress', 'Server', NULL, NULL, repeat('1234567890', 60), now() - interval '6 minutes'), \
 (gen_random_uuid(), '{cluster_id}', 'User', '{owner_user_id}', 'UnicodeResource', E'\\u00e9\\u2603\\u65e5\\u672c', NULL, '{\"k\":\"\\u00e9\"}', '2001:db8::1', now() - interval '7 minutes'), \
 (gen_random_uuid(), '{cluster_id}', 'User', '{owner_user_id}', 'FarPast', 'Server', NULL, NULL, NULL, '1971-01-01 00:00:00+00'), \
 (gen_random_uuid(), '{cluster_id}', 'User', '{owner_user_id}', 'FarFuture', 'Server', NULL, NULL, NULL, now() + interval '400 days'), \
 (gen_random_uuid(), '{cluster_id}', 'User', '{owner_user_id}', 'TieA', 'Server', NULL, NULL, NULL, '2026-06-01 12:00:00.123456+00'), \
 (gen_random_uuid(), '{cluster_id}', 'User', '{owner_user_id}', 'TieB', 'Server', NULL, NULL, NULL, '2026-06-01 12:00:00.123456+00'), \
 (gen_random_uuid(), '{cluster_id}', 'User', '{owner_user_id}', 'TieC', 'Server', NULL, NULL, NULL, '2026-06-01 12:00:00.123456+00'), \
 (gen_random_uuid(), '{cluster_id}', 'User', '{owner_user_id}', 'MicroA', 'Server', NULL, NULL, NULL, '2026-06-01 12:00:00.000001+00'), \
 (gen_random_uuid(), '{cluster_id}', 'User', '{owner_user_id}', 'MicroB', 'Server', NULL, NULL, NULL, '2026-06-01 12:00:00.999999+00')";

/// the page as the list of what it holds, every field, with the ids and instants left to the scrub
fn page_text(built: &Built, response: &crate::http_harness::HttpResponse) -> String {
    match serde_json::from_slice::<serde_json::Value>(&response.body) {
        Ok(json) if json.get("items").is_some() => {
            let items: Vec<String> = json["items"]
                .as_array()
                .map(|items| {
                    items
                        .iter()
                        .map(|item| {
                            format!(
                                "{}|{}|{}|{}|{}|{}|{}|{}",
                                item["action"].as_str().unwrap_or("?"),
                                item["actorType"],
                                item["actorId"],
                                item["resourceType"],
                                item["resourceId"],
                                item["metadata"],
                                clip(&item["ip"].to_string(), 40),
                                item["createdAt"]
                            )
                        })
                        .collect()
                })
                .unwrap_or_default();
            format!(
                "{} total={} page={} pageSize={} [{}]",
                response.status.as_u16(),
                json["total"],
                json["page"],
                json["pageSize"],
                name_ids(built, &items.join(" ;; "))
            )
        }
        _ => answer(built, response),
    }
}

async fn h6_odd_rows() -> (String, usize) {
    let (built, _dirs, client, _seen) = fresh(AgentScript::Obliging).await;
    let fixture = built.fixture.as_ref().expect("a fixture");
    client
        .batch_execute(&fixture.resolve(ODD_ROWS))
        .await
        .expect("seed the odd rows");
    let mut out = String::from("## H6 odd-rows-read\n");
    let mut cells = 0;
    for query in [
        "?pageSize=100",
        "?pageSize=4&page=3",
        "?pageSize=3&from=2026-06-01T12:00:00.123456Z&to=2026-06-01T12:00:00.123456Z",
        "?pageSize=100&to=2026-06-01T12:00:00.000001Z",
    ] {
        for who in [
            Some(Who::Owner),
            Some(Who::ClusterAdmin),
            Some(Who::Manager),
            Some(Who::Viewer),
            Some(Who::Blocked),
            Some(Who::Deleted),
            None,
        ] {
            let response = call(
                &built,
                who,
                "GET",
                &format!("/api/clusters/{{cluster_id}}/audit{query}"),
                None,
            )
            .await;
            let _ = writeln!(
                out,
                "  GET audit{query} as {} -> {}",
                label(who),
                page_text(&built, &response)
            );
            cells += 1;
        }
    }
    (out, cells)
}

async fn h7_infinity() -> (String, usize) {
    let mut out = String::from("## H7 infinite-instants\n");
    let mut cells = 0;
    for (name, instant) in [("infinity", "infinity"), ("-infinity", "-infinity")] {
        let (built, _dirs, client, _seen) = fresh(AgentScript::Obliging).await;
        let fixture = built.fixture.as_ref().expect("a fixture");
        let sql = fixture.resolve(&format!(
            "INSERT INTO audit_log (id, cluster_id, actor_type, actor_id, action, resource_type, created_at) VALUES \
             (gen_random_uuid(), '{{cluster_id}}', 'User', '{{owner_user_id}}', 'Infinite', 'Server', '{instant}'), \
             (gen_random_uuid(), '{{cluster_id}}', 'User', '{{owner_user_id}}', 'Finite', 'Server', now())"
        ));
        client.batch_execute(&sql).await.expect("seed");
        for query in [
            "",
            "?pageSize=1",
            "?page=2&pageSize=1",
            "?from=2000-01-01T00:00:00Z",
        ] {
            let response = call(
                &built,
                Some(Who::Owner),
                "GET",
                &format!("/api/clusters/{{cluster_id}}/audit{query}"),
                None,
            )
            .await;
            let _ = writeln!(
                out,
                "  row {name}, GET audit{query} -> {}",
                page_text(&built, &response)
            );
            cells += 1;
        }
    }
    (out, cells)
}

async fn h8_window_edges() -> (String, usize) {
    let (built, _dirs, client, _seen) = fresh(AgentScript::Obliging).await;
    let fixture = built.fixture.as_ref().expect("a fixture");
    client
        .batch_execute(&fixture.resolve(ODD_ROWS))
        .await
        .expect("seed");
    let mut out = String::from("## H8 window-edges\n");
    let mut cells = 0;
    for query in [
        "?from=2026-06-01T14:00:00.123456%2B02:00&to=2026-06-01T10:00:00.123456-02:00",
        "?from=2026-06-02T00:00:00Z&to=2026-06-01T00:00:00Z",
        "?page=4294967295&pageSize=1000",
        "?page=99999999999",
        "?pageSize=-1",
        "?pageSize=1&page=-1",
        "?from=2026-06-01T12:00:00.123457Z",
        "?to=2026-06-01T12:00:00.123455Z&pageSize=100",
        "?from=2026-06-01&to=2026-06-02",
        "?from=",
        "?pageSize=2147483648",
    ] {
        let response = call(
            &built,
            Some(Who::Owner),
            "GET",
            &format!("/api/clusters/{{cluster_id}}/audit{query}"),
            None,
        )
        .await;
        let _ = writeln!(
            out,
            "  GET audit{query} -> {}",
            page_text(&built, &response)
        );
        cells += 1;
    }
    (out, cells)
}

// ---------------------------------------------------------------------------------------------------------------------------------
// retention
// ---------------------------------------------------------------------------------------------------------------------------------

struct RCase {
    label: &'static str,
    seed: &'static str,
    set: &'static str,
    days: u32,
    batch: i64,
    cap: i64,
    stmt_ms: u64,
    first: bool,
}

/// The cutoffs from both sides by 1 s and 5 s, ties, names that merely contain `Mcp`, NULL metadata and address.
const SEED_CUTOFFS: &str = "\
INSERT INTO audit_log (id, cluster_id, actor_type, actor_id, action, resource_type, metadata, ip, created_at) \
SELECT gen_random_uuid(), '{cluster}', 'User', '{owner}', a.action, 'Server', jsonb_build_object('n', a.action || '@' || o.off), NULL, \
       now() - make_interval(secs => (a.days * 86400 + o.off)::double precision) \
FROM (VALUES ('Ordinary', 30), ('McpCall', 180)) AS a(action, days), (VALUES (-15), (-3), (3), (15)) AS o(off)";

const SEED_TIES: &str = "\
INSERT INTO audit_log (id, cluster_id, actor_type, actor_id, action, resource_type, metadata, ip, created_at) \
SELECT gen_random_uuid(), '{cluster}', 'User', '{owner}', CASE WHEN g % 3 = 0 THEN 'McpCall' ELSE 'Tied' END, 'Server', \
       jsonb_build_object('n', g), NULL, now() - interval '200 days' FROM generate_series(1, 31) g; \
INSERT INTO audit_log (id, cluster_id, actor_type, actor_id, action, resource_type, metadata, ip, created_at) \
SELECT gen_random_uuid(), '{cluster}', 'User', '{owner}', 'Young', 'Server', NULL, NULL, now() - interval '1 day' FROM generate_series(1, 3)";

const SEED_NAMES: &str = "\
INSERT INTO audit_log (id, cluster_id, actor_type, actor_id, action, resource_type, metadata, ip, created_at) \
SELECT gen_random_uuid(), '{cluster}', 'User', '{owner}', n.name, 'Server', jsonb_build_object('n', n.name || '@' || a.d), NULL, now() - make_interval(days => a.d) \
FROM (VALUES ('Mcp'), ('McpX'), ('mcp'), (' Mcp'), ('Mc'), ('xMcp'), ('MCP'), ('McpCall'), ('Mcp\u{e9}'), ('')) AS n(name), (VALUES (40), (200)) AS a(d)";

const SEED_NULLS: &str = "\
INSERT INTO audit_log (id, cluster_id, actor_type, actor_id, action, resource_type, metadata, ip, created_at) \
SELECT gen_random_uuid(), '{cluster}', 'User', '{owner}', 'Nulls', 'Server', NULL, NULL, now() - interval '100 days' FROM generate_series(1, 20)";

const RCASES: &[RCase] = &[
    RCase {
        label: "cutoffs-pm1s-pm5s",
        seed: SEED_CUTOFFS,
        set: "",
        days: 30,
        batch: 1000,
        cap: 100_000,
        stmt_ms: 30_000,
        first: false,
    },
    RCase {
        label: "cutoffs-first-run",
        seed: SEED_CUTOFFS,
        set: "",
        days: 30,
        batch: 1000,
        cap: 100_000,
        stmt_ms: 30_000,
        first: true,
    },
    RCase {
        label: "ties-31-rows-batch-7",
        seed: SEED_TIES,
        set: "",
        days: 30,
        batch: 7,
        cap: 100_000,
        stmt_ms: 30_000,
        first: false,
    },
    RCase {
        label: "ties-31-rows-batch-7-capped-at-10",
        seed: SEED_TIES,
        set: "",
        days: 30,
        batch: 7,
        cap: 10,
        stmt_ms: 30_000,
        first: false,
    },
    RCase {
        label: "names-that-contain-mcp-30d",
        seed: SEED_NAMES,
        set: "",
        days: 30,
        batch: 1000,
        cap: 100_000,
        stmt_ms: 30_000,
        first: true,
    },
    RCase {
        label: "names-that-contain-mcp-365d",
        seed: SEED_NAMES,
        set: "",
        days: 365,
        batch: 1000,
        cap: 100_000,
        stmt_ms: 30_000,
        first: false,
    },
    RCase {
        label: "null-metadata-and-address",
        seed: SEED_NULLS,
        set: "",
        days: 30,
        batch: 6,
        cap: 100_000,
        stmt_ms: 30_000,
        first: true,
    },
    RCase {
        label: "a-delete-slower-than-the-statement-bound",
        seed: SEED_TIES,
        set: "CREATE FUNCTION qa_slow() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN PERFORM pg_sleep(1.5); RETURN OLD; END $f$; \
              CREATE TRIGGER qa_slow BEFORE DELETE ON audit_log FOR EACH ROW EXECUTE FUNCTION qa_slow();",
        days: 30,
        batch: 7,
        cap: 100_000,
        stmt_ms: 400,
        first: false,
    },
];

async fn retention_case(case: &RCase) -> (String, usize) {
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::Plain, &dirs).await;
    let client = probe(&built).await;
    let fixture = built.fixture.as_ref().expect("a fixture");
    client
        .batch_execute("DELETE FROM audit_log")
        .await
        .expect("an empty table");
    let (cluster, owner) = (
        fixture.id("cluster_id").to_string(),
        fixture.id("owner_user_id").to_string(),
    );
    client
        .batch_execute(
            &case
                .seed
                .replace("{cluster}", &cluster)
                .replace("{owner}", &owner),
        )
        .await
        .expect("seed");
    if !case.set.is_empty() {
        client.batch_execute(case.set).await.expect("set");
    }
    let limits = RunLimits {
        batch_rows: case.batch,
        max_rows_per_run: case.cap,
        pause: Duration::ZERO,
        statement_timeout: Duration::from_millis(case.stmt_ms),
    };
    let settings = Settings {
        days: case.days,
        dry_run: false,
    };
    let mut out = format!("## retention {}\n", case.label);
    let url = situation_probe_url(&built);
    let (waited, reported) = cycle_reporting(&url, settings, &limits, case.first).await;
    let _ = writeln!(out, "  cycle: wait {waited:?} reported {reported}");
    let (waited, reported) = cycle_reporting(&url, settings, &limits, false).await;
    let _ = writeln!(out, "  second cycle: wait {waited:?} reported {reported}");
    let rows = client
        .query(
            "SELECT action, coalesce(metadata->>'n', '-'), count(*)::text FROM audit_log GROUP BY 1, 2 ORDER BY 1, 2",
            &[],
        )
        .await
        .expect("left");
    let _ = writeln!(out, "  left: {} groups", rows.len());
    for r in rows {
        let _ = writeln!(
            out,
            "  left: {:?} {} x{}",
            r.get::<_, String>(0),
            r.get::<_, String>(1),
            r.get::<_, String>(2)
        );
    }
    (out, 1)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw13_the_extended_differential_is_byte_identical_before_and_after_the_move() {
    let mut out = String::new();
    let mut cells = 0usize;
    for (text, n) in [
        h1_failing_agent().await,
        h2_secret_logs().await,
        h3_concurrent().await,
        h4_subjects_gone().await,
        h5_terminal_lines().await,
        h6_odd_rows().await,
        h7_infinity().await,
        h8_window_edges().await,
    ] {
        out.push_str(&text);
        cells += n;
    }
    for case in RCASES {
        let (text, n) = retention_case(case).await;
        out.push_str(&text);
        cells += n;
    }
    let out = scrub(&out);
    eprintln!("qa sraw13 x2: {cells} cells, {} lines", out.lines().count());
    if let Ok(path) = std::env::var(OUT_ENV) {
        std::fs::write(&path, &out).expect("write the transcript");
        return;
    }
    let recorded = std::fs::read_to_string(MATRIX_FILE).expect("the committed transcript");
    let (recorded, now): (Vec<_>, Vec<_>) = (recorded.lines().collect(), out.lines().collect());
    let different: Vec<_> = recorded
        .iter()
        .zip(now.iter())
        .filter(|(a, b)| a != b)
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
    assert!(
        recorded.len() == now.len(),
        "the extended transcript has {} lines, the one recorded BEFORE the move {}",
        now.len(),
        recorded.len()
    );
    // the ONE known divergence (QA finding of S-RAW-13): a row stamped `infinity` / `-infinity` that the OFFSET of a page skips. The old
    // statement computed the age of every row it walked past in SQL (`EXTRACT(EPOCH FROM now() - created_at)::BIGINT` fails on an infinite
    // instant) and the whole page ended as a 500; the typed page reads the instant and computes the age in Rust, for the rows it returns only.
    // The application never writes such an instant; the new answer is the more tolerant one. Any OTHER line that differs fails.
    let known = [
        (
            r#"  row infinity, GET audit?page=2&pageSize=1 -> 500 {"code":"0x00FF0002","error":"failed to list audit entries"}"#,
            r#"  row infinity, GET audit?page=2&pageSize=1 -> 200 total=4 page=2 pageSize=1 [Finite|"User"|"owner@vezha.test"|"Server"|null|{}|null|"<ts>"]"#,
        ),
        (
            r#"  row -infinity, GET audit?page=2&pageSize=1 -> 500 {"code":"0x00FF0002","error":"failed to list audit entries"}"#,
            r#"  row -infinity, GET audit?page=2&pageSize=1 -> 200 total=4 page=2 pageSize=1 [AcknowledgeIncident|"User"|"cluster-admin@vezha.test"|"Incident"|"<incident-web>"|{}|null|"<ts>"]"#,
        ),
    ];
    let unexpected: Vec<_> = different
        .iter()
        .filter(|(a, b)| !known.iter().any(|(ka, kb)| a == ka && b == kb))
        .take(12)
        .collect();
    assert!(
        unexpected.is_empty(),
        "the extended transcript differs from the one recorded BEFORE the move in lines that are not the known divergence: {unexpected:#?}"
    );
    assert_eq!(
        different.len(),
        known.len(),
        "the known divergence is exactly {} lines",
        known.len()
    );
}
