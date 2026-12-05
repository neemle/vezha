//! VEZHA-208 E-UX1 QA: `ingestBlockedReason` (HTTP side, `apply_licence_state`) against what the REAL
//! agent policy (`resolve_server_policy`) tells, for EVERY server of the seeded ingress world (about forty
//! servers: expired, not started, cancelled, deleted, paused and unknown-level licences, deactivated and
//! future assignments, two licences, a paused server, the row's own Ignore, blocked / deleted / paused
//! owners). The dev pinned the domain function against `decide_policy` for the three booleans; this pins the
//! WHOLE chain (SQL loader, `decide_licence`, `ingest_block`) against the policy the handshake and the 30 s
//! refresh really send.

use super::*;

/// What the HTTP side says for one server row, through the same function the list and the GET use.
async fn http_reason(world: &World, server_id: Uuid) -> Option<&'static str> {
    let row = world
        .db
        .query_one("SELECT * FROM servers WHERE id = $1", &[&server_id])
        .await
        .expect("the server row");
    let server = crate::server_from_row(&row);
    let mut resp = crate::server_to_response(&server);
    crate::apply_licence_state(&mut resp, &world.db, &server).await;
    resp.ingest_blocked_reason
}

/// `(mode, reasons, owner)` of a `ServerPolicy::probe` line.
fn parse(line: &str) -> (i32, Vec<i32>, String) {
    let field = |key: &str| -> String {
        let start = line
            .find(key)
            .unwrap_or_else(|| panic!("`{key}` in `{line}`"))
            + key.len();
        let rest = &line[start..];
        let end = if rest.starts_with('[') {
            rest.find(']').expect("a closing bracket") + 1
        } else {
            rest.find(' ').unwrap_or(rest.len())
        };
        rest[..end].to_string()
    };
    let mode: i32 = field("mode=").parse().expect("a mode");
    let reasons = field("reasons=")
        .trim_matches(|c| c == '[' || c == ']')
        .split(',')
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.trim().parse().expect("a reason"))
        .collect();
    (mode, reasons, field("owner="))
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_http_reason_is_the_one_the_real_policy_tells_for_every_seeded_server() {
    let world = World::create().await;
    let rows = world
        .db
        .query("SELECT id, name FROM servers ORDER BY name", &[])
        .await
        .expect("the servers");
    assert!(
        rows.len() >= 25,
        "the world seeds many servers: {}",
        rows.len()
    );
    // no geo rules, a plain public address, no pin: the three facts are the whole policy here
    let ip: Option<std::net::IpAddr> = Some("198.51.100.7".parse().expect("an address"));
    let mut differ: Vec<String> = Vec::new();
    let mut owner_out_only: Vec<String> = Vec::new();
    for row in &rows {
        let id: Uuid = row.get("id");
        let name: String = row.get("name");
        let line = crate::grpc_modes::resolve_server_policy_probe(&world.db, id, ip, None).await;
        let (mode, reasons, owner) = parse(&line);
        let http = http_reason(&world, id).await;
        // the policy ignores the stream (mode 2) <=> the HTTP side names a reason
        let policy_ignores = mode == 2;
        let policy_reason = if reasons.contains(&1) {
            Some("licenceRequired")
        } else if reasons.contains(&2) {
            Some("platformPaused")
        } else if policy_ignores {
            Some("ignoreMode")
        } else {
            None
        };
        if http != policy_reason {
            if owner != "active" {
                // the agent of such an owner is refused at the hello, long before a policy is told;
                // its licence is not read, so the policy says "no licence" where the HTTP side reads
                // the licence the server holds (VEZHA-163)
                owner_out_only.push(format!(
                    "{name} (owner {owner}): HTTP {http:?}, policy {policy_reason:?} [{line}]"
                ));
            } else {
                differ.push(format!(
                    "{name}: HTTP {http:?}, policy {policy_reason:?} [{line}]"
                ));
            }
        }
    }
    println!("owner-out divergences (informational): {owner_out_only:#?}");
    assert!(
        differ.is_empty(),
        "servers whose HTTP reason differs from the real policy:\n{}",
        differ.join("\n")
    );
}
