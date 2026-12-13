//! VEZHA-208 E-UX2 QA: `ingestBlockedReason` THROUGH THE REAL ROUTER (the owner read goes through the access
//! port `ClusterAccess::owner`, the directory pool and the Diesel adapter) against the REAL agent policy
//! (`resolve_server_policy`, the resolver the hello and the 30 s refresh use), over a matrix of states the
//! dev's cross-check does not combine:
//!
//! * the dev's `qa_eux1` cross-check reads the owner with the in-tree statement (`read_owner_of_cluster`),
//!   not through the port the routes use, and sets ONE owner mark at a time;
//! * the route test of the dev sets one owner mark and two licence shapes.
//!
//! Here: every combination of the owner's marks (active, blocked, deleted, paused, and the pairs and the
//! triple, which the classifier orders deleted > blocked > paused), seven licence shapes of the licensed
//! server (valid, ended, not started, licence inactive, licence deleted, licence paused, assignment
//! deactivated) plus "no assignment", the server's own pause and its own Ignore. Each cell: the route's
//! `ingestBlockedReason` (the single GET and the list, as a platform admin, who reads every cluster)
//! equals what the real policy tells (`ownerBlocked` for an owner the hello refuses, whatever the licence).
//!
//! And the one thing the dev could not provoke: a failing licence lookup through the real router
//! (`licenceUnknown`), by a fault in THIS test database only (the column the licence read selects is
//! renamed, so that read fails and nothing else does), and that the lookup failure never outranks the
//! other facts.

use axum::http::StatusCode;

use super::{SERVER, SERVERS, SUITE};
use crate::characterization::{
    Env, TestDirs, Who, assert_clean_environment, build_database_app, call,
};

const DB_SERVER: &str = "/api/clusters/{cluster_id}/servers/{db_server_id}";

/// `(mode, reasons, owner)` of a `ServerPolicy::probe` line (the same reader as the dev's QA test).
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

/// What the real policy says for the server, as the field `ingestBlockedReason` spells it.
async fn policy_reason(
    built: &crate::characterization::Built,
    server: &str,
) -> (Option<&'static str>, String) {
    let fixture = built.fixture.as_ref().expect("a database app");
    let id = fixture.id(server);
    let client = crate::connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "qa-eux2-probe",
    )
    .await
    .expect("connect the probe");
    let ip: Option<std::net::IpAddr> = Some("198.51.100.7".parse().expect("an address"));
    let line = crate::grpc_modes::resolve_server_policy_probe(&client, id, ip, None).await;
    let (mode, reasons, owner) = parse(&line);
    let reason = if owner != "active" {
        Some("ownerBlocked")
    } else if reasons.contains(&1) {
        Some("licenceRequired")
    } else if reasons.contains(&2) {
        Some("platformPaused")
    } else if mode == 2 {
        Some("ignoreMode")
    } else {
        None
    };
    (reason, line)
}

async fn route_reason_get(
    built: &crate::characterization::Built,
    path: &str,
) -> Result<Option<String>, String> {
    let response = call(built, Some(Who::Admin), "GET", path, None).await;
    if response.status != StatusCode::OK {
        return Err(format!(
            "GET {path}: {} {}",
            response.status,
            response.text()
        ));
    }
    Ok(response.json()["ingestBlockedReason"]
        .as_str()
        .map(str::to_string))
}

async fn route_reason_list(
    built: &crate::characterization::Built,
    server: &str,
) -> Result<Option<String>, String> {
    let response = call(built, Some(Who::Admin), "GET", SERVERS, None).await;
    if response.status != StatusCode::OK {
        return Err(format!("list: {} {}", response.status, response.text()));
    }
    let id = built
        .fixture
        .as_ref()
        .expect("a database app")
        .id(server)
        .to_string();
    let listed = response.json();
    let row = listed
        .as_array()
        .and_then(|rows| rows.iter().find(|row| row["id"] == id.as_str()))
        .ok_or_else(|| format!("{server} is not in the list: {listed}"))?;
    Ok(row["ingestBlockedReason"].as_str().map(str::to_string))
}

const WEB: &str = "/api/clusters/{cluster_id}/servers/{server_id}";

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_route_says_what_the_real_policy_says_over_owner_marks_licence_shapes_and_server_flags()
{
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;

    // the owner's marks: (label, SQL that sets them, SQL that clears them)
    let owners: [(&str, &str); 8] = [
        ("active", ""),
        ("blocked", "blocked_at = now()"),
        ("deleted", "deleted_at = now()"),
        ("paused", "platform_paused = true"),
        ("blocked+deleted", "blocked_at = now(), deleted_at = now()"),
        (
            "deleted+paused",
            "deleted_at = now(), platform_paused = true",
        ),
        (
            "blocked+paused",
            "blocked_at = now(), platform_paused = true",
        ),
        (
            "blocked+deleted+paused",
            "blocked_at = now(), deleted_at = now(), platform_paused = true",
        ),
    ];
    // the licensed server's licence: (label, SQL that sets the shape, SQL that restores it)
    let licences: [(&str, &str, &str); 8] = [
        ("valid", "SELECT 1", "SELECT 1"),
        (
            "ended",
            "UPDATE licenses SET end_date = CURRENT_DATE - 1 WHERE id = '{license_id}'",
            "UPDATE licenses SET end_date = '2099-12-31' WHERE id = '{license_id}'",
        ),
        (
            "not started",
            "UPDATE licenses SET start_date = CURRENT_DATE + 30 WHERE id = '{license_id}'",
            "UPDATE licenses SET start_date = '2000-01-01' WHERE id = '{license_id}'",
        ),
        (
            "licence inactive",
            "UPDATE licenses SET is_active = false WHERE id = '{license_id}'",
            "UPDATE licenses SET is_active = true WHERE id = '{license_id}'",
        ),
        (
            "licence deleted",
            "UPDATE licenses SET deleted_at = now() WHERE id = '{license_id}'",
            "UPDATE licenses SET deleted_at = NULL WHERE id = '{license_id}'",
        ),
        (
            "licence paused",
            "UPDATE licenses SET paused_at = now() WHERE id = '{license_id}'",
            "UPDATE licenses SET paused_at = NULL WHERE id = '{license_id}'",
        ),
        (
            "assignment deactivated",
            "UPDATE server_license_assignments SET deactivated_at = now() WHERE server_id = '{server_id}'",
            "UPDATE server_license_assignments SET deactivated_at = NULL WHERE server_id = '{server_id}'",
        ),
        (
            "assignment starts tomorrow",
            "UPDATE server_license_assignments SET activates_at = now() + interval '1 day' WHERE server_id = '{server_id}'",
            "UPDATE server_license_assignments SET activates_at = now() - interval '1 day' WHERE server_id = '{server_id}'",
        ),
    ];
    // the server's own flags: (label, SQL set, SQL restore)
    let flags: [(&str, &str, &str); 3] = [
        ("plain", "SELECT 1", "SELECT 1"),
        (
            "server paused",
            "UPDATE servers SET platform_paused = true WHERE id IN ('{server_id}','{db_server_id}')",
            "UPDATE servers SET platform_paused = false WHERE id IN ('{server_id}','{db_server_id}')",
        ),
        (
            "server Ignore",
            "UPDATE servers SET ingest_mode = 'Ignore' WHERE id IN ('{server_id}','{db_server_id}')",
            "UPDATE servers SET ingest_mode = 'Active' WHERE id IN ('{server_id}','{db_server_id}')",
        ),
    ];

    let mut cells = 0usize;
    let mut bad: Vec<String> = Vec::new();
    for (owner_label, marks) in owners {
        if !marks.is_empty() {
            built
                .exec_sql(
                    "qa-eux2",
                    &format!("UPDATE app_users SET {marks} WHERE id = '{{owner_user_id}}'"),
                )
                .await;
        }
        for (licence_label, set, restore) in licences {
            built.exec_sql("qa-eux2", set).await;
            for (flag_label, flag_set, flag_restore) in flags {
                built.exec_sql("qa-eux2", flag_set).await;
                for (server, path) in [("server_id", WEB), ("db_server_id", DB_SERVER)] {
                    let (expected, line) = policy_reason(&built, server).await;
                    let get = route_reason_get(&built, path).await;
                    let list = route_reason_list(&built, server).await;
                    cells += 1;
                    let cell =
                        format!("owner {owner_label} / {licence_label} / {flag_label} / {server}");
                    match (get, list) {
                        (Ok(g), Ok(l)) => {
                            if g.as_deref() != expected || l.as_deref() != expected {
                                bad.push(format!(
                                    "{cell}: GET {g:?}, list {l:?}, policy {expected:?} [{line}]"
                                ));
                            }
                        }
                        (g, l) => bad.push(format!("{cell}: GET {g:?}, list {l:?} [{line}]")),
                    }
                }
                built.exec_sql("qa-eux2", flag_restore).await;
            }
            built.exec_sql("qa-eux2", restore).await;
        }
        if !marks.is_empty() {
            built
                .exec_sql(
                    "qa-eux2",
                    "UPDATE app_users SET blocked_at = NULL, deleted_at = NULL, platform_paused = false \
                     WHERE id = '{owner_user_id}'",
                )
                .await;
        }
    }
    assert!(cells >= 8 * 8 * 3 * 2, "the matrix ran: {cells}");
    assert!(
        bad.is_empty(),
        "{} of {cells} cells differ:\n{}",
        bad.len(),
        bad.join("\n")
    );
}

/// `licenceUnknown` through the real router: the fault is in this test database only. The licence read
/// (`load_licence_facts`) selects `end_date` of `licenses`; with that column renamed the read fails and no
/// other statement of the servers routes touches it.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failing_licence_lookup_says_unknown_and_never_outranks_another_fact() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;

    // healthy first: the licensed server ingests (the field is absent)
    assert_eq!(route_reason_get(&built, WEB).await.unwrap(), None);

    built
        .exec_sql(
            "qa-eux2-fault",
            "ALTER TABLE licenses RENAME COLUMN end_date TO end_date_qa_fault",
        )
        .await;

    // the licence read fails: nothing is known about the licence, and the page must not say "ingesting"
    // (the fixture's second server, db-01, is paused by the platform: a KNOWN fact, so it outranks "unknown")
    for (server, path, expected) in [
        ("server_id", WEB, "licenceUnknown"),
        ("db_server_id", DB_SERVER, "platformPaused"),
    ] {
        assert_eq!(
            route_reason_get(&built, path).await.unwrap().as_deref(),
            Some(expected),
            "GET {server} with the lookup failing"
        );
        assert_eq!(
            route_reason_list(&built, server).await.unwrap().as_deref(),
            Some(expected),
            "list {server} with the lookup failing"
        );
    }
    // a write answers the same representation
    let put = call(
        &built,
        Some(Who::Owner),
        "PUT",
        SERVER,
        Some(r#"{"alias":"qa-eux2"}"#),
    )
    .await;
    assert_eq!(put.status, StatusCode::OK, "{}", put.text());
    assert_eq!(
        put.json()["ingestBlockedReason"].as_str(),
        Some("licenceUnknown"),
        "PUT with the lookup failing"
    );

    // the server's own pause and Ignore are known facts: they outrank "unknown"
    built
        .exec_sql(
            "qa-eux2-fault",
            "UPDATE servers SET platform_paused = true WHERE id = '{server_id}'",
        )
        .await;
    assert_eq!(
        route_reason_get(&built, WEB).await.unwrap().as_deref(),
        Some("platformPaused")
    );
    built
        .exec_sql(
            "qa-eux2-fault",
            "UPDATE servers SET platform_paused = false, ingest_mode = 'Ignore' WHERE id = '{server_id}'",
        )
        .await;
    assert_eq!(
        route_reason_get(&built, WEB).await.unwrap().as_deref(),
        Some("ignoreMode")
    );
    built
        .exec_sql(
            "qa-eux2-fault",
            "UPDATE servers SET ingest_mode = 'Active' WHERE id = '{server_id}'",
        )
        .await;

    // the owner out outranks everything
    built
        .exec_sql(
            "qa-eux2-fault",
            "UPDATE app_users SET blocked_at = now() WHERE id = '{owner_user_id}'",
        )
        .await;
    assert_eq!(
        route_reason_get(&built, WEB).await.unwrap().as_deref(),
        Some("ownerBlocked")
    );
    built
        .exec_sql(
            "qa-eux2-fault",
            "UPDATE app_users SET blocked_at = NULL WHERE id = '{owner_user_id}'",
        )
        .await;

    // the fault removed: the field is gone again
    built
        .exec_sql(
            "qa-eux2-fault",
            "ALTER TABLE licenses RENAME COLUMN end_date_qa_fault TO end_date",
        )
        .await;
    assert_eq!(route_reason_get(&built, WEB).await.unwrap(), None);
    assert_eq!(
        route_reason_get(&built, DB_SERVER)
            .await
            .unwrap()
            .as_deref(),
        Some("licenceRequired")
    );
}

/// The WRITES answer the representation of the read, and for an owner who may not run agents the owner
/// outranks everything in it too: a platform admin pauses, unpauses and edits the alias of a server of a
/// blocked, paused or deleted owner and the answer says `ownerBlocked` (the dev's route test reads GET and
/// the list only; each of the two write handlers passes the owner's standing on by itself).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_write_on_a_server_of_an_owner_who_is_out_answers_owner_blocked_like_the_read() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let pause = "/api/clusters/{cluster_id}/servers/{server_id}/pause";
    for (what, out, back) in [
        (
            "blocked",
            "UPDATE app_users SET blocked_at = now() WHERE id = '{owner_user_id}'",
            "UPDATE app_users SET blocked_at = NULL WHERE id = '{owner_user_id}'",
        ),
        (
            "platform-paused",
            "UPDATE app_users SET platform_paused = true WHERE id = '{owner_user_id}'",
            "UPDATE app_users SET platform_paused = false WHERE id = '{owner_user_id}'",
        ),
        (
            "deleted",
            "UPDATE app_users SET deleted_at = now() WHERE id = '{owner_user_id}'",
            "UPDATE app_users SET deleted_at = NULL WHERE id = '{owner_user_id}'",
        ),
    ] {
        built.exec_sql("qa-eux2", out).await;
        for (kind, path, body) in [
            ("pause", pause, r#"{"platformPaused":true}"#),
            ("unpause", pause, r#"{"platformPaused":false}"#),
            ("alias", SERVER, r#"{"alias":"qa-eux2"}"#),
        ] {
            let write = call(&built, Some(Who::Admin), "PUT", path, Some(body)).await;
            assert_eq!(
                write.status,
                StatusCode::OK,
                "{what} / {kind}: {}",
                write.text()
            );
            assert_eq!(
                write.json()["ingestBlockedReason"].as_str(),
                Some("ownerBlocked"),
                "{what} owner, the answer of the write `{kind}`"
            );
            let read = call(&built, Some(Who::Admin), "GET", SERVER, None).await;
            assert_eq!(
                write.json()["ingestBlockedReason"],
                read.json()["ingestBlockedReason"],
                "{what} / {kind}: the write and the read agree"
            );
        }
        built.exec_sql("qa-eux2", back).await;
    }
    // the owner restored: the answer of a pause is the pause again
    let write = call(
        &built,
        Some(Who::Admin),
        "PUT",
        pause,
        Some(r#"{"platformPaused":true}"#),
    )
    .await;
    assert_eq!(
        write.json()["ingestBlockedReason"].as_str(),
        Some("platformPaused")
    );
}
