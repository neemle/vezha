//! VEZHA-35 PG2c-3: the differential of the readers this slice moves, recorded on the code BEFORE the move (`c6db15e4`, the QA-approved
//! PG2c-2 tip) and committed as `qa_pg2c3_xdiff_matrix.txt`; the tip runs the SAME file against that transcript, so a line that changes
//! is a line this slice owns (TESTING.md `## VEZHA-35 PG2c-3` lists every one). It uses nothing of the repository's ports: only HTTP,
//! the tick of the session watchdog and the database of a probe connection, so the identical file compiles on both trees.
//!
//! What it covers, for the nine callers of `qa_pg2c2_xdiff` (anonymous, platform admin, owner, cluster Admin, Manager, Viewer,
//! outsider, blocked, deleted):
//!
//! * the ACCOUNT STANDING read of every authenticated request (`read_account_standing`, behind `require_user`: deleted 403
//!   `0x00010016`, blocked 403 `0x00010017`, paused 403 `0x00010029` but for a platform admin and for `GET /api/auth/me`) on a sample
//!   of the routes of every family (the cluster routes, the process favourites and the notification channels, whose cluster read is the
//!   third item of the PG2c-2 QA's F-2, the platform admin's own routes);
//! * the four reads of the platform admin's routes that asked the same question about a TARGET user (`owner_standing::read_user`): the
//!   geo block of a user (the existence check), the role change (the read before the identity provider and the peer-admin guard), block,
//!   unblock and delete of a customer (`customer_is_actionable` and the peer-admin guard);
//! * the watchdog's tick (`session_tick_outcome_within`: the verdict, whether the tick was answered, whether the stored platform-admin
//!   flag was withdrawn) of the three kinds of session.
//!
//! Situations (set and undo SQL on a probe connection): the fixture, every account paused / blocked / deleted / all three marks, one
//! account only (the Viewer paused, the platform admin paused: exempt, the owner blocked), the blocked and the deleted account restored,
//! the cluster's maker deleted, a platform admin who is no longer one in the table (a session that captured the claim), a SECOND platform
//! admin (the owner is stored as one: the peer-admin guard of block, delete and role change). Writes are undone after every request (the
//! account marks and the geo blocks saved and restored), so no line depends on the caller before it. `QA_PG2C3_OUT=<file>` names the
//! transcript to write instead of comparing.

use std::fmt::Write as _;
use std::time::Duration;

use futures_util::FutureExt;
use uuid::Uuid;

use super::{Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call};
use crate::http::auth_support::AuthContext;
use crate::http::ws_session::{SessionRecheck, session_tick_outcome_within};

const MATRIX_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/src/http_characterization_alerts_tests/qa_pg2c3_xdiff_matrix.txt"
);

const CALLERS: [(&str, Option<Who>, &str); 9] = [
    ("anonymous", None, ""),
    ("platform-admin", Some(Who::Admin), "platform_admin_user_id"),
    ("owner", Some(Who::Owner), "owner_user_id"),
    ("cluster-admin", Some(Who::ClusterAdmin), "admin_user_id"),
    ("manager", Some(Who::Manager), "manager_user_id"),
    ("viewer", Some(Who::Viewer), "user_id"),
    ("outsider", Some(Who::Outsider), "outsider_user_id"),
    ("blocked", Some(Who::Blocked), "blocked_user_id"),
    ("deleted", Some(Who::Deleted), "deleted_user_id"),
];

/// `(label, method, path with {c} {s} {viewer} {padmin} {owner} {blocked} {deleted} {unknown}, body, writes)`. A route that writes is
/// followed by the restore of the account marks and of the geo blocks.
type Route = (
    &'static str,
    &'static str,
    &'static str,
    Option<&'static str>,
    bool,
);

const REST_ROUTES: &[Route] = &[
    // -- the standing read behind every authenticated request --
    ("me", "GET", "/api/auth/me", None, false),
    ("clusters", "GET", "/api/clusters", None, false),
    ("cluster", "GET", "/api/clusters/{c}", None, false),
    ("servers", "GET", "/api/clusters/{c}/servers", None, false),
    ("members", "GET", "/api/clusters/{c}/members", None, false),
    (
        "cluster-update",
        "PUT",
        "/api/clusters/{c}",
        Some(r#"{"name":"qa-same-cluster"}"#),
        false,
    ),
    (
        "alert-rules",
        "GET",
        "/api/clusters/{c}/alert-rules",
        None,
        false,
    ),
    // -- the favourites and the notification channels: the cluster read of the F-2 of the PG2c-2 QA --
    (
        "favourites-list",
        "GET",
        "/api/clusters/{c}/process-favorites",
        None,
        false,
    ),
    (
        "favourites-list-unknown-cluster",
        "GET",
        "/api/clusters/{unknown}/process-favorites",
        None,
        false,
    ),
    (
        "favourites-create-unknown-cluster",
        "POST",
        "/api/clusters/{unknown}/process-favorites",
        Some(r#"{"clusterId":"{unknown}","cmdlinePattern":"nginx","displayName":"nginx"}"#),
        false,
    ),
    (
        "channels-list",
        "GET",
        "/api/clusters/{c}/notification-channels",
        None,
        false,
    ),
    (
        "channels-list-unknown-cluster",
        "GET",
        "/api/clusters/{unknown}/notification-channels",
        None,
        false,
    ),
    (
        "padmin-users",
        "GET",
        "/api/platform-admin/users",
        None,
        false,
    ),
    (
        "padmin-customers",
        "GET",
        "/api/platform-admin/customers",
        None,
        false,
    ),
    // -- the existence check of the geo block of a user (`owner_standing::read_user`) --
    (
        "geo-block-viewer",
        "POST",
        "/api/platform-admin/geo-blocks/by-user",
        Some(r#"{"userId":"{viewer}","level":"Country","code":"US"}"#),
        true,
    ),
    (
        "geo-block-deleted-user",
        "POST",
        "/api/platform-admin/geo-blocks/by-user",
        Some(r#"{"userId":"{deleted}","level":"Country","code":"DE"}"#),
        true,
    ),
    (
        "geo-block-unknown-user",
        "POST",
        "/api/platform-admin/geo-blocks/by-user",
        Some(r#"{"userId":"{unknown}","level":"Country","code":"FR"}"#),
        true,
    ),
    // -- the role change: the read before the identity provider and the peer-admin guard --
    (
        "role-viewer",
        "PUT",
        "/api/platform-admin/users/{viewer}/role",
        Some(r#"{"isPlatformAdmin":true}"#),
        true,
    ),
    (
        "role-owner",
        "PUT",
        "/api/platform-admin/users/{owner}/role",
        Some(r#"{"isPlatformAdmin":true}"#),
        true,
    ),
    (
        "role-self",
        "PUT",
        "/api/platform-admin/users/{padmin}/role",
        Some(r#"{"isPlatformAdmin":true}"#),
        true,
    ),
    (
        "role-deleted-user",
        "PUT",
        "/api/platform-admin/users/{deleted}/role",
        Some(r#"{"isPlatformAdmin":true}"#),
        true,
    ),
    (
        "role-unknown-user",
        "PUT",
        "/api/platform-admin/users/{unknown}/role",
        Some(r#"{"isPlatformAdmin":true}"#),
        true,
    ),
    // -- block, unblock and delete of a customer: `customer_is_actionable` and the peer-admin guard --
    (
        "block-viewer",
        "POST",
        "/api/platform-admin/customers/{viewer}/block",
        None,
        true,
    ),
    (
        "block-owner",
        "POST",
        "/api/platform-admin/customers/{owner}/block",
        None,
        true,
    ),
    (
        "block-deleted",
        "POST",
        "/api/platform-admin/customers/{deleted}/block",
        None,
        true,
    ),
    (
        "block-unknown",
        "POST",
        "/api/platform-admin/customers/{unknown}/block",
        None,
        true,
    ),
    (
        "unblock-blocked",
        "POST",
        "/api/platform-admin/customers/{blocked}/unblock",
        None,
        true,
    ),
    (
        "unblock-viewer",
        "POST",
        "/api/platform-admin/customers/{viewer}/unblock",
        None,
        true,
    ),
    (
        "unblock-unknown",
        "POST",
        "/api/platform-admin/customers/{unknown}/unblock",
        None,
        true,
    ),
    (
        "delete-viewer",
        "DELETE",
        "/api/platform-admin/customers/{viewer}",
        None,
        true,
    ),
    (
        "delete-owner",
        "DELETE",
        "/api/platform-admin/customers/{owner}",
        None,
        true,
    ),
    (
        "delete-deleted",
        "DELETE",
        "/api/platform-admin/customers/{deleted}",
        None,
        true,
    ),
    (
        "delete-unknown",
        "DELETE",
        "/api/platform-admin/customers/{unknown}",
        None,
        true,
    ),
];

struct Situation {
    label: &'static str,
    set: &'static str,
    undo: &'static str,
}

/// After a situation and after a request that writes: the account marks as the fixture made them and the geo blocks it held.
const RESTORE: &str = "UPDATE app_users a SET is_admin = q.is_admin, blocked_at = q.blocked_at, deleted_at = q.deleted_at, \
    platform_paused = q.platform_paused FROM qa_users q WHERE q.id = a.id; \
    DELETE FROM geo_blocks WHERE id NOT IN (SELECT id FROM qa_geo)";

const SITUATIONS: &[Situation] = &[
    Situation {
        label: "fixture",
        set: "",
        undo: "",
    },
    Situation {
        label: "everyone-paused",
        set: "UPDATE app_users SET platform_paused = TRUE WHERE id IN ({all})",
        undo: RESTORE,
    },
    Situation {
        label: "everyone-blocked",
        set: "UPDATE app_users SET blocked_at = NOW() WHERE id IN ({all})",
        undo: RESTORE,
    },
    Situation {
        label: "everyone-deleted",
        set: "UPDATE app_users SET deleted_at = NOW() WHERE id IN ({all})",
        undo: RESTORE,
    },
    Situation {
        label: "everyone-deleted-blocked-and-paused",
        set: "UPDATE app_users SET deleted_at = NOW(), blocked_at = NOW(), platform_paused = TRUE WHERE id IN ({all})",
        undo: RESTORE,
    },
    Situation {
        label: "everyone-blocked-and-paused",
        set: "UPDATE app_users SET blocked_at = NOW(), platform_paused = TRUE WHERE id IN ({all})",
        undo: RESTORE,
    },
    Situation {
        label: "viewer-paused",
        set: "UPDATE app_users SET platform_paused = TRUE WHERE id = '{viewer}'",
        undo: RESTORE,
    },
    Situation {
        label: "platform-admin-paused",
        set: "UPDATE app_users SET platform_paused = TRUE WHERE id = '{padmin}'",
        undo: RESTORE,
    },
    Situation {
        label: "owner-blocked",
        set: "UPDATE app_users SET blocked_at = NOW() WHERE id = '{owner}'",
        undo: RESTORE,
    },
    Situation {
        label: "blocked-user-restored",
        set: "UPDATE app_users SET blocked_at = NULL WHERE id = '{blocked}'",
        undo: RESTORE,
    },
    Situation {
        label: "deleted-user-restored",
        set: "UPDATE app_users SET deleted_at = NULL WHERE id = '{deleted}'",
        undo: RESTORE,
    },
    Situation {
        label: "maker-deleted",
        set: "UPDATE app_users SET deleted_at = NOW() WHERE id = '{owner}'",
        undo: RESTORE,
    },
    Situation {
        label: "platform-admin-stored-as-ordinary-user",
        set: "UPDATE app_users SET is_admin = FALSE WHERE id = '{padmin}'",
        undo: RESTORE,
    },
    Situation {
        label: "owner-stored-as-second-platform-admin",
        set: "UPDATE app_users SET is_admin = TRUE WHERE id = '{owner}'",
        undo: RESTORE,
    },
];

fn refusal(body: &[u8]) -> String {
    match serde_json::from_slice::<serde_json::Value>(body) {
        Ok(value) => format!(
            "{} {:?}",
            value.get("code").and_then(|c| c.as_str()).unwrap_or("-"),
            value.get("error").and_then(|c| c.as_str()).unwrap_or("-")
        ),
        Err(_) => format!(
            "body {:?}",
            String::from_utf8_lossy(&body[..body.len().min(60)])
        ),
    }
}

fn expand(template: &str, subs: &[(&str, &str)]) -> String {
    let mut out = template.to_string();
    for (key, value) in subs {
        out = out.replace(&format!("{{{key}}}"), value);
    }
    out
}

fn id(built: &Built, key: &str) -> String {
    built
        .fixture
        .as_ref()
        .expect("a database app")
        .id(key)
        .to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_pg2c3_the_account_standing_reads_answer_the_same_before_and_after_the_move() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let probe = crate::connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "qa-pg2c3-xdiff",
    )
    .await
    .expect("a probe");
    probe
        .batch_execute(
            "CREATE TEMP TABLE qa_users AS SELECT id, is_admin, blocked_at, deleted_at, platform_paused FROM app_users; \
             CREATE TEMP TABLE qa_geo AS SELECT id FROM geo_blocks",
        )
        .await
        .expect("save the account marks");
    let state = built.app.state.clone();
    let c = id(&built, "cluster_id");
    let s = id(&built, "server_id");
    let viewer = id(&built, "user_id");
    let padmin = id(&built, "platform_admin_user_id");
    let owner = id(&built, "owner_user_id");
    let blocked = id(&built, "blocked_user_id");
    let deleted = id(&built, "deleted_user_id");
    let unknown = Uuid::new_v4().to_string();
    let all = CALLERS
        .iter()
        .filter(|(_, _, key)| !key.is_empty())
        .map(|(_, _, key)| format!("'{}'", id(&built, key)))
        .collect::<Vec<_>>()
        .join(", ");
    let sql_subs = [
        ("all", all.as_str()),
        ("viewer", viewer.as_str()),
        ("padmin", padmin.as_str()),
        ("owner", owner.as_str()),
        ("blocked", blocked.as_str()),
        ("deleted", deleted.as_str()),
    ];
    let mut names: Vec<(String, String)> = vec![
        (c.clone(), "cluster-A".into()),
        (s.clone(), "server-A".into()),
        (unknown.clone(), "unknown-id".into()),
    ];
    for (label, _, key) in CALLERS {
        if !key.is_empty() {
            names.push((id(&built, key), label.to_string()));
        }
    }
    let show = |text: &str| -> String {
        let mut shown = text.to_string();
        for (uuid, name) in &names {
            shown = shown.replace(uuid, &format!("<{name}>"));
        }
        shown
    };
    let subs = [
        ("c", c.as_str()),
        ("s", s.as_str()),
        ("viewer", viewer.as_str()),
        ("padmin", padmin.as_str()),
        ("owner", owner.as_str()),
        ("blocked", blocked.as_str()),
        ("deleted", deleted.as_str()),
        ("unknown", unknown.as_str()),
    ];

    let mut out = String::new();
    let mut requests = 0;
    for situation in SITUATIONS {
        if !situation.set.is_empty() {
            probe
                .batch_execute(&expand(situation.set, &sql_subs))
                .await
                .unwrap_or_else(|e| panic!("{}: {e}", situation.label));
        }
        // 1. REST
        for &(route, method, path, body, writes) in REST_ROUTES {
            let url = expand(path, &subs);
            let body = body.map(|b| expand(b, &subs));
            for (caller, who, _) in CALLERS {
                requests += 1;
                let outcome =
                    std::panic::AssertUnwindSafe(call(&built, who, method, &url, body.as_deref()))
                        .catch_unwind()
                        .await;
                let line = match outcome {
                    Ok(response) => {
                        let status = response.status;
                        let detail = if status.is_success() {
                            "ok".to_string()
                        } else {
                            show(&format!(
                                "{} retry-after={}",
                                refusal(response.text().as_bytes()),
                                response.header("retry-after").unwrap_or("-")
                            ))
                        };
                        format!("{} {detail}", status.as_u16())
                    }
                    Err(_) => "PANIC".to_string(),
                };
                let _ = writeln!(
                    out,
                    "{} | rest {route} | {caller} | {line}",
                    situation.label
                );
                if writes {
                    // (the situation's own marks come back after the write: the restore resets them to the fixture's, so a write
                    // route's transcript lines of the rest of this situation are those of the fixture's marks: it is the same
                    // for both trees, and the marks of the situation are set again below)
                    let _ = probe.batch_execute(RESTORE).await;
                    if !situation.set.is_empty() {
                        let _ = probe
                            .batch_execute(&expand(situation.set, &sql_subs))
                            .await;
                    }
                }
            }
        }
        // 2. the watchdog's tick of the three kinds of session
        for (caller, who, key) in CALLERS {
            if who.is_none() {
                continue;
            }
            let auth = AuthContext {
                user_id: id(&built, key).parse().expect("a uuid"),
                is_admin: who == Some(Who::Admin),
            };
            let server: Uuid = s.parse().expect("a uuid");
            let kinds = [
                ("platform-admin", SessionRecheck::PlatformAdmin),
                (
                    "remote-control",
                    SessionRecheck::RemoteControl {
                        server_id: server,
                        auth: auth.clone(),
                    },
                ),
                (
                    "server-access",
                    SessionRecheck::ServerAccess {
                        server_id: server,
                        auth: auth.clone(),
                        full_command_lines: None,
                    },
                ),
                (
                    "admin-history",
                    SessionRecheck::AdminHistory {
                        server_id: server,
                        auth: auth.clone(),
                    },
                ),
            ];
            for (kind, recheck) in kinds {
                requests += 1;
                let outcome = std::panic::AssertUnwindSafe(session_tick_outcome_within(
                    &state,
                    auth.user_id,
                    &recheck,
                    Duration::from_secs(60),
                ))
                .catch_unwind()
                .await;
                let outcome = match outcome {
                    Ok(outcome) => format!("{outcome:?}"),
                    Err(_) => "PANIC".to_string(),
                };
                let _ = writeln!(
                    out,
                    "{} | tick {kind} | {caller} | {outcome}",
                    situation.label
                );
            }
        }
        if !situation.undo.is_empty() {
            probe
                .batch_execute(&expand(situation.undo, &sql_subs))
                .await
                .unwrap_or_else(|e| panic!("undo {}: {e}", situation.label));
        }
    }
    eprintln!(
        "qa pg2c3 xdiff: {requests} requests and ticks, {} lines",
        out.lines().count()
    );
    if let Ok(path) = std::env::var("QA_PG2C3_OUT") {
        std::fs::write(&path, &out).expect("write the transcript");
        return;
    }
    // The committed transcript is the one of the code BEFORE PG2c-3 (`c6db15e4`): a line that differs is a line this slice owns.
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
