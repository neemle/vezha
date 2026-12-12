//! VEZHA-35 PG2c-3 QA (independent): a SEEDED differential of the readers PG2c-3 moves, written by the reviewer and recorded on the code
//! BEFORE the move (`c6db15e4`) as `qa_pg2c3qa_xdiff_matrix.txt`; the tip runs the same file against that transcript. Like the author's
//! `qa_pg2c3_xdiff` it uses nothing of the ports (HTTP, the watchdog's tick and a probe connection), so the identical file compiles on
//! both trees. What differs from the author's: instead of 14 hand-made situations the marks of every caller are drawn at RANDOM per
//! seed (deleted 15 %, blocked 20 %, paused 25 %, the stored platform-admin flag flipped 10 %, independently, so every combination
//! occurs), a random sample of (route, caller) pairs is asked in each, and every kind of tick for four random callers.
//! `QA_PG2C3QA_BASE=<n>` moves the seeds (another sample of the same space), `QA_PG2C3QA_OUT=<file>` writes the transcript instead of
//! comparing it.

use std::fmt::Write as _;
use std::time::Duration;

use futures_util::FutureExt;
use uuid::Uuid;

use super::{Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call};
use crate::http::auth_support::AuthContext;
use crate::http::ws_session::{SessionRecheck, session_tick_outcome_within};

const MATRIX_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/src/http_characterization_alerts_tests/qa_pg2c3qa_xdiff_matrix.txt"
);
const SEEDS: u64 = 40;
const REQUESTS_PER_SEED: usize = 40;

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

/// `(label, method, path, body, writes)`; placeholders `{c} {s} {viewer} {padmin} {owner} {blocked} {deleted} {unknown}`.
type Route = (
    &'static str,
    &'static str,
    &'static str,
    Option<&'static str>,
    bool,
);

const ROUTES: &[Route] = &[
    ("me", "GET", "/api/auth/me", None, false),
    ("clusters", "GET", "/api/clusters", None, false),
    ("cluster", "GET", "/api/clusters/{c}", None, false),
    ("servers", "GET", "/api/clusters/{c}/servers", None, false),
    ("server", "GET", "/api/servers/{s}", None, false),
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
    (
        "favourites-list",
        "GET",
        "/api/clusters/{c}/process-favorites",
        None,
        false,
    ),
    (
        "favourites-list-unknown",
        "GET",
        "/api/clusters/{unknown}/process-favorites",
        None,
        false,
    ),
    (
        "favourites-create-unknown",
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
        "channels-list-unknown",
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
    (
        "geo-viewer",
        "POST",
        "/api/platform-admin/geo-blocks/by-user",
        Some(r#"{"userId":"{viewer}","level":"Country","code":"US"}"#),
        true,
    ),
    (
        "geo-unknown",
        "POST",
        "/api/platform-admin/geo-blocks/by-user",
        Some(r#"{"userId":"{unknown}","level":"Country","code":"FR"}"#),
        true,
    ),
    (
        "geo-deleted",
        "POST",
        "/api/platform-admin/geo-blocks/by-user",
        Some(r#"{"userId":"{deleted}","level":"Country","code":"DE"}"#),
        true,
    ),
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
        "role-deleted",
        "PUT",
        "/api/platform-admin/users/{deleted}/role",
        Some(r#"{"isPlatformAdmin":true}"#),
        true,
    ),
    (
        "role-unknown",
        "PUT",
        "/api/platform-admin/users/{unknown}/role",
        Some(r#"{"isPlatformAdmin":true}"#),
        true,
    ),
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
        "delete-unknown",
        "DELETE",
        "/api/platform-admin/customers/{unknown}",
        None,
        true,
    ),
];

/// The account marks and the geo blocks as the fixture made them.
const RESTORE: &str = "UPDATE app_users a SET is_admin = q.is_admin, blocked_at = q.blocked_at, deleted_at = q.deleted_at, \
    platform_paused = q.platform_paused FROM qa_users q WHERE q.id = a.id; \
    DELETE FROM geo_blocks WHERE id NOT IN (SELECT id FROM qa_geo)";

/// xorshift64*: no dependency, the same on both trees.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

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
async fn qa_pg2c3qa_random_marks_answer_the_same_before_and_after_the_move() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let probe = crate::connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "qa-pg2c3qa-xdiff",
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
    let base: u64 = std::env::var("QA_PG2C3QA_BASE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1000);

    let mut out = String::new();
    let mut requests = 0usize;
    for seed in base..base + SEEDS {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        for _ in 0..8 {
            rng.next();
        }
        // the marks of this seed: every caller independently
        let mut set = String::new();
        let mut summary = String::new();
        for (label, who, key) in CALLERS {
            if who.is_none() {
                continue;
            }
            let (deleted_mark, blocked_mark, paused, flip) = (
                rng.chance(15),
                rng.chance(20),
                rng.chance(25),
                rng.chance(10),
            );
            let uid = id(&built, key);
            let mut parts = Vec::new();
            if deleted_mark {
                parts.push("deleted_at = NOW()");
            }
            if blocked_mark {
                parts.push("blocked_at = NOW()");
            }
            if paused {
                parts.push("platform_paused = TRUE");
            }
            if flip {
                parts.push("is_admin = NOT is_admin");
            }
            if !parts.is_empty() {
                let _ = write!(
                    set,
                    "UPDATE app_users SET {} WHERE id = '{uid}'; ",
                    parts.join(", ")
                );
            }
            let _ = write!(
                summary,
                " {label}={}{}{}{}",
                u8::from(deleted_mark),
                u8::from(blocked_mark),
                u8::from(paused),
                u8::from(flip)
            );
        }
        let _ = writeln!(
            out,
            "seed {seed} marks (deleted blocked paused flipped):{summary}"
        );
        if !set.is_empty() {
            probe
                .batch_execute(&set)
                .await
                .unwrap_or_else(|e| panic!("seed {seed}: {e}"));
        }
        // a random sample of (route, caller) pairs
        for _ in 0..REQUESTS_PER_SEED {
            let (route, method, path, body, writes) = ROUTES[rng.below(ROUTES.len())];
            let (caller, who, _) = CALLERS[rng.below(CALLERS.len())];
            let url = expand(path, &subs);
            let body = body.map(|b| expand(b, &subs));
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
            let _ = writeln!(out, "seed {seed} | rest {route} | {caller} | {line}");
            if writes {
                let _ = probe.batch_execute(RESTORE).await;
                if !set.is_empty() {
                    let _ = probe.batch_execute(&set).await;
                }
            }
        }
        // every kind of tick for four random callers
        for _ in 0..4 {
            let (caller, who, key) = CALLERS[1 + rng.below(CALLERS.len() - 1)];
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
                let _ = writeln!(out, "seed {seed} | tick {kind} | {caller} | {outcome}");
            }
        }
        probe
            .batch_execute(RESTORE)
            .await
            .unwrap_or_else(|e| panic!("undo seed {seed}: {e}"));
    }
    eprintln!(
        "qa pg2c3qa xdiff: {requests} requests and ticks, {} lines",
        out.lines().count()
    );
    if let Ok(path) = std::env::var("QA_PG2C3QA_OUT") {
        std::fs::write(&path, &out).expect("write the transcript");
        return;
    }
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
        "the transcript differs from the one recorded on c6db15e4 ({} lines recorded, {} now); first differences (recorded, now): {different:#?}",
        recorded.len(),
        now.len()
    );
}
