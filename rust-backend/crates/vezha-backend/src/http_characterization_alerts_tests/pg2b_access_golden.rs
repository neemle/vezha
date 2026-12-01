//! VEZHA-35 PG2b: the golden of the cluster ACCESS paths, written BEFORE the access helpers (`get_caller_cluster_role_db`,
//! `has_cluster_access_db`, `get_member_role_db`, `cluster_hidden_from_caller_db`, `require_may_modify_cluster_object_db`) and the
//! eight `SELECT owner_id FROM clusters WHERE id = $1` lookups of `http/clusters.rs` and `http/alerts.rs` left the handlers for the
//! `ClusterAccess` and `ClusterDirectory` ports, and kept unchanged after it.
//!
//! The suites around this one pin the role matrices of the fixture's cluster (`vezha105`, `vezha125`, the snapshot suites, and
//! `cluster_owner_deleted_tests` for the helpers themselves). What a change of WHERE those reads live could alter without any of them
//! noticing is the answer for a cluster that is not the plain fixture one, for every kind of caller, on the routes that call a helper or
//! make a lookup:
//!
//! * a cluster nobody has (the route's own 404, or the refusal that comes first: a deleted cluster is the same thing);
//! * a cluster whose maker is another user and whose optional columns are all NULL (`bare`) or all filled (`full`);
//! * a cluster whose owner is DELETED (the members' answer is the non-member's, a platform admin still sees it), and one whose owner is
//!   BLOCKED (nothing changes for the members);
//! * a cluster that CHANGES HANDS (the new maker is the owner at once, the old one is not: nothing is remembered);
//! * the legacy `cluster_access_grants` table, absent (the baseline: a deployment that never had it) and present (a grant holder acts as
//!   the owner);
//! * the DELETE of a cluster (the owner lookup 301): one fresh cluster per caller.
//!
//! The test prints a TRANSCRIPT, one block per request: the answer (status, `Retry-After`, the body with every id replaced by its
//! label), the counters of the rows a request may write (what a refusal must leave as it found it) and the log lines the BACKEND wrote
//! while it ran (every level down to `debug`, scrubbed and sorted). It is compared with `pg2b_access_golden.txt`, which was recorded on the
//! code BEFORE the move (the tip of PG2a with the small fixes of this slice) and is the same after it. `VEZHA_PG2B_GOLDEN_OUT` names a file
//! the transcript is written to (it is how the golden was recorded); a difference prints the first lines that differ.

use std::fmt::Write as _;

use axum::http::StatusCode;
use uuid::Uuid;

use super::qa_pg2a_diff::scrub;
use super::{
    Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call, world_id,
};
use crate::auth_db_outage_tests::LogBuffer;

const GOLDEN_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/src/http_characterization_alerts_tests/pg2b_access_golden.txt"
);

const CALLERS: [(&str, Option<Who>); 7] = [
    ("anonymous", None),
    ("platform-admin", Some(Who::Admin)),
    ("owner", Some(Who::Owner)),
    ("cluster-admin", Some(Who::ClusterAdmin)),
    ("manager", Some(Who::Manager)),
    ("viewer", Some(Who::Viewer)),
    ("outsider", Some(Who::Outsider)),
];

/// `(label, method, path under the cluster, body)`: `{m}` is a user that is no member, `{n}` a number unique to the request.
const ROUTES: [(&str, &str, &str, Option<&str>); 16] = [
    ("my-role", "GET", "my-role", None),
    ("members", "GET", "members", None),
    ("invitations", "GET", "invitations", None),
    ("audit", "GET", "audit", None),
    ("servers", "GET", "servers", None),
    ("stats", "GET", "stats", None),
    ("rules", "GET", "alert-rules", None),
    ("incidents", "GET", "incidents", None),
    ("groups", "GET", "alert-rule-groups", None),
    (
        "group-create",
        "POST",
        "alert-rule-groups",
        Some(r#"{"clusterId":"{c}","name":"golden {n}","cooldownSeconds":120}"#),
    ),
    ("favourites", "GET", "process-favorites", None),
    (
        "favourite-create",
        "POST",
        "process-favorites",
        Some(r#"{"clusterId":"{c}","cmdlinePattern":"golden-{n}","displayName":"golden"}"#),
    ),
    ("generate-otp", "POST", "servers/generate-otp", None),
    ("rename", "PUT", "", Some(r#"{"name":"golden {n}"}"#)),
    ("member-remove", "DELETE", "members/{m}", None),
    (
        "member-role",
        "PUT",
        "members/{m}",
        Some(r#"{"role":"Viewer"}"#),
    ),
];

/// The client address of a request is the harness's process-wide counter (`10.0.N.M`: every test of the process draws from it), so it
/// differs from one run to the next in a parallel tier: the audit rows that carry it print `<ip>` instead.
fn scrub_addresses(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("10.0.") {
        out.push_str(&rest[..at]);
        let tail = &rest[at + 5..];
        let numbers = tail
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(tail.len());
        let address = &tail[..numbers];
        if address.split('.').count() == 2 && address.split('.').all(|n| !n.is_empty()) {
            out.push_str("<ip>");
            rest = &tail[numbers..];
        } else {
            out.push_str("10.0.");
            rest = tail;
        }
    }
    out.push_str(rest);
    out
}

struct Golden {
    text: String,
    /// `(id, name)`: every id the transcript may print, by the name it is shown under.
    names: Vec<(String, String)>,
    probe: tokio_postgres::Client,
    requests: usize,
}

impl Golden {
    fn name(&mut self, id: &str, name: &str) {
        self.names.push((id.to_string(), name.to_string()));
    }

    fn show(&self, text: &str) -> String {
        let mut shown = text.to_string();
        for (id, name) in &self.names {
            shown = shown.replace(id, &format!("<{name}>"));
        }
        let mut shown = scrub_addresses(&scrub(&shown));
        // the code of a join OTP is random
        while let Some(at) = shown.find("\"otp\":\"") {
            let start = at + "\"otp\":\"".len();
            let Some(len) = shown[start..].find('"') else {
                break;
            };
            shown.replace_range(at..start + len + 1, "\"otp\":<otp>");
        }
        shown
    }

    async fn sql(&self, sql: &str) {
        self.probe
            .batch_execute(sql)
            .await
            .unwrap_or_else(|e| panic!("`{sql}`: {e}"));
    }

    /// The rows a request of these routes may write.
    async fn counters(&self) -> String {
        self.probe
            .query_one(
                "SELECT (SELECT count(*) FROM clusters)::text || ' clusters, ' || \
                 (SELECT count(*) FROM cluster_members)::text || ' members, ' || \
                 (SELECT count(*) FROM audit_log)::text || ' audit, ' || \
                 (SELECT count(*) FROM alert_rule_groups)::text || ' groups, ' || \
                 (SELECT count(*) FROM process_favorites)::text || ' favourites, ' || \
                 (SELECT count(*) FROM cluster_join_otps)::text || ' join otps, ' || \
                 coalesce((SELECT string_agg(name, '|' ORDER BY name) FROM clusters WHERE name LIKE 'golden%'), '-')",
                &[],
            )
            .await
            .map(|row| row.get::<_, Option<String>>(0).unwrap_or_default())
            .unwrap_or_else(|e| format!("counters: {e}"))
    }

    async fn request(
        &mut self,
        built: &Built,
        label: &str,
        who: Option<Who>,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) {
        let buffer = LogBuffer::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(buffer.clone())
            .with_ansi(false)
            .without_time()
            .with_max_level(tracing::Level::DEBUG)
            .finish();
        let response = {
            let _guard = tracing::subscriber::set_default(subscriber);
            call(built, who, method, path, body).await
        };
        let mut logs: Vec<String> = buffer
            .text()
            .lines()
            // (the `client_ip` warning of a request with no peer address is one line per process: not a thing of the route)
            .filter(|line| {
                line.contains("vezha_backend") && !line.contains("vezha_backend::client_ip")
            })
            .map(|line| self.show(line))
            .collect();
        logs.sort();
        let status: StatusCode = response.status;
        let counters = self.counters().await;
        // an error is printed whole; a success is its length, a hash of the scrubbed text and the first 200 characters (the lists are
        // long: every member of a cluster, every row of the audit)
        let body = self.show(&response.text());
        let shown_body = if status.is_success() && body.len() > 240 {
            let hash = body.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| {
                (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
            });
            format!(
                "{} bytes, fnv {hash:016x}, {}...",
                body.len(),
                body.chars().take(200).collect::<String>()
            )
        } else {
            body
        };
        let _ = writeln!(
            self.text,
            "{label} | {status} | retry-after={} | body={shown_body}",
            response.header("retry-after").unwrap_or("-"),
        );
        let _ = writeln!(self.text, "    rows: {counters}");
        for line in logs {
            let _ = writeln!(self.text, "    log: {line}");
        }
        self.requests += 1;
    }

    /// Every route as every caller on `cluster`.
    async fn scenario(&mut self, built: &Built, name: &str, cluster: &str) {
        let _ = writeln!(self.text, "\n=== {name}");
        let stranger = Uuid::new_v4().to_string();
        for (route, method, path, body) in ROUTES {
            for (caller, who) in CALLERS {
                let n = self.requests;
                let path = format!("/api/clusters/{cluster}/{path}")
                    .replace("{m}", &stranger)
                    .trim_end_matches('/')
                    .to_string();
                let body = body.map(|b| b.replace("{c}", cluster).replace("{n}", &format!("{n}")));
                let label = format!("{name} / {route} / {caller}");
                self.request(built, &label, who, method, &path, body.as_deref())
                    .await;
            }
        }
    }

    async fn insert_cluster(&mut self, name: &str, maker: &str, full: bool) -> String {
        let id = Uuid::new_v4().to_string();
        let sql = if full {
            format!(
                "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds, metric_window_config_json, \
                 selected_charts_json, enabled_collectors_json) VALUES ('{id}', '{maker}', 'golden {name}', 600, '{{}}', '[\"cpu\"]', '[\"cpu\",\"mem\"]')"
            )
        } else {
            format!(
                "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{id}', '{maker}', 'golden {name}', 90)"
            )
        };
        self.sql(&sql).await;
        self.name(&id, name);
        id
    }

    async fn add_members(&self, cluster: &str, admin: &str, manager: &str, viewer: &str) {
        self.sql(&format!(
            "INSERT INTO cluster_members (cluster_id, user_id, role) VALUES \
             ('{cluster}', '{admin}', 'Admin'), ('{cluster}', '{manager}', 'Manager'), ('{cluster}', '{viewer}', 'Viewer')"
        ))
        .await;
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_access_paths_answer_the_same_before_and_after_the_access_port() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let probe = crate::connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "pg2b-golden",
    )
    .await
    .expect("a probe");
    let mut golden = Golden {
        text: String::new(),
        names: Vec::new(),
        probe,
        requests: 0,
    };
    let fixture = built.fixture.as_ref().expect("a database app");
    for (id, label) in &fixture.labels {
        golden.name(
            &id.to_string(),
            label.trim_matches(|c| c == '<' || c == '>'),
        );
    }
    let owner = world_id(&built, "owner_user_id");
    let admin = world_id(&built, "admin_user_id");
    let manager = world_id(&built, "manager_user_id");
    let viewer = world_id(&built, "user_id");
    let outsider = world_id(&built, "outsider_user_id");
    let fixture_cluster = world_id(&built, "cluster_id");

    // 1. the fixture's own cluster, as the snapshot suites have it
    golden
        .scenario(&built, "the fixture cluster", &fixture_cluster)
        .await;

    // 2. a cluster nobody has
    let nobody = Uuid::new_v4().to_string();
    golden.name(&nobody, "no-such-cluster");
    golden.scenario(&built, "an unknown cluster", &nobody).await;

    // 3. a cluster of another maker with every optional column NULL, and one with every optional column filled
    let bare = golden.insert_cluster("bare", &outsider, false).await;
    golden.add_members(&bare, &admin, &manager, &viewer).await;
    golden.scenario(&built, "a bare cluster", &bare).await;
    let full = golden.insert_cluster("full", &outsider, true).await;
    golden.add_members(&full, &admin, &manager, &viewer).await;
    golden.scenario(&built, "a full cluster", &full).await;

    // 4. a cluster whose maker is a deleted account (members and the maker's own cluster rows stay), then a blocked one
    let ghost = Uuid::new_v4().to_string();
    golden.name(&ghost, "ghost");
    golden
        .sql(&format!(
            "INSERT INTO app_users (id, email, password, name, is_admin) VALUES ('{ghost}', 'ghost@golden.test', 'x', 'ghost', false)"
        ))
        .await;
    let dead = golden.insert_cluster("of-a-ghost", &ghost, false).await;
    golden.add_members(&dead, &admin, &manager, &viewer).await;
    golden
        .scenario(&built, "a cluster of a live owner", &dead)
        .await;
    golden
        .sql(&format!(
            "UPDATE app_users SET blocked_at = NOW() WHERE id = '{ghost}'"
        ))
        .await;
    golden
        .scenario(&built, "a cluster of a blocked owner", &dead)
        .await;
    golden
        .sql(&format!(
            "UPDATE app_users SET blocked_at = NULL, deleted_at = NOW() WHERE id = '{ghost}'"
        ))
        .await;
    golden
        .scenario(&built, "a cluster of a deleted owner", &dead)
        .await;
    golden
        .sql(&format!(
            "UPDATE app_users SET deleted_at = NULL WHERE id = '{ghost}'"
        ))
        .await;
    golden
        .scenario(&built, "a cluster of an owner that is back", &dead)
        .await;

    // 5. a cluster that changes hands: the manager is its maker from now on, the outsider is not
    let heir = golden.insert_cluster("handed-over", &outsider, false).await;
    golden.scenario(&built, "before the hand-over", &heir).await;
    golden
        .sql(&format!(
            "UPDATE clusters SET owner_id = '{manager}' WHERE id = '{heir}'"
        ))
        .await;
    golden.scenario(&built, "after the hand-over", &heir).await;
    golden
        .sql(&format!(
            "UPDATE clusters SET owner_id = '{outsider}' WHERE id = '{heir}'"
        ))
        .await;
    golden.scenario(&built, "after the hand-back", &heir).await;

    // 6. the legacy grants table: absent first (the baseline), then present with the viewer holding a grant on a cluster of another maker
    let grants = golden.insert_cluster("grants", &owner, false).await;
    golden
        .scenario(&built, "a cluster, no grants table", &grants)
        .await;
    golden
        .sql(&format!(
            "CREATE TABLE cluster_access_grants (cluster_id UUID NOT NULL, user_id UUID NOT NULL); \
             INSERT INTO cluster_access_grants (cluster_id, user_id) VALUES ('{grants}', '{viewer}'), ('{grants}', '{outsider}')"
        ))
        .await;
    golden
        .scenario(
            &built,
            "a cluster, the grants table with two holders",
            &grants,
        )
        .await;
    golden
        .sql(&format!("INSERT INTO cluster_members (cluster_id, user_id, role) VALUES ('{grants}', '{viewer}', 'Viewer')"))
        .await;
    golden
        .scenario(
            &built,
            "a grant holder that is also a Viewer member",
            &grants,
        )
        .await;
    golden.sql("DROP TABLE cluster_access_grants").await;

    // 7. the delete of a cluster: a fresh cluster of the owner, with members, for every caller; and one nobody has
    let _ = writeln!(golden.text, "\n=== the delete of a cluster");
    for (caller, who) in CALLERS {
        let fresh = golden
            .insert_cluster(&format!("delete-{caller}"), &owner, false)
            .await;
        golden.add_members(&fresh, &admin, &manager, &viewer).await;
        let label = format!("delete / {caller}");
        golden
            .request(
                &built,
                &label,
                who,
                "DELETE",
                &format!("/api/clusters/{fresh}"),
                None,
            )
            .await;
    }
    for (caller, who) in CALLERS {
        let label = format!("delete of an unknown cluster / {caller}");
        golden
            .request(
                &built,
                &label,
                who,
                "DELETE",
                &format!("/api/clusters/{nobody}"),
                None,
            )
            .await;
    }
    // the owner of a cluster that has a server cannot delete it: the conflict comes after the lookup
    golden
        .request(
            &built,
            "delete of a cluster with a server / owner",
            Some(Who::Owner),
            "DELETE",
            &format!("/api/clusters/{fixture_cluster}"),
            None,
        )
        .await;

    eprintln!(
        "pg2b golden: {} requests, {} bytes",
        golden.requests,
        golden.text.len()
    );
    if let Ok(out) = std::env::var("VEZHA_PG2B_GOLDEN_OUT") {
        std::fs::write(&out, &golden.text).expect("write the transcript");
        return;
    }
    let expected =
        std::fs::read_to_string(GOLDEN_FILE).unwrap_or_else(|e| panic!("{GOLDEN_FILE}: {e}"));
    if expected != golden.text {
        let differing: Vec<String> = expected
            .lines()
            .zip(golden.text.lines())
            .enumerate()
            .filter(|(_, (a, b))| a != b)
            .take(12)
            .map(|(n, (a, b))| format!("line {}:\n  golden: {a}\n  now:    {b}", n + 1))
            .collect();
        panic!(
            "the access paths answer differently from the golden ({} lines expected, {} now):\n{}",
            expected.lines().count(),
            golden.text.lines().count(),
            differing.join("\n")
        );
    }
}
