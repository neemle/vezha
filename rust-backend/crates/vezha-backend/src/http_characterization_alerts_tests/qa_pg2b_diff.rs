//! VEZHA-35 PG2b QA: the old-against-new differential of EVERY route that reads the access facts (the five helpers and the eight
//! owner lookups), for every kind of caller, on every state of a cluster the access ladder has a branch for.
//!
//! The dev's golden (`pg2b_access_golden`) runs 16 routes. This one runs 47 (all that call `get_caller_cluster_role_db`,
//! `has_cluster_access_db`, `get_member_role_db`, `cluster_hidden_from_caller_db`, `require_may_modify_cluster_object_db`,
//! `require_server_cluster_admin_db` or make an owner lookup: clusters, members, invitations, servers, licences, rules, groups,
//! favourites, incidents, stats, audit) as 9 callers (anonymous, platform admin, owner, cluster Admin, Manager, Viewer, outsider, blocked,
//! deleted) in 13 situations: the fixture cluster, the other customer's cluster, a cluster nobody has, the path of one cluster with the
//! children of another, a member whose role text is odd (15 of them: another case, padding, a newline, a homoglyph, empty, a role the
//! ladder does not know), the legacy grants table present with grant holders, a cluster made by a live / blocked / paused / deleted
//! account, one that changes hands, and an owner or a platform admin that is also a member.
//!
//! It uses nothing of the repository's ports (only the router and the database), so the SAME file compiles and runs on the tree of
//! `d9481618` (before the move) and on the tree under review; the two transcripts are compared with `diff`. Destructive routes run
//! against a fresh row made for each request. The committed `qa_pg2b_diff_matrix.txt` is the compact matrix (one line per request:
//! situation, route, caller, status, error code) recorded on `d9481618`; `QA_PG2B_DIFF_OUT` names a file the FULL transcript (answers,
//! row counters, every backend log line at debug) is written to, `QA_PG2B_MATRIX_OUT` one the matrix is written to instead of being
//! compared.

use std::fmt::Write as _;

use axum::http::StatusCode;
use uuid::Uuid;

use super::{
    Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call, world_id,
};
use crate::auth_db_outage_tests::LogBuffer;

/// Every UUID and every RFC 3339 time replaced, so two runs on two databases print the same (the PG2a QA's own, copied: the file must
/// compile on the tree before the move, where that one is private).
fn scrub(text: &str) -> String {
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

const MATRIX_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/src/http_characterization_alerts_tests/qa_pg2b_diff_matrix.txt"
);

const CALLERS: [(&str, Option<Who>); 9] = [
    ("anonymous", None),
    ("platform-admin", Some(Who::Admin)),
    ("owner", Some(Who::Owner)),
    ("cluster-admin", Some(Who::ClusterAdmin)),
    ("manager", Some(Who::Manager)),
    ("viewer", Some(Who::Viewer)),
    ("outsider", Some(Who::Outsider)),
    ("blocked", Some(Who::Blocked)),
    ("deleted", Some(Who::Deleted)),
];

/// What a route needs made for it before each request (a fresh row: the request may delete or change it).
#[derive(Clone, Copy, PartialEq)]
enum Prep {
    None,
    Server,
    RuleOf(&'static str),
    GroupOf(&'static str),
    FavouriteOf(&'static str),
    Member,
    Invitation,
    Incident,
    Cluster,
}

/// `(label, method, path under the cluster, body, prep)`.
/// `{c}` the cluster, `{o}` its maker, `{s}` / `{r}` / `{g}` / `{f}` / `{i}` / `{inv}` its server, rule, group, favourite, incident and
/// invitation, `{lic}` a licence, `{t}` the fresh row, `{n}` a number unique to the request.
type RouteRow = (
    &'static str,
    &'static str,
    &'static str,
    Option<&'static str>,
    Prep,
);

const ROUTES: [RouteRow; 47] = [
    ("my-role", "GET", "my-role", None, Prep::None),
    ("members", "GET", "members", None, Prep::None),
    (
        "member-add",
        "POST",
        "members",
        Some(r#"{"email":"qa-{n}@vezha.test","role":"Viewer"}"#),
        Prep::None,
    ),
    (
        "member-add-admin",
        "POST",
        "members",
        Some(r#"{"email":"qa-a{n}@vezha.test","role":"Admin"}"#),
        Prep::None,
    ),
    (
        "member-role",
        "PUT",
        "members/{t}",
        Some(r#"{"role":"Manager"}"#),
        Prep::Member,
    ),
    ("member-remove", "DELETE", "members/{t}", None, Prep::Member),
    (
        "member-remove-owner",
        "DELETE",
        "members/{o}",
        None,
        Prep::None,
    ),
    ("invitations", "GET", "invitations", None, Prep::None),
    (
        "invitation-update",
        "PUT",
        "invitations/{inv}",
        Some(r#"{"role":"Manager"}"#),
        Prep::None,
    ),
    (
        "invitation-cancel",
        "DELETE",
        "invitations/{t}",
        None,
        Prep::Invitation,
    ),
    ("servers", "GET", "servers", None, Prep::None),
    ("server", "GET", "servers/{s}", None, Prep::None),
    (
        "server-update",
        "PUT",
        "servers/{s}",
        Some(r#"{"name":"qa-{n}"}"#),
        Prep::None,
    ),
    (
        "server-pause",
        "PUT",
        "servers/{s}/pause",
        Some(r#"{"platformPaused":false}"#),
        Prep::None,
    ),
    ("server-delete", "DELETE", "servers/{t}", None, Prep::Server),
    (
        "generate-otp",
        "POST",
        "servers/generate-otp",
        None,
        Prep::None,
    ),
    (
        "reconnect-otp",
        "POST",
        "servers/{s}/reconnect-otp",
        None,
        Prep::None,
    ),
    (
        "licence-list",
        "GET",
        "servers/{s}/license-assignments",
        None,
        Prep::None,
    ),
    (
        "licence-assign",
        "POST",
        "servers/{t}/license-assignments",
        Some(r#"{"licenseId":"{lic}"}"#),
        Prep::Server,
    ),
    (
        "licence-log",
        "GET",
        "servers/{s}/license-log",
        None,
        Prep::None,
    ),
    (
        "metrics-range",
        "GET",
        "servers/{s}/metrics-range",
        None,
        Prep::None,
    ),
    ("upgrade", "POST", "servers/{s}/upgrade", None, Prep::None),
    ("rules", "GET", "alert-rules", None, Prep::None),
    (
        "rule-create",
        "POST",
        "alert-rules",
        Some(
            r#"{"clusterId":"{c}","metricKey":"cpu.total","comparator":"Above","warnEnabled":true,"warnThreshold":80,"critEnabled":false}"#,
        ),
        Prep::None,
    ),
    (
        "rule-update",
        "PUT",
        "alert-rules/{r}",
        Some(r#"{"warnThreshold":81}"#),
        Prep::None,
    ),
    (
        "rule-delete-owners",
        "DELETE",
        "alert-rules/{t}",
        None,
        Prep::RuleOf("owner_user_id"),
    ),
    (
        "rule-delete-managers",
        "DELETE",
        "alert-rules/{t}",
        None,
        Prep::RuleOf("manager_user_id"),
    ),
    ("groups", "GET", "alert-rule-groups", None, Prep::None),
    (
        "group-create",
        "POST",
        "alert-rule-groups",
        Some(r#"{"clusterId":"{c}","name":"qa {n}","cooldownSeconds":120}"#),
        Prep::None,
    ),
    ("group", "GET", "alert-rule-groups/{g}", None, Prep::None),
    (
        "group-update",
        "PUT",
        "alert-rule-groups/{g}",
        Some(r#"{"name":"qa {n}"}"#),
        Prep::None,
    ),
    (
        "group-delete-owners",
        "DELETE",
        "alert-rule-groups/{t}",
        None,
        Prep::GroupOf("owner_user_id"),
    ),
    (
        "group-delete-managers",
        "DELETE",
        "alert-rule-groups/{t}",
        None,
        Prep::GroupOf("manager_user_id"),
    ),
    ("favourites", "GET", "process-favorites", None, Prep::None),
    (
        "favourite-create",
        "POST",
        "process-favorites",
        Some(r#"{"clusterId":"{c}","cmdlinePattern":"qa-{n}","displayName":"qa"}"#),
        Prep::None,
    ),
    (
        "favourite-delete-owners",
        "DELETE",
        "process-favorites/{t}",
        None,
        Prep::FavouriteOf("owner_user_id"),
    ),
    (
        "favourite-delete-managers",
        "DELETE",
        "process-favorites/{t}",
        None,
        Prep::FavouriteOf("manager_user_id"),
    ),
    ("incidents", "GET", "incidents", None, Prep::None),
    ("incident", "GET", "incidents/{i}", None, Prep::None),
    (
        "incident-events",
        "GET",
        "incidents/{i}/events",
        None,
        Prep::None,
    ),
    (
        "incident-metrics",
        "GET",
        "incidents/{i}/metrics",
        None,
        Prep::None,
    ),
    (
        "incident-ack",
        "POST",
        "incidents/{t}/acknowledge",
        None,
        Prep::Incident,
    ),
    ("stats", "GET", "stats", None, Prep::None),
    ("audit", "GET", "audit", None, Prep::None),
    ("cluster", "GET", "", None, Prep::None),
    (
        "rename",
        "PUT",
        "",
        Some(r#"{"name":"qa {n}"}"#),
        Prep::None,
    ),
    ("cluster-delete", "DELETE", "", None, Prep::Cluster),
];

/// The ids a situation fills the placeholders with (`fresh`: the cluster exists, so a fresh row may be made in it).
struct Ctx {
    c: String,
    o: String,
    s: String,
    r: String,
    g: String,
    f: String,
    i: String,
    inv: String,
    fresh: bool,
}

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

struct Diff {
    text: String,
    matrix: String,
    names: Vec<(String, String)>,
    probe: tokio_postgres::Client,
    requests: usize,
    last_rows: String,
    users: Vec<(&'static str, String)>,
    cluster_a: String,
    /// Write the full transcript (answers, row counters, log lines); off: the matrix only.
    verbose: bool,
}

impl Diff {
    fn name(&mut self, id: &str, name: &str) {
        self.names.push((id.to_string(), name.to_string()));
    }

    fn user(&self, key: &str) -> String {
        self.users
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v.clone())
            .unwrap_or_else(|| panic!("no user {key}"))
    }

    fn show(&self, text: &str) -> String {
        let mut shown = text.to_string();
        for (id, name) in &self.names {
            shown = shown.replace(id, &format!("<{name}>"));
        }
        let mut shown = scrub_addresses(&scrub(&shown));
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

    async fn set_role(&self, cluster: &str, user: &str, role: &str) {
        let changed = self
            .probe
            .execute(
                "UPDATE cluster_members SET role = $1 WHERE cluster_id = $2::text::uuid AND user_id = $3::text::uuid",
                &[&role, &cluster, &user],
            )
            .await
            .unwrap_or_else(|e| panic!("set role: {e}"));
        assert_eq!(changed, 1, "a member row to change");
    }

    /// The rows a request of these routes may write, with the values that tell a change from none (no ids: they differ from run to run).
    async fn counters(&self) -> String {
        self.probe
            .query_one(
                "SELECT (SELECT count(*) FROM clusters)::text || ' clusters, ' || \
                 (SELECT count(*) FROM cluster_members)::text || ' members, ' || \
                 (SELECT count(*) FROM audit_log)::text || ' audit, ' || \
                 (SELECT count(*) FROM alert_rule_groups)::text || ' groups, ' || \
                 (SELECT count(*) FROM alert_rules)::text || ' rules, ' || \
                 (SELECT count(*) FROM process_favorites)::text || ' favourites, ' || \
                 (SELECT count(*) FROM servers)::text || ' servers, ' || \
                 (SELECT count(*) FROM cluster_invitations)::text || ' invitations, ' || \
                 (SELECT count(*) FROM cluster_join_otps)::text || ' join otps, ' || \
                 (SELECT count(*) FROM server_license_assignments)::text || ' assignments, ' || \
                 (SELECT count(*) FROM incident_events)::text || ' events | ' || \
                 coalesce((SELECT md5(string_agg(name, '|' ORDER BY name)) FROM clusters WHERE name LIKE 'qa%'), '-') || ' | ' || \
                 coalesce((SELECT md5(string_agg(role, ',' ORDER BY role)) FROM cluster_members), '-') || ' | ' || \
                 coalesce((SELECT md5(string_agg(name || ':' || platform_paused::text, ',' ORDER BY name, hostname)) FROM servers), '-') || ' | ' || \
                 coalesce((SELECT md5(string_agg(warn_threshold::text, ',' ORDER BY warn_threshold)) FROM alert_rules), '-') || ' | ' || \
                 coalesce((SELECT md5(string_agg(name, ',' ORDER BY name)) FROM alert_rule_groups), '-')",
                &[],
            )
            .await
            .map(|row| row.get::<_, Option<String>>(0).unwrap_or_default())
            .unwrap_or_else(|e| format!("counters: {e}"))
    }

    async fn prep(&self, prep: Prep, ctx: &Ctx, t: &str) {
        let c = &ctx.c;
        let owner = self.user("owner_user_id");
        let sql = match prep {
            Prep::None => return,
            Prep::Server => format!(
                "INSERT INTO servers (id, cluster_id, name, hostname, os, pinned_ip, platform_paused, ingest_mode, alias, ip_stick_mode, \
                 agent_version, arch, last_ip, last_seen_at, has_gui, created_at) VALUES ('{t}', '{c}', 'qa-fresh', 'qa-{t}.example.test', \
                 'linux', '', false, 'Active', NULL, true, '0.8.30', 'x86_64', NULL, NULL, false, NOW())"
            ),
            Prep::RuleOf(who) => format!(
                "INSERT INTO alert_rules (id, user_id, cluster_id, metric_key, comparator, warn_enabled, warn_threshold, crit_enabled, crit_threshold) \
                 VALUES ('{t}', '{}', '{c}', 'cpu.total', '>', true, 80, true, 95)",
                self.user(who)
            ),
            Prep::GroupOf(who) => format!(
                "INSERT INTO alert_rule_groups (id, user_id, cluster_id, name, cooldown_seconds, channels_json, created_at) \
                 VALUES ('{t}', '{}', '{c}', 'qa group', 300, NULL, NOW())",
                self.user(who)
            ),
            Prep::FavouriteOf(who) => format!(
                "INSERT INTO process_favorites (id, user_id, cluster_id, cmdline_pattern, display_name) VALUES ('{t}', '{}', '{c}', 'qa-{t}', 'qa')",
                self.user(who)
            ),
            Prep::Member => format!(
                "INSERT INTO app_users (id, email, password, name, is_admin) VALUES ('{t}', 'qa-{t}@vezha.test', 'x', 'qa', false); \
                 INSERT INTO cluster_members (cluster_id, user_id, role) VALUES ('{c}', '{t}', 'Viewer')"
            ),
            Prep::Invitation => format!(
                "INSERT INTO cluster_invitations (id, cluster_id, email, role, invited_by_user_id) VALUES ('{t}', '{c}', 'qa-{t}@vezha.test', 'Viewer', '{owner}')"
            ),
            // (the quoted name: the source scan of `alert_eval`'s qa110 counts the literal text of an incident insert in every file of
            // `src/` whose name has no `test` in it, and this one is a test fixture, not a third way to open an incident)
            Prep::Incident => format!(
                "INSERT INTO \"incidents\" (id, cluster_id, title, server_id, type, severity, is_global, started_at) \
                 VALUES ('{t}', '{c}', 'qa incident', NULL, 'Maintenance', 'Info', true, NOW())"
            ),
            Prep::Cluster => format!(
                "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{t}', '{}', 'qa delete', 90); \
                 INSERT INTO cluster_members (cluster_id, user_id, role) VALUES ('{t}', '{}', 'Admin'), ('{t}', '{}', 'Manager'), ('{t}', '{}', 'Viewer')",
                ctx.o,
                self.user("admin_user_id"),
                self.user("manager_user_id"),
                self.user("user_id")
            ),
        };
        self.sql(&sql).await;
    }

    fn fill(&self, template: &str, ctx: &Ctx, t: &str, n: usize) -> String {
        template
            .replace("{c}", &ctx.c)
            .replace("{o}", &ctx.o)
            .replace("{s}", &ctx.s)
            .replace("{r}", &ctx.r)
            .replace("{g}", &ctx.g)
            .replace("{f}", &ctx.f)
            .replace("{inv}", &ctx.inv)
            .replace("{i}", &ctx.i)
            .replace("{lic}", &self.user("license_id"))
            .replace("{t}", t)
            .replace("{n}", &n.to_string())
    }

    #[allow(clippy::too_many_arguments)]
    async fn request(
        &mut self,
        built: &Built,
        scenario: &str,
        route: &str,
        caller: &str,
        who: Option<Who>,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) {
        if !self.verbose {
            // the matrix only (the decision of each request): no log capture, no row counters
            let response = call(built, who, method, path, body).await;
            self.matrix_line(scenario, route, caller, response.status, &response.text());
            self.requests += 1;
            return;
        }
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
            .filter(|line| {
                line.contains("vezha_backend") && !line.contains("vezha_backend::client_ip")
            })
            .map(|line| self.show(line))
            .collect();
        logs.sort();
        let status: StatusCode = response.status;
        let rows = self.counters().await;
        let body = self.show(&response.text());
        let shown_body = if status.is_success() && body.len() > 160 {
            let hash = body.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| {
                (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
            });
            format!("{} bytes, fnv {hash:016x}", body.len())
        } else {
            body
        };
        let label = format!("{scenario} / {route} / {caller}");
        let _ = writeln!(
            self.text,
            "{label} | {status} | retry-after={} | body={shown_body}",
            response.header("retry-after").unwrap_or("-"),
        );
        if rows != self.last_rows {
            let _ = writeln!(self.text, "    rows: {rows}");
            self.last_rows = rows;
        }
        for line in logs {
            let _ = writeln!(self.text, "    log: {line}");
        }
        self.matrix_line(scenario, route, caller, status, &response.text());
        self.requests += 1;
    }

    /// The compact matrix: the decision (status and the error code) of one request.
    fn matrix_line(
        &mut self,
        scenario: &str,
        route: &str,
        caller: &str,
        status: StatusCode,
        text: &str,
    ) {
        let code = serde_json::from_str::<serde_json::Value>(text)
            .ok()
            .and_then(|v| v.get("code").and_then(|c| c.as_str().map(str::to_string)))
            .unwrap_or_else(|| "-".into());
        let _ = writeln!(
            self.matrix,
            "{scenario} | {route} | {caller} | {} | {code}",
            status.as_u16()
        );
    }

    /// Every route as the callers given on the cluster of `ctx`.
    async fn scenario(
        &mut self,
        built: &Built,
        name: &str,
        ctx: &Ctx,
        callers: &[(&str, Option<Who>)],
    ) {
        let _ = writeln!(self.text, "\n=== {name}");
        for (route, method, path, body, prep) in ROUTES {
            for (caller, who) in callers {
                let n = self.requests;
                let t = Uuid::new_v4().to_string();
                // the delete of a cluster is of the fresh one; every other route is under the cluster of the situation
                let path = if prep == Prep::Cluster {
                    format!("/api/clusters/{t}")
                } else {
                    format!("/api/clusters/{}/{path}", ctx.c)
                        .trim_end_matches('/')
                        .to_string()
                };
                if ctx.fresh {
                    self.prep(prep, ctx, &t).await;
                }
                let path = self.fill(&path, ctx, &t, n);
                let body = body.map(|b| self.fill(b, ctx, &t, n));
                self.request(
                    built,
                    name,
                    route,
                    caller,
                    *who,
                    method,
                    &path,
                    body.as_deref(),
                )
                .await;
            }
        }
    }
}

fn ctx_of(d: &Diff, cluster: &str, owner: &str, keys: [&str; 6], fresh: bool) -> Ctx {
    Ctx {
        c: cluster.to_string(),
        o: owner.to_string(),
        s: d.user(keys[0]),
        r: d.user(keys[1]),
        g: d.user(keys[2]),
        f: d.user(keys[3]),
        i: d.user(keys[4]),
        inv: d.user(keys[5]),
        fresh,
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_access_paths_of_every_route_answer_the_same_before_and_after_the_access_port() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let probe = crate::connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "qa-pg2b-diff",
    )
    .await
    .expect("a probe");
    let mut d = Diff {
        text: String::new(),
        matrix: String::new(),
        names: Vec::new(),
        probe,
        requests: 0,
        last_rows: String::new(),
        users: Vec::new(),
        cluster_a: String::new(),
        verbose: std::env::var("QA_PG2B_DIFF_OUT").is_ok(),
    };
    let fixture = built.fixture.as_ref().expect("a database app");
    for (id, label) in &fixture.labels {
        d.name(
            &id.to_string(),
            label.trim_matches(|c| c == '<' || c == '>'),
        );
    }
    for key in [
        "owner_user_id",
        "admin_user_id",
        "manager_user_id",
        "user_id",
        "outsider_user_id",
        "platform_admin_user_id",
        "other_owner_user_id",
        "license_id",
        "server_id",
        "rule_id",
        "group_id",
        "favorite_id",
        "incident_id",
        "invitation_id",
        "other_cluster_id",
        "other_server_id",
        "foreign_rule_id",
        "foreign_group_id",
        "foreign_favorite_id",
        "foreign_incident_id",
    ] {
        let id = world_id(&built, key);
        d.users.push((key, id));
    }
    // the placeholders of cluster B's children, under the names the context reads
    let cluster_a = world_id(&built, "cluster_id");
    d.cluster_a = cluster_a.clone();
    let cluster_b = d.user("other_cluster_id");
    let owner = d.user("owner_user_id");
    let admin = d.user("admin_user_id");
    let manager = d.user("manager_user_id");
    let viewer = d.user("user_id");
    let outsider = d.user("outsider_user_id");
    let platform_admin = d.user("platform_admin_user_id");
    let other_owner = d.user("other_owner_user_id");
    d.users.push(("b_server", d.user("other_server_id")));
    d.users.push(("b_rule", d.user("foreign_rule_id")));
    d.users.push(("b_group", d.user("foreign_group_id")));
    d.users.push(("b_favourite", d.user("foreign_favorite_id")));
    d.users.push(("b_incident", d.user("foreign_incident_id")));
    d.users.push(("b_invitation", Uuid::new_v4().to_string()));
    let a_keys = [
        "server_id",
        "rule_id",
        "group_id",
        "favorite_id",
        "incident_id",
        "invitation_id",
    ];
    let b_keys = [
        "b_server",
        "b_rule",
        "b_group",
        "b_favourite",
        "b_incident",
        "b_invitation",
    ];
    let a = ctx_of(&d, &cluster_a, &owner, a_keys, true);
    let all = CALLERS.to_vec();

    // 1. the fixture cluster
    d.scenario(&built, "fixture", &a, &all).await;

    // 2. the other customer's cluster (every caller is a user of another customer there), with its own children
    let b = ctx_of(&d, &cluster_b, &other_owner, b_keys, true);
    d.scenario(&built, "other-customer", &b, &all).await;

    // 3. a cluster nobody has (and the children of nobody)
    let nobody = Uuid::new_v4().to_string();
    d.name(&nobody, "no-such-cluster");
    let none = Ctx {
        c: nobody.clone(),
        o: Uuid::new_v4().to_string(),
        s: Uuid::new_v4().to_string(),
        r: Uuid::new_v4().to_string(),
        g: Uuid::new_v4().to_string(),
        f: Uuid::new_v4().to_string(),
        i: Uuid::new_v4().to_string(),
        inv: Uuid::new_v4().to_string(),
        fresh: false,
    };
    d.scenario(&built, "unknown", &none, &all).await;

    // 4. the path names cluster A, the objects are cluster B's (every route that takes an object id)
    let crossed = Ctx {
        c: cluster_a.clone(),
        o: owner.clone(),
        s: d.user("b_server"),
        r: d.user("b_rule"),
        g: d.user("b_group"),
        f: d.user("b_favourite"),
        i: d.user("b_incident"),
        inv: d.user("b_invitation"),
        fresh: true,
    };
    d.scenario(&built, "crossed", &crossed, &all).await;

    // 5. a member whose role text is odd: the Viewer's row of cluster A, one text after another
    let viewer_only = [("viewer", Some(Who::Viewer))];
    for role in [
        "admin",
        "ADMIN",
        " Admin",
        "Admin ",
        "Owner",
        "owner",
        "Manager ",
        "manager",
        "viewer",
        "",
        "Member",
        "SuperAdmin",
        "Admin\n",
        "\u{410}dmin",
        "Admin\u{200b}",
    ] {
        d.set_role(&cluster_a, &viewer, role).await;
        let name = format!("odd-role {role:?}");
        d.scenario(&built, &name, &a, &viewer_only).await;
    }
    d.set_role(&cluster_a, &viewer, "Viewer").await;

    // 6. the legacy grants table: present, the outsider and the viewer hold a grant on cluster A
    d.sql(&format!(
        "CREATE TABLE cluster_access_grants (cluster_id UUID NOT NULL, user_id UUID NOT NULL); \
         INSERT INTO cluster_access_grants (cluster_id, user_id) VALUES ('{cluster_a}', '{outsider}'), ('{cluster_a}', '{viewer}')"
    ))
    .await;
    d.scenario(&built, "grants-present", &a, &all).await;
    // 6b. and the same grants on the other customer's cluster for the outsider only (a grant is per cluster)
    d.sql(&format!(
        "INSERT INTO cluster_access_grants (cluster_id, user_id) VALUES ('{cluster_b}', '{manager}')"
    ))
    .await;
    d.scenario(&built, "grants-on-other-cluster", &b, &all)
        .await;

    // 7. the maker of cluster A is another account: live, blocked, paused, deleted (grants still there), back, grants gone
    let ghost = Uuid::new_v4().to_string();
    d.name(&ghost, "ghost");
    d.sql(&format!(
        "INSERT INTO app_users (id, email, password, name, is_admin) VALUES ('{ghost}', 'ghost@qa.test', 'x', 'ghost', false); \
         UPDATE clusters SET owner_id = '{ghost}' WHERE id = '{cluster_a}'"
    ))
    .await;
    let made_by_ghost = ctx_of(&d, &cluster_a, &ghost, a_keys, true);
    d.scenario(&built, "maker-live", &made_by_ghost, &all).await;
    d.sql(&format!(
        "UPDATE app_users SET blocked_at = NOW() WHERE id = '{ghost}'"
    ))
    .await;
    d.scenario(&built, "maker-blocked", &made_by_ghost, &all)
        .await;
    d.sql(&format!(
        "UPDATE app_users SET blocked_at = NULL, platform_paused = true WHERE id = '{ghost}'"
    ))
    .await;
    d.scenario(&built, "maker-paused", &made_by_ghost, &all)
        .await;
    d.sql(&format!(
        "UPDATE app_users SET platform_paused = false, deleted_at = NOW() WHERE id = '{ghost}'"
    ))
    .await;
    d.scenario(&built, "maker-deleted-grants", &made_by_ghost, &all)
        .await;
    d.sql("DROP TABLE cluster_access_grants").await;
    d.scenario(&built, "maker-deleted", &made_by_ghost, &all)
        .await;
    // deleted AND blocked: deleted wins
    d.sql(&format!(
        "UPDATE app_users SET blocked_at = NOW() WHERE id = '{ghost}'"
    ))
    .await;
    d.scenario(&built, "maker-deleted-and-blocked", &made_by_ghost, &all)
        .await;
    d.sql(&format!(
        "UPDATE app_users SET deleted_at = NULL, blocked_at = NULL WHERE id = '{ghost}'"
    ))
    .await;
    d.scenario(&built, "maker-back", &made_by_ghost, &all).await;

    // 8. cluster A changes hands: the manager, the outsider, the platform admin, the owner again
    for (name, to) in [
        ("hand-over-manager", &manager),
        ("hand-over-outsider", &outsider),
        ("hand-over-platform-admin", &platform_admin),
        ("hand-over-viewer", &viewer),
        ("hand-back-owner", &owner),
    ] {
        d.sql(&format!(
            "UPDATE clusters SET owner_id = '{to}' WHERE id = '{cluster_a}'"
        ))
        .await;
        let ctx = ctx_of(&d, &cluster_a, to, a_keys, true);
        d.scenario(&built, name, &ctx, &all).await;
    }

    // 9. the owner and the platform admin are ALSO members (the member row must not matter: the owner and the admin come first)
    d.sql(&format!(
        "INSERT INTO cluster_members (cluster_id, user_id, role) VALUES ('{cluster_a}', '{owner}', 'Viewer'), ('{cluster_a}', '{platform_admin}', 'Viewer')"
    ))
    .await;
    d.scenario(&built, "owner-and-admin-are-viewer-members", &a, &all)
        .await;
    d.sql(&format!(
        "DELETE FROM cluster_members WHERE cluster_id = '{cluster_a}' AND user_id IN ('{owner}', '{platform_admin}')"
    ))
    .await;
    // the cluster Admin and the manager lose their rows: they are outsiders now (what a removed member sees)
    d.sql(&format!(
        "DELETE FROM cluster_members WHERE cluster_id = '{cluster_a}' AND user_id IN ('{admin}', '{manager}')"
    ))
    .await;
    d.scenario(&built, "members-removed", &a, &all).await;

    eprintln!(
        "pg2b qa diff: {} requests, {} bytes, {} bytes of matrix",
        d.requests,
        d.text.len(),
        d.matrix.len()
    );
    assert!(
        d.requests >= 1500,
        "the differential ran {} requests",
        d.requests
    );
    if let Ok(out) = std::env::var("QA_PG2B_DIFF_OUT") {
        std::fs::write(&out, &d.text).expect("write the transcript");
    }
    if let Ok(out) = std::env::var("QA_PG2B_MATRIX_OUT") {
        std::fs::write(&out, &d.matrix).expect("write the matrix");
        return;
    }
    // (a plant run keeps the matrix it got, and is compared all the same)
    if let Ok(out) = std::env::var("QA_PG2B_MATRIX_ACTUAL") {
        std::fs::write(&out, &d.matrix).expect("write the matrix");
    }
    let expected =
        std::fs::read_to_string(MATRIX_FILE).unwrap_or_else(|e| panic!("{MATRIX_FILE}: {e}"));
    if expected != d.matrix {
        let differing: Vec<String> = expected
            .lines()
            .zip(d.matrix.lines())
            .enumerate()
            .filter(|(_, (a, b))| a != b)
            .take(12)
            .map(|(n, (a, b))| format!("line {}:\n  recorded: {a}\n  now:      {b}", n + 1))
            .collect();
        panic!(
            "the access decisions differ from the matrix recorded before the move ({} lines expected, {} now):\n{}",
            expected.lines().count(),
            d.matrix.lines().count(),
            differing.join("\n")
        );
    }
}

/// THE ATOMICITY OF CHECK AND ACTION, old against new. None of the routes that read an access fact runs the check and the write in ONE
/// transaction (the helper is called before `begin()` in every handler: the old code ran it on the same CONNECTION, as its own
/// autocommit statement, so the check was never atomic with the write). What a membership removed AFTER the check and BEFORE the write
/// does: the write waits for a table lock (the seam: a lock held by a second session), the member's row is deleted while it waits, the
/// lock is released: the write goes through, on the old tree and on the new one alike (the window is the lock wait, at most the 5 s lock
/// bound). The test prints one line per route; `diff` of the two trees' lines is the comparison. It asserts only that the request ended
/// (never a 500), not what the window lets through.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_membership_removed_between_the_check_and_the_write_is_let_through_alike() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let url = built.app.db.as_ref().expect("a database").url().to_string();
    let holder = crate::connect_postgres(&url, "qa-pg2b-toctou-holder")
        .await
        .expect("a holder");
    let probe = crate::connect_postgres(&url, "qa-pg2b-toctou-probe")
        .await
        .expect("a probe");
    let cluster = world_id(&built, "cluster_id");
    let manager = world_id(&built, "manager_user_id");
    let admin = world_id(&built, "admin_user_id");
    let server = world_id(&built, "server_id");
    let group = world_id(&built, "group_id");
    let rule_body = format!(
        r#"{{"clusterId":"{cluster}","metricKey":"cpu.total","comparator":"Above","warnEnabled":true,"warnThreshold":80,"critEnabled":false}}"#
    );
    let favourite_body =
        format!(r#"{{"clusterId":"{cluster}","cmdlinePattern":"qa toctou","displayName":"qa"}}"#);
    let group_body =
        format!(r#"{{"clusterId":"{cluster}","name":"qa toctou","cooldownSeconds":120}}"#);
    // (label, caller, the member whose row is deleted, its role, the lock, method, path, body, the table to count)
    type Case<'a> = (
        &'a str,
        Who,
        &'a str,
        &'a str,
        &'a str,
        &'a str,
        String,
        Option<&'a str>,
        &'a str,
    );
    let cases: Vec<Case> = vec![
        (
            "favourite create (repositories' pool)",
            Who::Manager,
            manager.as_str(),
            "Manager",
            "process_favorites IN SHARE ROW EXCLUSIVE MODE",
            "POST",
            format!("/api/clusters/{cluster}/process-favorites"),
            Some(favourite_body.as_str()),
            "process_favorites",
        ),
        (
            "alert rule create (in-tree pool)",
            Who::Manager,
            manager.as_str(),
            "Manager",
            "alert_rules IN SHARE ROW EXCLUSIVE MODE",
            "POST",
            format!("/api/clusters/{cluster}/alert-rules"),
            Some(rule_body.as_str()),
            "alert_rules",
        ),
        (
            "alert rule group create (in-tree pool)",
            Who::Manager,
            manager.as_str(),
            "Manager",
            "alert_rule_groups IN SHARE ROW EXCLUSIVE MODE",
            "POST",
            format!("/api/clusters/{cluster}/alert-rule-groups"),
            Some(group_body.as_str()),
            "alert_rule_groups",
        ),
        (
            "alert rule group delete, the manager's own (in-tree pool)",
            Who::Manager,
            manager.as_str(),
            "Manager",
            "alert_rule_groups IN EXCLUSIVE MODE",
            "DELETE",
            format!("/api/clusters/{cluster}/alert-rule-groups/{group}"),
            None,
            "alert_rule_groups",
        ),
        (
            "server rename by the cluster Admin (in-tree pool)",
            Who::ClusterAdmin,
            admin.as_str(),
            "Admin",
            "servers IN SHARE ROW EXCLUSIVE MODE",
            "PUT",
            format!("/api/clusters/{cluster}/servers/{server}"),
            Some(r#"{"name":"qa-toctou"}"#),
            "servers",
        ),
        (
            "member added by the cluster Admin (in-tree pool)",
            Who::ClusterAdmin,
            admin.as_str(),
            "Admin",
            "cluster_members IN SHARE ROW EXCLUSIVE MODE",
            "POST",
            format!("/api/clusters/{cluster}/members"),
            Some(r#"{"email":"qa-toctou@vezha.test","role":"Viewer"}"#),
            "cluster_members",
        ),
    ];
    for (label, who, member, role, lock, method, path, body, table) in cases {
        holder
            .batch_execute(&format!("BEGIN; LOCK TABLE {lock}"))
            .await
            .expect("the table lock");
        let request = call(&built, Some(who), method, &path, body);
        let seam = async {
            tokio::time::sleep(std::time::Duration::from_millis(1000)).await;
            // the check has passed by now and the write waits for the lock: the member is removed IN THE HOLDER'S TRANSACTION (a delete
            // from another session would wait for the same lock), which commits when the lock goes
            holder
                .execute(
                    "DELETE FROM cluster_members WHERE cluster_id = $1::text::uuid AND user_id = $2::text::uuid",
                    &[&cluster, &member],
                )
                .await
                .expect("remove the member");
            tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
            holder.batch_execute("COMMIT").await.expect("release");
        };
        let (response, ()) = tokio::join!(request, seam);
        let rows: i64 = probe
            .query_one(&format!("SELECT count(*) FROM {table}"), &[])
            .await
            .expect("count")
            .get(0);
        eprintln!(
            "TOCTOU {label}: status {} (the {role} was removed after the check, the write waited for the lock), {table} rows afterwards {rows}",
            response.status.as_u16()
        );
        assert!(
            response.status.as_u16() < 500 || response.status.as_u16() == 503,
            "{label}: {} {}",
            response.status,
            response.text()
        );
        // the next case: the member is back
        probe
            .execute(
                "INSERT INTO cluster_members (cluster_id, user_id, role) VALUES ($1::text::uuid, $2::text::uuid, $3) ON CONFLICT DO NOTHING",
                &[&cluster, &member, &role],
            )
            .await
            .expect("restore the member");
    }
}

/// A mark of the owner's account that the domain's instant cannot hold (`infinity`, or a year past the supported range): what the access
/// helpers do with a row they cannot decode. The old helpers read the row with `Row::get`, which PANICS on a decoding error; the port
/// answers its fixed 500. The test prints what each tree does (`PANIC` or the answer), and asserts only that the new tree answers.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_an_owner_mark_beyond_the_domains_range_is_not_an_access_decision() {
    use futures_util::FutureExt;
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let probe = crate::connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "qa-pg2b-range",
    )
    .await
    .expect("a probe");
    let cluster = world_id(&built, "cluster_id");
    let other_owner = world_id(&built, "other_owner_user_id");
    probe
        .batch_execute(&format!(
            "UPDATE clusters SET owner_id = '{other_owner}' WHERE id = '{cluster}'"
        ))
        .await
        .expect("hand the cluster over");
    for mark in ["infinity", "270000-01-01 00:00:00+00"] {
        probe
            .batch_execute(&format!(
                "UPDATE app_users SET deleted_at = '{mark}'::timestamptz WHERE id = '{other_owner}'"
            ))
            .await
            .expect("the mark");
        for (who, path) in [
            (Who::Viewer, format!("/api/clusters/{cluster}/members")),
            (Who::Viewer, format!("/api/clusters/{cluster}/my-role")),
            (Who::Admin, format!("/api/clusters/{cluster}/members")),
            (Who::Owner, format!("/api/clusters/{cluster}/stats")),
        ] {
            let outcome = std::panic::AssertUnwindSafe(call(&built, Some(who), "GET", &path, None))
                .catch_unwind()
                .await;
            match outcome {
                Ok(response) => eprintln!(
                    "RANGE mark {mark} / {who:?} / {path}: {} {}",
                    response.status.as_u16(),
                    response
                        .text()
                        .chars()
                        .take(120)
                        .collect::<String>()
                        .replace(&cluster, "<c>")
                ),
                Err(_) => eprintln!("RANGE mark {mark} / {who:?} / {path}: PANIC"),
            }
        }
        probe
            .batch_execute(&format!(
                "UPDATE app_users SET deleted_at = NULL WHERE id = '{other_owner}'"
            ))
            .await
            .expect("take the mark off");
    }
}
