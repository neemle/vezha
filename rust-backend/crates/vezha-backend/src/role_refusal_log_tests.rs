//! VEZHA-226: every refused ROLE decision of a cluster or server gate leaves one `warn!` line
//! (`log_role_refusal`) with the user id, the resource kind and id, the required role, the
//! caller's role and the stable error code, and NOTHING the request carried; a successful OTP
//! mint leaves an audit row (ids only, never the code) and a refusal leaves none.
//!
//! Three kinds of test:
//! * database tier (`#[ignore]`d, they need `VEZHA_TEST_DATABASE_URL`): the six server gates
//!   called directly, and every cluster-level gate that the HTTP API can reach on the database
//!   path, asked over the real router with the fixture's users. The lines are read from the
//!   process-wide capture of `enrolment_otp_tests::capture_warnings`; a test reads only the lines
//!   that name ITS user (ids are random per database);
//! * plain tier: the limiter (injectable clock) and the line itself;
//! * the SWEEP (plain tier): scans `main.rs` and fails when a role-gated 403 is built any way
//!   but through the helper, when a 403 nobody classified appears, or when the inventory in
//!   TESTING.md ("Role refusals") and the code disagree.

use super::*;
use crate::characterization::{
    Built, Env, TestDirs, Who, assert_clean_environment, build_database_app, call, code_of, scalar,
};
use crate::enrolment_otp_tests::capture_warnings;
use crate::http_characterization_clusters_tests::SUITE;

// ---------------------------------------------------------------------------------------------
// reading the capture
// ---------------------------------------------------------------------------------------------

/// The role-refusal lines of `user` with `code` (the capture is process-wide).
fn refusal_lines(user: Uuid, code: u64) -> Vec<String> {
    let user = format!("user_id={user} ");
    let code = format!("code=0x{code:08X} ");
    capture_warnings()
        .text()
        .lines()
        .filter(|line| {
            line.contains("role gate refused the request")
                && line.contains(&user)
                && line.contains(&code)
        })
        .map(str::to_string)
        .collect()
}

/// Every line of the capture that names `user` (any level).
fn lines_naming(user: Uuid) -> String {
    let user = user.to_string();
    capture_warnings()
        .text()
        .lines()
        .filter(|line| line.contains(&user))
        .collect::<Vec<_>>()
        .join("\n")
}

fn assert_line(
    line: &str,
    user: Uuid,
    kind: &str,
    resource: Uuid,
    required: &str,
    caller: &str,
    code: u64,
) {
    for want in [
        format!("user_id={user} "),
        format!("resource_kind={kind} "),
        format!("resource_id={resource} "),
        format!("required_role={required} "),
        format!("caller_role={caller} "),
        format!("code=0x{code:08X} "),
    ] {
        assert!(line.contains(&want), "{want:?} is not in: {line}");
    }
    assert!(line.contains("WARN"), "a warning: {line}");
}

// ---------------------------------------------------------------------------------------------
// the database tier: the six server gates
// ---------------------------------------------------------------------------------------------

/// The six server gates by index: `(name, required role, the code of a role refusal)`.
const SERVER_GATES: [(&str, &str, u64); 6] = [
    ("verify_server_admin_access", "Admin", 0x000B0009),
    ("verify_server_container_logs_access", "Admin", 0x000B000C),
    ("verify_server_manager_access", "Manager", 0x000B000A),
    (
        "verify_server_forensics_write_access",
        "Manager",
        0x000B000B,
    ),
    ("verify_server_integrity_admin_access", "Admin", 0x000B000E),
    ("verify_server_forensics_read_access", "Manager", 0x000B000D),
];

async fn run_server_gate(
    index: usize,
    state: &AppState,
    server: Uuid,
    auth: &AuthContext,
) -> Result<Uuid, ApiError> {
    match index {
        0 => verify_server_admin_access(state, server, auth).await,
        1 => verify_server_container_logs_access(state, server, auth).await,
        2 => verify_server_manager_access(state, server, auth).await,
        3 => verify_server_forensics_write_access(state, server, auth).await,
        4 => verify_server_integrity_admin_access(state, server, auth).await,
        5 => verify_server_forensics_read_access(state, server, auth).await,
        _ => unreachable!("six gates"),
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_six_server_gates_log_every_role_refusal_with_ids_and_the_callers_role() {
    capture_warnings();
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let fixture = built.fixture.as_ref().expect("a database app");
    let state = built.app.state.clone();
    let server = fixture.id("server_id");
    // (who, the caller's role in the log, the gates that must refuse: all, or only the Admin level)
    let callers = [
        ("user_id", "Viewer", [true; 6], false),
        (
            "manager_user_id",
            "Manager",
            [true, true, false, false, true, false],
            false,
        ),
        ("outsider_user_id", "none", [true; 6], true),
    ];
    for (user_name, caller_role, refused, outsider) in callers {
        let user = fixture.id(user_name);
        let auth = AuthContext {
            user_id: user,
            is_admin: false,
        };
        for (index, (name, required, role_code)) in SERVER_GATES.iter().enumerate() {
            let code = if outsider { 0x00030022 } else { *role_code };
            let before = refusal_lines(user, code).len();
            let result = run_server_gate(index, &state, server, &auth).await;
            let after = refusal_lines(user, code);
            if refused[index] {
                let error = result.expect_err(name);
                assert_eq!(
                    (error.status, error.code),
                    (StatusCode::FORBIDDEN, code),
                    "{name} for {user_name}"
                );
                // one line per refusal, also for the outsider's code that the six gates share
                assert_eq!(after.len(), before + 1, "{name} for {user_name}: one line");
                assert_line(
                    after.last().unwrap(),
                    user,
                    "server",
                    server,
                    required,
                    caller_role,
                    code,
                );
            } else {
                assert!(result.is_ok(), "{name} passes {user_name}");
                assert_eq!(after.len(), before, "{name} passes {user_name}: no line");
            }
        }
    }
    // the callers that pass leave no line at all, for any gate
    for (user_name, is_admin) in [("owner_user_id", false), ("admin_user_id", false)] {
        let user = fixture.id(user_name);
        let auth = AuthContext {
            user_id: user,
            is_admin,
        };
        for index in 0..SERVER_GATES.len() {
            run_server_gate(index, &state, server, &auth)
                .await
                .expect("passes");
        }
        assert!(
            !capture_warnings()
                .text()
                .lines()
                .any(|l| l.contains("role gate refused") && l.contains(&user.to_string())),
            "{user_name} was never refused"
        );
    }
    // a platform admin who is no member passes too
    let platform = AuthContext {
        user_id: fixture.id("platform_admin_user_id"),
        is_admin: true,
    };
    for index in 0..SERVER_GATES.len() {
        run_server_gate(index, &state, server, &platform)
            .await
            .expect("a platform admin passes");
    }
    // an unknown server is a 404, not a role refusal: no line
    let viewer = AuthContext {
        user_id: fixture.id("user_id"),
        is_admin: false,
    };
    let unknown = Uuid::new_v4();
    let error = verify_server_admin_access(&state, unknown, &viewer)
        .await
        .expect_err("unknown server");
    assert_eq!(error.status, StatusCode::NOT_FOUND);
    assert!(
        !capture_warnings().text().contains(&unknown.to_string()),
        "an unknown server leaves no refusal line"
    );
}

// ---------------------------------------------------------------------------------------------
// the database tier: the cluster-level gates over the real router
// ---------------------------------------------------------------------------------------------

/// A request that a role gate refuses, and the line it must leave.
struct Probe {
    who: Who,
    method: &'static str,
    path: &'static str,
    body: Option<&'static str>,
    status: u16,
    code: u64,
    /// `(kind, the fixture's name of the id)`
    resource: (&'static str, &'static str),
    required: &'static str,
    caller: &'static str,
}

const fn probe(
    (who, method, path, body): (Who, &'static str, &'static str, Option<&'static str>),
    (status, code): (u16, u64),
    resource: (&'static str, &'static str),
    (required, caller): (&'static str, &'static str),
) -> Probe {
    Probe {
        who,
        method,
        path,
        body,
        status,
        code,
        resource,
        required,
        caller,
    }
}

fn user_name(who: Who) -> &'static str {
    match who {
        Who::Viewer => "user_id",
        Who::Manager => "manager_user_id",
        Who::ClusterAdmin => "admin_user_id",
        Who::Owner => "owner_user_id",
        Who::Outsider => "outsider_user_id",
        other => panic!("{other:?} is not a probe of this test"),
    }
}

const CLUSTER: (&str, &str) = ("cluster", "cluster_id");
const SERVER: (&str, &str) = ("server", "server_id");

/// Every role refusal of the cluster-level handlers that the database path can reach. The bodies
/// carry a sentinel that must never reach the log.
fn cluster_probes() -> Vec<Probe> {
    use Who::{ClusterAdmin, Manager, Outsider, Viewer};
    let rule_owner = "rule:owner_is_not_removable";
    vec![
        // cluster configuration (owner, or an Admin member for the update)
        probe(
            (
                Viewer,
                "PUT",
                "/api/clusters/{cluster_id}",
                Some(r#"{"name":"sentinel-name"}"#),
            ),
            (403, 0x00020008),
            CLUSTER,
            ("Admin", "unknown"),
        ),
        probe(
            (
                ClusterAdmin,
                "DELETE",
                "/api/clusters/{empty_cluster_id}",
                None,
            ),
            (403, 0x0002000C),
            ("cluster", "empty_cluster_id"),
            ("Owner", "unknown"),
        ),
        // members
        probe(
            (
                Viewer,
                "POST",
                "/api/clusters/{cluster_id}/members",
                Some(r#"{"email":"sentinel-probe@vezha.test","role":"Viewer"}"#),
            ),
            (403, 0x00020013),
            CLUSTER,
            ("Admin", "Viewer"),
        ),
        probe(
            (
                Viewer,
                "DELETE",
                "/api/clusters/{cluster_id}/members/{owner_user_id}",
                None,
            ),
            (403, 0x0002001D),
            CLUSTER,
            ("Admin", "Viewer"),
        ),
        probe(
            (
                ClusterAdmin,
                "DELETE",
                "/api/clusters/{cluster_id}/members/{owner_user_id}",
                None,
            ),
            (403, 0x0002001E),
            CLUSTER,
            (rule_owner, "Admin"),
        ),
        probe(
            (
                ClusterAdmin,
                "DELETE",
                "/api/clusters/{cluster_id}/members/{blocked_user_id}",
                None,
            ),
            (403, 0x00020020),
            CLUSTER,
            ("rule:target_below_caller", "Admin"),
        ),
        probe(
            (
                Viewer,
                "PUT",
                "/api/clusters/{cluster_id}/members/{user_id}",
                Some(r#"{"role":"Viewer"}"#),
            ),
            (403, 0x00020029),
            CLUSTER,
            ("Admin", "Viewer"),
        ),
        probe(
            (
                ClusterAdmin,
                "PUT",
                "/api/clusters/{cluster_id}/members/{owner_user_id}",
                Some(r#"{"role":"Viewer"}"#),
            ),
            (403, 0x0002002A),
            CLUSTER,
            ("rule:owner_role_is_fixed", "Admin"),
        ),
        // invitations
        probe(
            (
                Viewer,
                "GET",
                "/api/clusters/{cluster_id}/invitations",
                None,
            ),
            (403, 0x0002003E),
            CLUSTER,
            ("Admin", "Viewer"),
        ),
        probe(
            (
                Viewer,
                "PUT",
                "/api/clusters/{cluster_id}/invitations/{invitation_id}",
                Some(r#"{"role":"Viewer"}"#),
            ),
            (403, 0x00020042),
            CLUSTER,
            ("Admin", "Viewer"),
        ),
        probe(
            (
                Viewer,
                "DELETE",
                "/api/clusters/{cluster_id}/invitations/{invitation_id}",
                None,
            ),
            (403, 0x00020047),
            CLUSTER,
            ("Admin", "Viewer"),
        ),
        // the audit log
        probe(
            (Viewer, "GET", "/api/clusters/{cluster_id}/audit", None),
            (403, 0x00070005),
            CLUSTER,
            ("Admin", "Viewer"),
        ),
        // OTP mint
        probe(
            (
                Manager,
                "POST",
                "/api/clusters/{cluster_id}/servers/generate-otp",
                None,
            ),
            (403, 0x0003002A),
            CLUSTER,
            ("Admin", "Manager"),
        ),
        probe(
            (
                Viewer,
                "POST",
                "/api/clusters/{cluster_id}/servers/{server_id}/reconnect-otp",
                None,
            ),
            (403, 0x0003002C),
            SERVER,
            ("Admin", "Viewer"),
        ),
        // the server routes behind `require_server_cluster_admin_db`
        probe(
            (
                Manager,
                "PUT",
                "/api/clusters/{cluster_id}/servers/{server_id}",
                Some(r#"{"name":"sentinel-server"}"#),
            ),
            (403, 0x00FF0005),
            SERVER,
            ("Admin", "Manager"),
        ),
        probe(
            (
                Outsider,
                "PUT",
                "/api/clusters/{cluster_id}/servers/{server_id}",
                Some(r#"{"name":"sentinel-server"}"#),
            ),
            (403, 0x00FF0004),
            SERVER,
            ("Admin", "none"),
        ),
        probe(
            (
                Manager,
                "DELETE",
                "/api/clusters/{cluster_id}/servers/{server_id}",
                None,
            ),
            (403, 0x00FF0005),
            SERVER,
            ("Admin", "Manager"),
        ),
        probe(
            (
                Viewer,
                "POST",
                "/api/clusters/{cluster_id}/servers/{server_id}/upgrade",
                None,
            ),
            (403, 0x00FF0005),
            SERVER,
            ("Admin", "Viewer"),
        ),
        probe(
            (
                Manager,
                "POST",
                "/api/clusters/{cluster_id}/servers/{server_id}/license-assignments",
                Some(r#"{"licenseId":"{license_id}"}"#),
            ),
            (403, 0x00FF0005),
            SERVER,
            ("Admin", "Manager"),
        ),
        // a licence that is not the cluster owner's (an Admin passes the role, the licence refuses)
        probe(
            (
                ClusterAdmin,
                "POST",
                "/api/clusters/{cluster_id}/servers/{server_id}/license-assignments",
                Some(r#"{"licenseId":"{foreign_license_id}"}"#),
            ),
            (404, 0x00080039),
            SERVER,
            ("rule:license_of_cluster_owner", "unknown"),
        ),
        // acknowledging incidents
        probe(
            (
                Viewer,
                "POST",
                "/api/clusters/{cluster_id}/incidents/{incident_id}/acknowledge",
                None,
            ),
            (403, 0x00040019),
            CLUSTER,
            ("Manager", "Viewer"),
        ),
        probe(
            (
                Manager,
                "POST",
                "/api/clusters/{cluster_id}/incidents/{cluster_incident_id}/acknowledge",
                None,
            ),
            (403, 0x0004001A),
            CLUSTER,
            ("Admin", "Manager"),
        ),
        // creating alert rules, rule groups and process favorites: Manager or higher (VEZHA-105);
        // an outsider gets the same answer and a line too, with the role `none`
        probe(
            (
                Viewer,
                "POST",
                "/api/clusters/{cluster_id}/alert-rules",
                Some(
                    r#"{"clusterId":"{cluster_id}","metricKey":"cpu.total","comparator":"Above","warnEnabled":true,"warnThreshold":80,"critEnabled":false}"#,
                ),
            ),
            (403, 0x00050002),
            CLUSTER,
            ("Manager", "Viewer"),
        ),
        probe(
            (
                Outsider,
                "POST",
                "/api/clusters/{cluster_id}/alert-rules",
                Some(
                    r#"{"clusterId":"{cluster_id}","metricKey":"cpu.total","comparator":"Above","warnEnabled":true,"warnThreshold":80,"critEnabled":false}"#,
                ),
            ),
            (403, 0x00050002),
            CLUSTER,
            ("Manager", "none"),
        ),
        probe(
            (
                Viewer,
                "POST",
                "/api/clusters/{cluster_id}/alert-rule-groups",
                Some(r#"{"clusterId":"{cluster_id}","name":"sentinel-group"}"#),
            ),
            (403, 0x00050018),
            CLUSTER,
            ("Manager", "Viewer"),
        ),
        probe(
            (
                Viewer,
                "POST",
                "/api/clusters/{cluster_id}/process-favorites",
                Some(
                    r#"{"clusterId":"{cluster_id}","cmdlinePattern":"sentinel-pattern","displayName":"sentinel-name"}"#,
                ),
            ),
            (403, 0x000F0005),
            CLUSTER,
            ("Manager", "Viewer"),
        ),
    ]
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn every_cluster_role_gate_logs_its_refusal_without_changing_the_answer() {
    capture_warnings();
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let fixture = built.fixture.as_ref().expect("a database app");
    let mut users: Vec<Uuid> = Vec::new();
    for probe in cluster_probes() {
        let user = fixture.id(user_name(probe.who));
        users.push(user);
        let before = refusal_lines(user, probe.code).len();
        let response = call(
            &built,
            Some(probe.who),
            probe.method,
            probe.path,
            probe.body,
        )
        .await;
        assert_eq!(
            response.status.as_u16(),
            probe.status,
            "{} {} as {:?}: {}",
            probe.method,
            probe.path,
            probe.who,
            response.text()
        );
        assert_eq!(
            code_of(&response).as_deref(),
            Some(format!("0x{:08X}", probe.code).as_str()),
            "{} {} as {:?}",
            probe.method,
            probe.path,
            probe.who
        );
        let lines = refusal_lines(user, probe.code);
        assert_eq!(
            lines.len(),
            before + 1,
            "{} {} as {:?}: exactly one new line",
            probe.method,
            probe.path,
            probe.who
        );
        assert_line(
            lines.last().unwrap(),
            user,
            probe.resource.0,
            fixture.id(probe.resource.1),
            probe.required,
            probe.caller,
            probe.code,
        );
    }
    // none of what the callers sent, and no token, reached a log line
    users.sort();
    users.dedup();
    for user in users {
        let text = lines_naming(user);
        for secret in ["sentinel", "vezha.test", "Bearer", "eyJ", "license_id", "{"] {
            assert!(
                !text.contains(secret),
                "{secret:?} reached a line about {user}:\n{text}"
            );
        }
    }
}

/// The routes above are listed by code: every role code the inventory says the database path
/// can reach is probed here or named below with the reason it is not (the hierarchy rules whose
/// condition the validated request can never meet, and the in-memory twins).
#[test]
fn the_probes_cover_every_database_reachable_role_code_of_the_inventory() {
    let probed: Vec<u64> = cluster_probes().iter().map(|p| p.code).collect();
    // not reachable over HTTP on the database path, with the reason
    let unreachable: [(u64, &str); 4] = [
        (
            0x00020014,
            "add member: the requested role is validated to Viewer / Manager / Admin, never above an Admin caller",
        ),
        (
            0x0002002B,
            "update member role: the same, a caller who passed the Admin gate cannot request a higher rank",
        ),
        (0x00020043, "update invitation: the same"),
        (
            0x00070006,
            "the in-memory twin of the audit gate (no business database)",
        ),
    ];
    let mut covered: Vec<u64> = probed;
    covered.extend(unreachable.iter().map(|(code, _)| *code));
    for (code, _, _) in ROLE_SITES {
        let in_memory_twin = IN_MEMORY_TWINS.contains(&code);
        assert!(
            in_memory_twin || covered.contains(&code) || SERVER_GATE_CODES.contains(&code),
            "role code 0x{code:08X} of the inventory is neither probed nor explained"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// the audit row of a successful OTP mint
// ---------------------------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_successful_otp_mint_leaves_one_audit_row_with_ids_and_never_the_code_and_a_refusal_none()
{
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let rows = |action: &'static str| {
        let built = &built;
        async move {
            scalar(
                built,
                &format!("SELECT count(*)::text FROM audit_log WHERE action = '{action}'"),
            )
            .await
        }
    };
    assert_eq!(rows("JoinOtpGenerate").await, "0");
    assert_eq!(rows("ReconnectOtpGenerate").await, "0");
    // refusals: Manager (join) and Viewer (reconnect) leave no row
    let join = "/api/clusters/{cluster_id}/servers/generate-otp";
    let reconnect = "/api/clusters/{cluster_id}/servers/{server_id}/reconnect-otp";
    assert_eq!(
        call(&built, Some(Who::Manager), "POST", join, None)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(&built, Some(Who::Viewer), "POST", reconnect, None)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        rows("JoinOtpGenerate").await,
        "0",
        "a refusal is only logged"
    );
    assert_eq!(rows("ReconnectOtpGenerate").await, "0");
    // successes: the cluster Admin mints a join code, the owner a reconnect code
    let joined = call(&built, Some(Who::ClusterAdmin), "POST", join, None).await;
    assert_eq!(joined.status, StatusCode::OK, "{}", joined.text());
    let join_code = joined.json()["otp"].as_str().unwrap().to_string();
    let reconnected = call(&built, Some(Who::Owner), "POST", reconnect, None).await;
    assert_eq!(reconnected.status, StatusCode::OK, "{}", reconnected.text());
    let reconnect_code = reconnected.json()["otp"].as_str().unwrap().to_string();
    assert_eq!(rows("JoinOtpGenerate").await, "1");
    assert_eq!(rows("ReconnectOtpGenerate").await, "1");
    assert_eq!(
        scalar(
            &built,
            "SELECT actor_id::text || ' ' || cluster_id::text || ' ' || resource_type || ' ' || \
             resource_id::text || ' ' || COALESCE(metadata::text, '-') \
             FROM audit_log WHERE action = 'JoinOtpGenerate'"
        )
        .await,
        built_text(
            &built,
            "{admin_user_id} {cluster_id} Cluster {cluster_id} -"
        ),
        "the join row: actor, cluster, resource = the cluster, no metadata"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT actor_id::text || ' ' || cluster_id::text || ' ' || resource_type || ' ' || \
             resource_id::text || ' ' || COALESCE(metadata::text, '-') \
             FROM audit_log WHERE action = 'ReconnectOtpGenerate'"
        )
        .await,
        built_text(&built, "{owner_user_id} {cluster_id} Server {server_id} -"),
        "the reconnect row: actor, the server's cluster, resource = the server"
    );
    // never the code, in any column of any audit row
    let everything = scalar(
        &built,
        "SELECT COALESCE(string_agg(row_to_json(a)::text, ' '), '') FROM audit_log a",
    )
    .await;
    for code in [&join_code, &reconnect_code] {
        assert!(
            !everything.contains(code.as_str()),
            "the code {code} is in an audit row"
        );
    }
}

fn built_text(built: &Built, template: &str) -> String {
    built
        .fixture
        .as_ref()
        .expect("a database app")
        .resolve(template)
}

// ---------------------------------------------------------------------------------------------
// plain tier: the line and the limiter
// ---------------------------------------------------------------------------------------------

#[test]
fn the_line_has_a_stable_text_and_structured_fields_and_is_capped_per_user_resource_and_code() {
    capture_warnings();
    let (user, cluster) = (Uuid::new_v4(), Uuid::new_v4());
    let auth = AuthContext {
        user_id: user,
        is_admin: false,
    };
    let error = refuse_role(
        &auth,
        GateResource::Cluster(cluster),
        "Admin",
        "Viewer",
        0x00020013,
        "cluster membership change denied",
    );
    // the answer is exactly the plain 403
    assert_eq!(
        (error.status, error.code, error.message.as_str()),
        (
            StatusCode::FORBIDDEN,
            0x00020013,
            "cluster membership change denied"
        )
    );
    let lines = refusal_lines(user, 0x00020013);
    assert_eq!(lines.len(), 1);
    assert_line(
        &lines[0], user, "cluster", cluster, "Admin", "Viewer", 0x00020013,
    );
    assert!(
        lines[0].contains("suppressed_since_last_line=0"),
        "{}",
        lines[0]
    );
    // the same user, resource and code, again and again: only the burst is logged
    for _ in 0..ROLE_REFUSAL_LOG_BURST + 5 {
        refuse_role(
            &auth,
            GateResource::Cluster(cluster),
            "Admin",
            "Viewer",
            0x00020013,
            "cluster membership change denied",
        );
    }
    assert_eq!(
        refusal_lines(user, 0x00020013).len(),
        ROLE_REFUSAL_LOG_BURST as usize,
        "the cap holds"
    );
    // another code, another resource and another user are other keys: logged
    refuse_role(
        &auth,
        GateResource::Cluster(cluster),
        "Admin",
        "Viewer",
        0x0002001D,
        "cluster membership change denied",
    );
    assert_eq!(refusal_lines(user, 0x0002001D).len(), 1);
}

#[test]
fn the_limiter_logs_a_burst_then_counts_and_reports_the_count_in_the_next_window() {
    let start = Instant::now();
    let window = StdDuration::from_secs(60);
    let mut limiter = RefusalLogLimiter::new(3, window, 100);
    let key = (Uuid::new_v4(), Uuid::new_v4(), 0x000B0009);
    let other = (key.0, key.1, 0x000B000A);
    for _ in 0..3 {
        assert_eq!(
            limiter.admit(key, start),
            RefusalLogging::Log { suppressed: 0 }
        );
    }
    for _ in 0..4 {
        assert_eq!(limiter.admit(key, start), RefusalLogging::Suppress);
    }
    // another key is not affected
    assert_eq!(
        limiter.admit(other, start),
        RefusalLogging::Log { suppressed: 0 }
    );
    // the window is still open one second before its end
    assert_eq!(
        limiter.admit(key, start + window - StdDuration::from_secs(1)),
        RefusalLogging::Suppress
    );
    // the next window: the first line carries the five that were not logged
    assert_eq!(
        limiter.admit(key, start + window),
        RefusalLogging::Log { suppressed: 5 }
    );
    assert_eq!(
        limiter.admit(key, start + window),
        RefusalLogging::Log { suppressed: 0 }
    );
}

#[test]
fn a_full_limiter_forgets_expired_keys_and_never_drops_a_line_for_lack_of_room() {
    let start = Instant::now();
    let window = StdDuration::from_secs(60);
    let mut limiter = RefusalLogLimiter::new(1, window, 2);
    let key = |n: u64| (Uuid::from_u128(1), Uuid::from_u128(2), n);
    assert_eq!(
        limiter.admit(key(1), start),
        RefusalLogging::Log { suppressed: 0 }
    );
    assert_eq!(
        limiter.admit(key(2), start),
        RefusalLogging::Log { suppressed: 0 }
    );
    // full of live keys: a third key is logged and not remembered (never lost)
    assert_eq!(
        limiter.admit(key(3), start),
        RefusalLogging::Log { suppressed: 0 }
    );
    assert_eq!(
        limiter.admit(key(3), start),
        RefusalLogging::Log { suppressed: 0 }
    );
    assert!(limiter.seen.len() <= 2, "the table is bounded");
    // after the window the expired keys are dropped to make room, and key 3 is tracked
    let later = start + window + StdDuration::from_secs(1);
    assert_eq!(
        limiter.admit(key(3), later),
        RefusalLogging::Log { suppressed: 0 }
    );
    assert_eq!(limiter.admit(key(3), later), RefusalLogging::Suppress);
    assert!(limiter.seen.len() <= 2);
}

// ---------------------------------------------------------------------------------------------
// the sweep
// ---------------------------------------------------------------------------------------------

/// `(code, the function that holds the refusal, group)` of every role refusal built through the
/// helper: the inventory of TESTING.md ("Role refusals"). The six server gates and their
/// outsider branch are one site, `verify_server_role_with` (its codes are the gates' own).
const ROLE_SITES: [(u64, &str, &str); 46] = [
    // cluster configuration
    (0x00020008, "update_cluster", "cluster-config"),
    (0x0002000A, "update_cluster", "cluster-config"),
    (0x0002000C, "delete_cluster", "cluster-config"),
    (0x0002000F, "delete_cluster", "cluster-config"),
    // members
    (0x00020013, "add_cluster_member", "cluster-members"),
    (0x00020014, "add_cluster_member", "cluster-members"),
    (0x00020018, "add_cluster_member", "cluster-members"),
    (0x00020019, "add_cluster_member", "cluster-members"),
    (0x0002001D, "remove_cluster_member", "cluster-members"),
    (0x0002001E, "remove_cluster_member", "cluster-members"),
    (0x00020020, "remove_cluster_member", "cluster-members"),
    (0x00020022, "remove_cluster_member", "cluster-members"),
    (0x00020024, "remove_cluster_member", "cluster-members"),
    (0x00020026, "remove_cluster_member", "cluster-members"),
    (0x00020029, "update_member_role", "cluster-members"),
    (0x0002002A, "update_member_role", "cluster-members"),
    (0x0002002B, "update_member_role", "cluster-members"),
    (0x0002002F, "update_member_role", "cluster-members"),
    (0x00020031, "update_member_role", "cluster-members"),
    (0x00020032, "update_member_role", "cluster-members"),
    // invitations
    (0x0002003E, "list_cluster_invitations", "invitations"),
    (0x00020042, "update_cluster_invitation", "invitations"),
    (0x00020043, "update_cluster_invitation", "invitations"),
    (0x00020047, "cancel_cluster_invitation", "invitations"),
    // the audit log
    (0x00070005, "get_audit_by_cluster", "audit-log"),
    (0x00070006, "get_audit_by_cluster", "audit-log"),
    // OTP mint
    (0x0003002A, "generate_join_otp", "otp-mint"),
    (0x0003002B, "generate_join_otp", "otp-mint"),
    (0x0003002C, "generate_reconnect_otp", "otp-mint"),
    (0x0003002D, "generate_reconnect_otp", "otp-mint"),
    // incidents
    (0x00040019, "acknowledge_incident", "incidents"),
    (0x0004001A, "acknowledge_incident", "incidents"),
    // server routes that need the cluster Admin role
    (0x00030017, "update_server", "server-admin"),
    (0x00030018, "update_server", "server-admin"),
    (0x0003001A, "pause_server", "server-admin"),
    (0x0003001B, "pause_server", "server-admin"),
    (0x0003001D, "delete_server", "server-admin"),
    (0x0003001E, "delete_server", "server-admin"),
    // creating an alert rule, a rule group or a process favorite: Manager or higher (VEZHA-105);
    // an outsider is refused with the same code and a line with the caller role `none`
    (0x00050002, "create_alert_rule", "alert-create"),
    (0x00050004, "create_alert_rule", "alert-create"),
    (0x00050018, "create_alert_rule_group", "alert-create"),
    (0x000F0005, "create_process_favorite", "alert-create"),
    (0x000D0003, "upgrade_agent", "server-admin"),
    (0x000D0004, "upgrade_agent", "server-admin"),
    (
        0x00FF0004,
        "require_server_cluster_admin_db",
        "server-admin",
    ),
    (
        0x00FF0005,
        "require_server_cluster_admin_db",
        "server-admin",
    ),
];

/// The codes of the six server gates and of the outsider branch: they pass as `code` through
/// the one shared site, `verify_server_role_with` (checked in the sweep).
const SERVER_GATE_CODES: [u64; 7] = [
    0x000B0009, 0x000B000A, 0x000B000B, 0x000B000C, 0x000B000D, 0x000B000E, 0x00030022,
];

/// Is `code` the code of a refusal that goes through the helper (a role gate, the six server
/// gates, the outsider branch of a server route, the licence rule of the licence gate)?
pub(crate) fn is_role_code(code: u64) -> bool {
    code == 0x00080039
        || SERVER_GATE_CODES.contains(&code)
        || ROLE_SITES.iter().any(|(listed, _, _)| *listed == code)
}

/// Role refusals of the in-memory twins (no business database): the same rule, a different
/// storage path that the HTTP matrices of the database tier cannot reach.
const IN_MEMORY_TWINS: [u64; 22] = [
    0x0002000A, 0x0002000F, 0x00020018, 0x00020019, 0x00020022, 0x00020024, 0x00020026, 0x0002002F,
    0x00020031, 0x00020032, 0x00070006, 0x0003002B, 0x0003002D, 0x00030017, 0x00030018, 0x0003001A,
    0x0003001B, 0x0003001D, 0x0003001E, 0x000D0003, 0x000D0004, 0x00050004,
];

/// Every other `ApiError::forbidden` code of main.rs, with why it is not a ROLE refusal. A new
/// 403 must be added here (it is not a role decision) or built through `refuse_role` (it is).
const NOT_A_ROLE_GATE: &[(u64, &str)] = &[
    // account state and switches
    (0x00010012, "self-serve registration is off"),
    (0x00010016, "account has been deleted"),
    (0x00010017, "account has been blocked"),
    (0x00010029, "account has been paused (VEZHA-91)"),
    // the caller IS a platform admin; the refusal is about the target, another platform admin
    (
        0x00080042,
        "peer platform admin cannot be blocked, deleted or re-roled (VEZHA-88)",
    ),
    // no membership at all: "access denied" for an outsider, not a role below a minimum
    (0x00020001, "membership"),
    (0x00020002, "membership"),
    (0x00020003, "membership"),
    (0x00020036, "membership"),
    (0x00020038, "membership"),
    (0x0002003A, "membership"),
    (0x0002003C, "membership"),
    (0x00030002, "membership"),
    (0x00030004, "membership"),
    (0x00030007, "membership"),
    (0x0003000A, "membership"),
    (0x0003000C, "membership: the outsider of the join OTP route"),
    (0x0003000E, "membership: the outsider of the join OTP route"),
    (
        0x00030011,
        "membership: the outsider of the reconnect OTP route",
    ),
    (
        0x00030014,
        "membership: the outsider of the reconnect OTP route",
    ),
    (
        0x00030022,
        "membership: the answer of every server route; a role gate logs it too",
    ),
    (0x00040002, "membership"),
    (0x00040004, "membership"),
    (0x00040007, "membership"),
    (0x0004000A, "membership"),
    (0x0004000D, "membership"),
    (0x00040010, "membership"),
    (0x00040014, "membership"),
    (0x00040017, "membership"),
    (0x0004001D, "membership"),
    (0x0005000E, "membership"),
    (0x00050010, "membership"),
    (0x00050012, "membership"),
    (0x00050015, "membership"),
    (0x00070002, "membership: the outsider of the audit route"),
    (0x00070004, "membership: the outsider of the audit route"),
    (0x000A0002, "membership"),
    (
        0x000A0004,
        "/metrics is for a platform admin or the scrape token (VEZHA-64): a platform-level gate, not a cluster or server role",
    ),
    (0x000F0002, "membership"),
    // the object belongs to another user (the creator, the cluster owner or a platform admin)
    (0x00050006, "ownership of an alert rule"),
    (0x00050008, "ownership of an alert rule"),
    (0x0005000A, "ownership of an alert rule"),
    (0x0005000C, "ownership of an alert rule"),
    (0x0005001B, "ownership of an alert rule group"),
    (0x0005001E, "ownership of an alert rule group"),
    (0x000F0009, "ownership of a process favorite"),
    // the Origin of a WebSocket handshake is not the application's own (VEZHA-144)
    (
        0x000B0004,
        "WebSocket Origin check: a cross-site handshake, not a role",
    ),
    // the platform administrator role: not a cluster or server role (follow-up)
    (0x0008000B, "platform admin"),
    (0x00080038, "platform admin"),
    // a business rule, not a role
    (0x0003001F, "the agent's own service cannot be controlled"),
    (0x000D0032, "the licence plan"),
    // the remote-session gate (VEZHA-146): the server's state, not the caller's role
    (
        0x000B000F,
        "a paused server opens no remote-control session",
    ),
    (0x000B0010, "no licence in force: no remote-control session"),
];

/// The production part of main.rs.
fn production_source() -> String {
    let full = include_str!("main.rs").replace("\r\n", "\n");
    let end = full.rfind("\n#[cfg(test)]\nmod tests {").expect(
        "the tests module of main.rs (point the scan at the moved handlers if they left main.rs)",
    );
    full[..end].to_string()
}

/// The text of the call whose `(` is at `open` (string literals skipped).
fn call_text(source: &str, open: usize) -> &str {
    let bytes = source.as_bytes();
    let (mut depth, mut i, mut in_string) = (0usize, open, false);
    while i < bytes.len() {
        let c = bytes[i];
        if in_string {
            if c == b'\\' {
                i += 1;
            } else if c == b'"' {
                in_string = false;
            }
        } else {
            match c {
                b'"' => in_string = true,
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        return &source[open..=i];
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    panic!("an unclosed call");
}

/// The name of the function that holds byte offset `at`.
fn enclosing_fn(source: &str, at: usize) -> String {
    let head = &source[..at];
    let found = [
        "\nasync fn ",
        "\nfn ",
        "\npub(crate) fn ",
        "\npub(crate) async fn ",
    ]
    .iter()
    .filter_map(|marker| head.rfind(marker).map(|i| (i, marker.len())))
    .max()
    .expect("a function");
    source[found.0 + found.1..]
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect()
}

/// The first `0x...` literal of `text`, or the value of the first `codes::NAME` constant when
/// that comes first (the run's codes are named in `codes.rs`, which is where they are resolved).
fn first_hex(text: &str) -> Option<u64> {
    let named = text
        .find("codes::")
        .filter(|named| text.find("0x").is_none_or(|literal| *named < literal));
    if let Some(named) = named {
        let name: String = text[named + "codes::".len()..]
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        return crate::codes::code_of(&name);
    }
    let at = text.find("0x")?;
    let digits: String = text[at + 2..]
        .chars()
        .take_while(|c| c.is_ascii_hexdigit())
        .collect();
    u64::from_str_radix(&digits, 16).ok()
}

/// Every call of `name(` outside its own definition: `(offset of the '(', the call's text)`.
fn calls_of(source: &str, name: &str) -> Vec<(usize, String)> {
    let needle = format!("{name}(");
    let mut found = Vec::new();
    let mut from = 0;
    while let Some(at) = source[from..].find(&needle) {
        let start = from + at;
        from = start + needle.len();
        let before = &source[..start];
        let is_definition = before.ends_with("fn ");
        let is_part_of_longer_name = before
            .chars()
            .next_back()
            .is_some_and(|c| c.is_alphanumeric() || c == '_');
        let is_comment = source[..start]
            .rsplit('\n')
            .next()
            .is_some_and(|line| line.trim_start().starts_with("//"));
        if is_definition || is_part_of_longer_name || is_comment {
            continue;
        }
        let open = start + name.len();
        found.push((open, call_text(source, open).to_string()));
    }
    found
}

/// A role-gated 403 must be built by the helper, so that its refusal is logged. Scans main.rs:
/// - every `ApiError::forbidden(` is the helper's own, a classified non-role code, or a failure;
/// - every role site of the inventory is a call of the helper (or of `otp_role_denied`, which
///   calls it) inside the function the inventory names; no helper call is outside the inventory;
/// - `verify_server_role_with` (the six server gates) logs both its refusals;
/// - the licence-owner refusal logs through `log_role_refusal`;
/// - no 403 `ApiError` is built by hand, and every handler that asks for a caller's cluster role
///   either refuses through the helper or is named below as one that only reads it.
#[test]
fn every_role_gated_refusal_is_built_by_the_helper_and_the_inventory_matches_the_code() {
    let source = production_source();

    // 1. every ApiError::forbidden is classified
    let mut helper_own = 0;
    for (open, call) in calls_of(&source, "ApiError::forbidden") {
        let function = enclosing_fn(&source, open);
        if function == "refuse_role" {
            helper_own += 1;
            continue;
        }
        if function == "verify_server_access_with" {
            // the outsider of every server route (ERR_NO_ACCESS_TO_SERVER, listed below)
            continue;
        }
        let code = first_hex(&call).unwrap_or_else(|| {
            panic!("{function}: an ApiError::forbidden whose code is not a literal: {call}")
        });
        assert!(
            NOT_A_ROLE_GATE.iter().any(|(listed, _)| *listed == code),
            "{function}: 403 0x{code:08X} is built by hand and is not classified. A ROLE refusal \
             must be built with `refuse_role` (it logs the refusal, VEZHA-226) and listed in \
             ROLE_SITES and in TESTING.md (\"Role refusals\"); a refusal that is not about a role \
             goes in NOT_A_ROLE_GATE with its reason"
        );
        assert!(
            !ROLE_SITES.iter().any(|(listed, _, _)| *listed == code),
            "{function}: the role code 0x{code:08X} is built with ApiError::forbidden and not with refuse_role"
        );
    }
    assert_eq!(
        helper_own, 1,
        "ApiError::forbidden inside refuse_role: once"
    );
    assert_eq!(
        source.matches("status: StatusCode::FORBIDDEN").count(),
        1,
        "a 403 ApiError built by hand around the helper (`ApiError::forbidden` is the one constructor)"
    );

    // 2. the inventory against the code
    let mut helper_calls = calls_of(&source, "refuse_role");
    helper_calls.extend(calls_of(&source, "otp_role_denied"));
    let mut seen: Vec<(u64, String)> = Vec::new();
    for (open, call) in &helper_calls {
        let function = enclosing_fn(&source, *open);
        if function == "otp_role_denied" {
            continue; // the wrapper calls refuse_role with its `code` argument
        }
        if function == "verify_server_role_with" {
            continue; // checked below
        }
        let code = first_hex(call).unwrap_or_else(|| panic!("{function}: no code in {call}"));
        seen.push((code, function));
    }
    for (code, function, group) in ROLE_SITES {
        assert!(
            seen.contains(&(code, function.to_string())),
            "{group}: role code 0x{code:08X} is not refused by `refuse_role` / `otp_role_denied` in {function}"
        );
    }
    for (code, function) in &seen {
        assert!(
            ROLE_SITES
                .iter()
                .any(|(listed, handler, _)| listed == code && handler == function),
            "{function} refuses a role with 0x{code:08X} and the inventory (ROLE_SITES, TESTING.md) does not list it"
        );
    }
    // a code listed twice or both ways is a mistake of the table
    for (code, _, _) in ROLE_SITES {
        assert!(
            !NOT_A_ROLE_GATE.iter().any(|(listed, _)| *listed == code),
            "0x{code:08X} is both a role site and not one"
        );
    }

    // 3. the six server gates: one shared site that logs both of its refusals, and each gate
    //    is one call of it with its own code
    let gate_start = source
        .find("async fn verify_server_role_with(")
        .expect("the shared gate");
    let gate_end = source[gate_start..]
        .find("\n}\n")
        .map(|n| gate_start + n)
        .unwrap();
    assert_eq!(
        source[gate_start..gate_end].matches("refuse_role(").count(),
        2,
        "verify_server_role_with logs the outsider and the role refusal"
    );
    assert!(
        !source[gate_start..gate_end].contains("Err(ApiError::forbidden"),
        "verify_server_role_with builds no 403 by hand"
    );
    for (name, _, code) in SERVER_GATES {
        let start = source
            .find(&format!("async fn {name}("))
            .unwrap_or_else(|| panic!("no gate {name}"));
        let mut body = &source[start..start + source[start..].find("\n}\n").unwrap()];
        // the remote-control gate is a one-line wrapper of its `_with` twin (the watchdog's)
        let twin = format!("async fn {name}_with(");
        if let Some(twin_start) = source.find(&twin) {
            body = &source[twin_start..twin_start + source[twin_start..].find("\n}\n").unwrap()];
        }
        assert!(
            body.contains(&format!("0x{code:08X}"))
                && (body.contains("verify_server_role(")
                    || body.contains("verify_server_role_with(")),
            "{name} is not a call of the shared gate with its code 0x{code:08X}"
        );
    }

    // 4. the licence-owner gate logs through the helper
    let license = {
        let start = source
            .find("async fn require_license_of_cluster_owner_db(")
            .unwrap();
        &source[start..start + source[start..].find("\n}\n").unwrap()]
    };
    assert!(
        license.contains("log_role_refusal(") && license.contains("0x00080039"),
        "the licence-owner refusal logs through log_role_refusal"
    );
    assert_eq!(
        calls_of(&source, "log_role_refusal").len(),
        2,
        "log_role_refusal is called by refuse_role and by the licence-owner gate and nowhere else"
    );

    // 5. a handler that asks for the caller's cluster role refuses through the helper, unless
    //    it only reads the role
    let only_reads: [(&str, &str); 2] = [
        ("get_caller_cluster_role_db", "the lookup itself"),
        (
            "server_role_rank_with",
            "the lookup behind the gates (they log)",
        ),
    ];
    for marker in [
        "get_caller_cluster_role_db(",
        "get_caller_cluster_role_mem(",
        "get_member_role_db(",
    ] {
        for (open, _) in calls_of(&source, marker.trim_end_matches('(')) {
            let function = enclosing_fn(&source, open);
            if only_reads.iter().any(|(name, _)| *name == function) {
                continue;
            }
            let start = source.find(&format!("fn {function}(")).unwrap();
            let end = start + source[start..].find("\n}\n").unwrap();
            let body = &source[start..end];
            assert!(
                body.contains("refuse_role(")
                    || body.contains("otp_role_denied(")
                    || READS_THE_ROLE_ONLY
                        .iter()
                        .any(|(name, _)| *name == function),
                "{function} asks for the caller's cluster role and neither refuses through the \
                 helper nor is listed in READS_THE_ROLE_ONLY (a new role gate? use refuse_role)"
            );
        }
    }
}

/// Handlers that look at the caller's cluster role and refuse nobody for it: they decide what an
/// answer contains, not whether it is given.
const READS_THE_ROLE_ONLY: [(&str, &str); 5] = [
    (
        "require_may_modify_cluster_object_db",
        "the ownership gate of VEZHA-125: the creator or a cluster Admin / Owner; it refuses with the family's own ownership 403 (listed under NOT_A_ROLE_GATE as ownership), not as a role refusal",
    ),
    (
        "update_alert_rule",
        "the in-memory twin of the ownership gate of VEZHA-125 (`0x00050008`, ownership, see NOT_A_ROLE_GATE)",
    ),
    (
        "delete_alert_rule",
        "the in-memory twin of the ownership gate of VEZHA-125 (`0x0005000C`, ownership, see NOT_A_ROLE_GATE)",
    ),
    (
        "list_process_favorites",
        "shows the full command-line patterns only from the container-logs level (VEZHA-215)",
    ),
    (
        "list_incidents_by_cluster",
        "filters the list of incidents by role, refuses nobody",
    ),
];
