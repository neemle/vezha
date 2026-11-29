//! VEZHA-226 (QA): what the dev tests of `role_refusal_log_tests` do not reach.
//!
//! * the helper under load: many threads on one key count exactly, a table never grows past its
//!   cap and never loses a line, 10 000 probes of one route log a bounded number of lines;
//! * nothing the request carried (query, body, headers, user agent, email, cookie) reaches a
//!   log line, whichever gate refuses;
//! * every answer of the byte corpus (`role_refusal_corpus_tests`) that is a role refusal leaves
//!   exactly one line, and one that is not leaves none;
//! * the audit rows of the two OTP mints: a failing audit table never stops a mint (the
//!   convention of `write_audit_log`, VEZHA-214: the failure is counted and logged), the audit
//!   API lists the rows, and the code is in no row.

use super::*;
use crate::characterization::{
    Env, TestDirs, Who, assert_clean_environment, build_database_app, call, scalar, token_spec,
};
use crate::enrolment_otp_tests::capture_warnings;
use crate::http_characterization_clusters_tests::SUITE;
use crate::http_harness::TestRequest;
use crate::role_refusal_corpus_tests::{Answer, run_corpus_observed};

fn lines_with(needle: &str) -> Vec<String> {
    capture_warnings()
        .text()
        .lines()
        .filter(|line| line.contains(needle))
        .map(str::to_string)
        .collect()
}

// ---------------------------------------------------------------------------------------------
// the helper under load
// ---------------------------------------------------------------------------------------------

#[test]
fn many_threads_on_one_key_log_exactly_the_burst_and_count_the_rest_exactly() {
    capture_warnings();
    const THREADS: usize = 32;
    const EACH: usize = 2000;
    let (user, cluster) = (Uuid::new_v4(), Uuid::new_v4());
    let code = 0x00020013_u64;
    let handles: Vec<_> = (0..THREADS)
        .map(|_| {
            std::thread::spawn(move || {
                let auth = AuthContext {
                    user_id: user,
                    is_admin: false,
                };
                for _ in 0..EACH {
                    log_role_refusal(
                        &auth,
                        GateResource::Cluster(cluster),
                        "Admin",
                        "Viewer",
                        code,
                    );
                }
            })
        })
        .collect();
    for handle in handles {
        handle.join().unwrap();
    }
    let lines = lines_with(&format!("user_id={user} "));
    assert_eq!(
        lines.len(),
        ROLE_REFUSAL_LOG_BURST as usize,
        "exactly the burst is logged under contention"
    );
    // nothing is lost: the limiter holds (logged, suppressed) = (burst, the rest), exactly
    let limiter = ROLE_REFUSAL_LIMITER.get().expect("used above");
    let state = limiter.lock().unwrap();
    let (logged, suppressed) = state
        .seen
        .get(&(user, cluster, code))
        .expect("the key")
        .counts();
    assert_eq!(logged, ROLE_REFUSAL_LOG_BURST);
    assert_eq!(
        logged as usize + suppressed as usize,
        THREADS * EACH,
        "every refusal is either a line or a counted suppression"
    );
}

#[test]
fn a_hundred_thousand_distinct_keys_never_grow_the_table_and_never_lose_a_line() {
    let started = Instant::now();
    let mut limiter = RefusalLogLimiter::new(
        ROLE_REFUSAL_LOG_BURST,
        ROLE_REFUSAL_LOG_WINDOW,
        ROLE_REFUSAL_LOG_MAX_KEYS,
    );
    let now = Instant::now();
    let user = Uuid::from_u128(7);
    for n in 0..100_000u128 {
        assert_eq!(
            limiter.admit((user, Uuid::from_u128(n), 0x000B0009), now),
            RefusalLogging::Log { suppressed: 0 },
            "key {n}: a line is never dropped for lack of room"
        );
        assert!(limiter.seen.len() <= ROLE_REFUSAL_LOG_MAX_KEYS);
    }
    // the cost of a full table (a scan per new key) stays small enough for a request path
    let took = started.elapsed();
    assert!(
        took < StdDuration::from_secs(120),
        "100 000 new keys against a full table took {took:?}"
    );
    eprintln!("100 000 new keys against a full table: {took:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn ten_thousand_probes_of_one_route_log_a_bounded_number_of_lines() {
    capture_warnings();
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let fixture = built.fixture.as_ref().expect("a database app");
    let user = fixture.id("user_id");
    let cluster = fixture.id("cluster_id");
    // BERSERK stage 2 (VEZHA-81 debt "runs > 60 s"): the token is minted ONCE. `call` minted an
    // RS256 token per request, and `jsonwebtoken` with `rust_crypto` signs RSA-2048 in about a
    // tenth of a second in a debug build, so 10 000 probes spent their time signing, not probing
    // (the route itself runs the same one statement as before VEZHA-81).
    let token = built
        .app
        .stub
        .mint(&token_spec(Who::Viewer, built.fixture.as_ref()));
    let path = fixture.resolve("/api/clusters/{cluster_id}/invitations");
    let started = Instant::now();
    let mut statuses = std::collections::BTreeMap::new();
    for _ in 0..10_000 {
        let response = built
            .app
            .fetch(
                TestRequest::new("GET", &path)
                    .client_ip(&crate::http_harness::next_client_ip())
                    .bearer(&token),
            )
            .await;
        *statuses.entry(response.status.as_u16()).or_insert(0u32) += 1;
    }
    let took = started.elapsed();
    assert_eq!(statuses.len(), 1, "{statuses:?}");
    assert_eq!(statuses.get(&403), Some(&10_000));
    let lines = lines_with(&format!("user_id={user} "));
    let lines: Vec<_> = lines
        .into_iter()
        .filter(|line| line.contains("code=0x0002003E "))
        .collect();
    let windows = took.as_secs() / ROLE_REFUSAL_LOG_WINDOW.as_secs() + 1;
    assert!(
        lines.len() as u64 <= u64::from(ROLE_REFUSAL_LOG_BURST) * windows,
        "{} lines in {took:?} ({windows} windows)",
        lines.len()
    );
    // what the lines say adds up: logged + counted + still pending = 10 000
    let reported: u64 = lines
        .iter()
        .map(|line| {
            let tail = line
                .split("suppressed_since_last_line=")
                .nth(1)
                .expect("field");
            tail.split_whitespace()
                .next()
                .unwrap()
                .parse::<u64>()
                .unwrap()
        })
        .sum();
    let limiter = ROLE_REFUSAL_LIMITER.get().unwrap().lock().unwrap();
    let (logged_now, suppressed_now) = limiter
        .seen
        .get(&(user, cluster, 0x0002003E))
        .expect("the key")
        .counts();
    assert_eq!(
        lines.len() as u64 + reported + suppressed_now,
        10_000,
        "lines {} + reported {reported} + pending {suppressed_now} (window logged {logged_now})",
        lines.len()
    );
    eprintln!(
        "10 000 probes in {took:?}: {} lines, {reported} reported suppressed, {suppressed_now} pending, {} keys in the table",
        lines.len(),
        limiter.seen.len()
    );
}

// ---------------------------------------------------------------------------------------------
// nothing of the request in the log
// ---------------------------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn no_gate_logs_anything_the_request_carried_in_any_of_its_parts() {
    capture_warnings();
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let fixture = built.fixture.as_ref().expect("a database app");
    let sentinel = "QA226SENTINEL";
    let routes: [(&str, &str, Option<&str>); 9] = [
        (
            "PUT",
            "/api/clusters/{cluster_id}",
            Some(r#"{"name":"QA226SENTINEL-name"}"#),
        ),
        (
            "POST",
            "/api/clusters/{cluster_id}/members",
            Some(r#"{"email":"qa226sentinel@vezha.test","role":"Viewer"}"#),
        ),
        ("GET", "/api/clusters/{cluster_id}/audit", None),
        ("GET", "/api/clusters/{cluster_id}/invitations", None),
        (
            "POST",
            "/api/clusters/{cluster_id}/servers/generate-otp",
            None,
        ),
        (
            "PUT",
            "/api/clusters/{cluster_id}/servers/{server_id}",
            Some(r#"{"name":"QA226SENTINEL-server"}"#),
        ),
        (
            "GET",
            "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches",
            None,
        ),
        (
            "POST",
            "/api/clusters/{cluster_id}/servers/{server_id}/docker/images/prune",
            None,
        ),
        (
            "POST",
            "/api/clusters/{cluster_id}/servers/{server_id}/license-assignments",
            Some(r#"{"licenseId":"{foreign_license_id}"}"#),
        ),
    ];
    let mut users = Vec::new();
    for who in [Who::Viewer, Who::Manager, Who::ClusterAdmin, Who::Outsider] {
        let token = built.app.stub.mint(&token_spec(who, Some(fixture)));
        for (method, path, body) in routes {
            let path = format!(
                "{}?note={sentinel}-query&search={sentinel}",
                fixture.resolve(path)
            );
            let mut request = TestRequest::new(method, &path)
                .client_ip("203.0.113.77")
                .bearer(&token)
                .header("user-agent", &format!("{sentinel}-agent/1.0"))
                .header("referer", &format!("https://{sentinel}.example/"))
                .header("x-qa", &format!("{sentinel}-header"))
                .cookie("session", &format!("{sentinel}-cookie"));
            if let Some(body) = body {
                request = request.json_body(&fixture.resolve(body));
            }
            let response = built.app.fetch(request).await;
            assert_ne!(response.status.as_u16(), 500, "{method} {path}");
        }
        users.push(match who {
            Who::Viewer => fixture.id("user_id"),
            Who::Manager => fixture.id("manager_user_id"),
            Who::ClusterAdmin => fixture.id("admin_user_id"),
            _ => fixture.id("outsider_user_id"),
        });
    }
    let all = capture_warnings().text();
    let needle = sentinel.to_ascii_lowercase();
    let leaked: Vec<&str> = all
        .lines()
        .filter(|line| line.to_ascii_lowercase().contains(&needle))
        .collect();
    assert!(
        leaked.is_empty(),
        "the request reached the log:\n{}",
        leaked.join("\n")
    );
    for user in users {
        let refusals = lines_with(&format!("user_id={user} "))
            .into_iter()
            .filter(|line| line.contains("role gate refused the request"))
            .count();
        assert!(refusals > 0, "{user} was refused and left no line");
    }
    for forbidden in ["203.0.113.77", "Bearer", "eyJ", "qa226sentinel@vezha.test"] {
        let hits: Vec<&str> = all
            .lines()
            .filter(|line| {
                line.contains("role gate refused the request") && line.contains(forbidden)
            })
            .collect();
        assert!(hits.is_empty(), "{forbidden:?} in a refusal line: {hits:?}");
    }
}

// ---------------------------------------------------------------------------------------------
// the corpus: one line per role refusal, none for anything else
// ---------------------------------------------------------------------------------------------

fn user_of(built: &crate::characterization::Built, who: Who) -> Uuid {
    let fixture = built.fixture.as_ref().unwrap();
    fixture.id(match who {
        Who::Viewer => "user_id",
        Who::Manager => "manager_user_id",
        Who::ClusterAdmin => "admin_user_id",
        Who::Owner => "owner_user_id",
        Who::Admin => "platform_admin_user_id",
        _ => "outsider_user_id",
    })
}

fn refusal_count(user: Uuid) -> usize {
    lines_with(&format!("user_id={user} "))
        .iter()
        .filter(|line| line.contains("role gate refused the request"))
        .count()
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn every_role_refusal_of_the_corpus_leaves_exactly_one_line_and_no_other_answer_any() {
    capture_warnings();
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let mut totals: std::collections::HashMap<Uuid, usize> = std::collections::HashMap::new();
    for who in [
        Who::Viewer,
        Who::Manager,
        Who::ClusterAdmin,
        Who::Owner,
        Who::Admin,
        Who::Outsider,
    ] {
        totals.insert(user_of(&built, who), 0);
    }
    let mut by_code: std::collections::BTreeMap<String, (u32, u32)> =
        std::collections::BTreeMap::new();
    let mut problems: Vec<String> = Vec::new();
    let mut seen_refusals: std::collections::HashMap<(Uuid, u64), u32> =
        std::collections::HashMap::new();
    run_corpus_observed(&built, &mut |answer: &Answer| {
        let Some(who) = answer.who else { return };
        let user = user_of(&built, who);
        let now = refusal_count(user);
        let before = totals.insert(user, now).unwrap_or(0);
        let delta = now - before;
        let code = code_of(&answer.response).unwrap_or_default();
        let status = answer.response.status.as_u16();
        let entry = by_code.entry(format!("{status} {code}")).or_insert((0, 0));
        if delta == 0 {
            entry.0 += 1;
        } else {
            entry.1 += 1;
        }
        if delta > 1 {
            problems.push(format!(
                "{} {} as {who:?}: {delta} lines",
                answer.method, answer.path
            ));
        }
        let numeric = u64::from_str_radix(code.trim_start_matches("0x"), 16).unwrap_or(0);
        let role = crate::role_refusal_log_tests::is_role_code(numeric);
        let refused = status == 403 || status == 404;
        // the burst cap: the 11th refusal of one (user, code) inside a minute may be counted
        // instead of logged (the corpus asks the same outsider the same server that often)
        let earlier = seen_refusals.entry((user, numeric)).or_insert(0u32);
        let capped = *earlier >= ROLE_REFUSAL_LOG_BURST && delta == 0;
        if refused && role {
            *earlier += 1;
        }
        if refused && role && delta != 1 && !capped {
            problems.push(format!(
                "{} {} as {who:?}: role refusal {code} left {delta} lines",
                answer.method, answer.path
            ));
        }
        if !role && delta != 0 {
            problems.push(format!(
                "{} {} as {who:?}: {status} {code} is no role refusal but left {delta} lines",
                answer.method, answer.path
            ));
        }
    })
    .await;
    for (code, (silent, logged)) in &by_code {
        eprintln!("{code}: {logged} logged, {silent} silent");
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

fn code_of(response: &crate::http_harness::HttpResponse) -> Option<String> {
    response.json()["code"].as_str().map(str::to_string)
}

// ---------------------------------------------------------------------------------------------
// the audit rows of the two mints
// ---------------------------------------------------------------------------------------------

async fn plant_failing_audit_table(built: &crate::characterization::Built) {
    let client = connect_postgres(built.app.db.as_ref().unwrap().url(), "qa226-audit-fault")
        .await
        .expect("connect");
    client
        .batch_execute(
            "CREATE FUNCTION qa226_fail_audit() RETURNS trigger LANGUAGE plpgsql AS \
             $f$ BEGIN RAISE EXCEPTION 'planted audit failure'; END $f$; \
             CREATE TRIGGER qa226_fail_audit BEFORE INSERT ON audit_log \
             FOR EACH ROW EXECUTE FUNCTION qa226_fail_audit();",
        )
        .await
        .expect("plant the failing audit table");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failing_audit_table_never_stops_an_otp_mint_and_the_failure_is_counted_and_logged() {
    capture_warnings();
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    plant_failing_audit_table(&built).await;
    let before = metrics::audit_write_failures().get();
    let join = call(
        &built,
        Some(Who::ClusterAdmin),
        "POST",
        "/api/clusters/{cluster_id}/servers/generate-otp",
        None,
    )
    .await;
    assert_eq!(join.status, StatusCode::OK, "{}", join.text());
    let join_code = join.json()["otp"].as_str().unwrap().to_string();
    let reconnect = call(
        &built,
        Some(Who::Owner),
        "POST",
        "/api/clusters/{cluster_id}/servers/{server_id}/reconnect-otp",
        None,
    )
    .await;
    assert_eq!(reconnect.status, StatusCode::OK, "{}", reconnect.text());
    let reconnect_code = reconnect.json()["otp"].as_str().unwrap().to_string();
    assert!(
        metrics::audit_write_failures().get() >= before + 2,
        "both failed rows are counted"
    );
    // the codes were stored: the mint is not undone by the failed row
    assert_eq!(
        scalar(
            &built,
            &format!(
                "SELECT count(*)::text FROM cluster_join_otps WHERE cluster_id = '{{cluster_id}}' AND otp = '{join_code}'"
            )
        )
        .await,
        "1"
    );
    assert_eq!(
        scalar(
            &built,
            &format!(
                "SELECT count(*)::text FROM server_reconnect_otps WHERE server_id = '{{server_id}}' AND otp = '{reconnect_code}'"
            )
        )
        .await,
        "1"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM audit_log WHERE action IN ('JoinOtpGenerate', 'ReconnectOtpGenerate')"
        )
        .await,
        "0"
    );
    // logged at ERROR with the action, the cause and the count, never the code
    let logged = lines_with("audit row NOT written");
    let mine: Vec<_> = logged
        .iter()
        .filter(|line| line.contains("JoinOtpGenerate") || line.contains("ReconnectOtpGenerate"))
        .collect();
    assert!(mine.len() >= 2, "{logged:?}");
    for line in mine {
        assert!(line.contains("ERROR"), "{line}");
        assert!(
            !line.contains(&join_code) && !line.contains(&reconnect_code),
            "{line}"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_audit_api_lists_the_mint_rows_with_the_actor_the_ip_and_never_the_code() {
    capture_warnings();
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let join = "/api/clusters/{cluster_id}/servers/generate-otp";
    let reconnect = "/api/clusters/{cluster_id}/servers/{server_id}/reconnect-otp";
    let fixture = built.fixture.as_ref().unwrap();
    // three mints in a known order, the platform admin last, each from its own address
    let mut codes = Vec::new();
    for (who, path, ip) in [
        (Who::ClusterAdmin, join, "198.51.100.1"),
        (Who::Owner, reconnect, "198.51.100.2"),
        (Who::Admin, join, "198.51.100.3"),
    ] {
        let token = built.app.stub.mint(&token_spec(who, Some(fixture)));
        let request = TestRequest::new("POST", &fixture.resolve(path))
            .bearer(&token)
            .client_ip(ip);
        let response = built.app.fetch(request).await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{who:?}: {}",
            response.text()
        );
        codes.push(response.json()["otp"].as_str().unwrap().to_string());
        // the order of the rows is the order of the mints
        tokio::time::sleep(StdDuration::from_millis(20)).await;
    }
    let listed = call(
        &built,
        Some(Who::Owner),
        "GET",
        "/api/clusters/{cluster_id}/audit?pageSize=100",
        None,
    )
    .await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.text());
    let body = listed.json();
    let items = body["items"].as_array().expect("items");
    let mints: Vec<&serde_json::Value> = items
        .iter()
        .filter(|item| {
            matches!(
                item["action"].as_str(),
                Some("JoinOtpGenerate" | "ReconnectOtpGenerate")
            )
        })
        .collect();
    assert_eq!(mints.len(), 3, "{body}");
    // newest first
    let actions: Vec<&str> = mints
        .iter()
        .map(|m| m["action"].as_str().unwrap())
        .collect();
    assert_eq!(
        actions,
        ["JoinOtpGenerate", "ReconnectOtpGenerate", "JoinOtpGenerate"]
    );
    let ips: Vec<&str> = mints
        .iter()
        .map(|m| m["ip"].as_str().unwrap_or("-"))
        .collect();
    assert_eq!(ips, ["198.51.100.3", "198.51.100.2", "198.51.100.1"]);
    for item in &mints {
        assert!(
            item["metadata"].as_object().is_none_or(|m| m.is_empty()),
            "{item}"
        );
        assert!(
            item["actorId"].as_str().unwrap().contains('@'),
            "the actor renders as an email: {item}"
        );
    }
    assert_eq!(mints[1]["resourceType"], "Server");
    assert_eq!(mints[2]["resourceType"], "Cluster");
    assert_eq!(mints[1]["resourceId"], fixture.id("server_id").to_string());
    for code in &codes {
        assert!(
            !body.to_string().contains(code.as_str()),
            "the code {code} is listed"
        );
    }
    // a cluster Admin reads the same rows; a Viewer is refused (and that is logged)
    let admin = call(
        &built,
        Some(Who::ClusterAdmin),
        "GET",
        "/api/clusters/{cluster_id}/audit",
        None,
    )
    .await;
    assert_eq!(admin.status, StatusCode::OK);
    assert_eq!(
        call(
            &built,
            Some(Who::Viewer),
            "GET",
            "/api/clusters/{cluster_id}/audit",
            None
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    // the stored order agrees with the response order
    assert_eq!(
        scalar(
            &built,
            "SELECT string_agg(action, ',' ORDER BY created_at, id) FROM audit_log \
             WHERE action IN ('JoinOtpGenerate', 'ReconnectOtpGenerate')"
        )
        .await,
        "JoinOtpGenerate,ReconnectOtpGenerate,JoinOtpGenerate"
    );
}

// ---------------------------------------------------------------------------------------------
// the sweep, beyond `ApiError::forbidden`
// ---------------------------------------------------------------------------------------------

/// The sweep of `role_refusal_log_tests` sees `ApiError::forbidden(` and the `status:
/// StatusCode::FORBIDDEN` literal. A handler can still answer 403 without either: with a
/// `(StatusCode::FORBIDDEN, Json(..))` tuple, `StatusCode::from_u16(403)` or `.status(403)`, and
/// then it would refuse a role with no line. Every such spelling of the production source is
/// listed here with what it is; a new one fails this test until it is classified (a role refusal
/// goes through `refuse_role` instead).
#[test]
fn no_handler_answers_403_by_a_spelling_the_role_sweep_cannot_see() {
    let full = crate::source_corpus::MAIN.replace("\r\n", "\n");
    let end = full
        .rfind("\n#[cfg(test)]\nmod tests {")
        .expect("the tests module of main.rs");
    let source = &full[..end];
    let allowed: [(&str, &str); 5] = [
        (
            "status: StatusCode::FORBIDDEN,",
            "the one constructor, ApiError::forbidden",
        ),
        (
            "StatusCode::FORBIDDEN,",
            "VEZHA-25 A5 `mcp::protocol::serve`: the refusal of a browser `Origin` that is not the application's own \
             (the DNS-rebinding rule of the MCP transport), before any credential is read; a JSON-RPC error, not a \
             cluster role refusal of a signed-in caller",
        ),
        (
            "_ => StatusCode::FORBIDDEN,",
            "VEZHA-25 A3 `mcp::authz::Denial::status`: the status of a refused MCP CALL, decided by the token's grant, \
             the minting user's role and the server's mode, with its own stable codes (0x0010xxxx); not a cluster role \
             refusal of a signed-in caller, which goes through `refuse_role`",
        ),
        (
            "return (StatusCode::FORBIDDEN, Json(body)).into_response();",
            "the CSRF middleware (0x00010027), not a role",
        ),
        (
            "err.status == StatusCode::FORBIDDEN || err.status == StatusCode::NOT_FOUND",
            "the session watchdog reading a gate's answer",
        ),
        // (O3b: the userinfo call's `status == FORBIDDEN` "answer of Keycloak, not ours" moved into the identity adapter with the call;
        // no spelling of it is left in the backend, so its entry went with it)
    ];
    let mut unknown = Vec::new();
    for line in source.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        let spells_403 = trimmed.contains("StatusCode::FORBIDDEN")
            || trimmed.contains("from_u16(403)")
            || trimmed.contains(".status(403)")
            || trimmed.contains("FORBIDDEN.into_response");
        if spells_403 && !allowed.iter().any(|(text, _)| trimmed == *text) {
            unknown.push(trimmed.to_string());
        }
    }
    assert!(
        unknown.is_empty(),
        "a 403 built in a way the role sweep does not see (use `refuse_role` for a role \
         refusal, or list it in `allowed` with its reason):\n{}",
        unknown.join("\n")
    );
    for (text, why) in allowed {
        assert!(
            source.contains(text),
            "the allowed 403 `{text}` ({why}) is gone: update the list"
        );
    }
}
