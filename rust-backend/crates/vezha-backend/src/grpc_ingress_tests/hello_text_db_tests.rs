//! VEZHA-169: the free-text fields of an agent's join request and hello are stored bounded and
//! clean (database tier, over the real Enrollment and AgentControl servers).
//!
//! What is stored from the client: the join request's `hostname` (the server's `name` AND
//! `hostname`) and `os`; the hello's `agent_version` and `arch`. The limits are written here as
//! numbers on purpose (hostname 253 bytes, agent_version 64, os and arch 128): a test that read
//! them from the production constants would pass when someone raises a limit.
//!
//! The hello's HMAC covers `server_id`, `session_id`, the nonce and the timestamp, and is
//! checked BEFORE anything is sanitised: `a_signed_hello_..._is_admitted` signs a `session_id`
//! with control characters and expects the admission.

use super::*;

const OVERSIZED: usize = 100_000;

/// A join with `hostname` and `os` in the request; the stored `(name, hostname, os)` of the
/// server it made. The join must be accepted, whatever the text.
async fn joined(
    world: &World,
    client: &EnrollmentClient,
    hostname: &str,
    os: &str,
) -> (String, String, String) {
    let main = world.id("c_main");
    world.seed_join_otp("c_main", "222222", FUTURE).await;
    let mut request = join_request(main, "222222");
    request.hostname = hostname.to_string();
    request.os = os.to_string();
    let response = client
        .join_with_otp(request)
        .await
        .unwrap_or_else(|status| panic!("the join must not be refused: {status:?}"));
    let server: Uuid = response.server_id.parse().expect("a server id");
    let row = world
        .db
        .query_one(
            "SELECT name, hostname, os FROM servers WHERE id = $1",
            &[&server],
        )
        .await
        .expect("the new server row");
    (row.get("name"), row.get("hostname"), row.get("os"))
}

/// The stored `(agent_version, arch, last_seen_at is set)` after `hello` was said on a reset row
/// (and the stream ended). The hello must be admitted, whatever its text.
async fn said(
    world: &World,
    ingress: &Ingress,
    server: &str,
    hello: grpc::Hello,
) -> (Option<String>, Option<String>, bool) {
    let id = world.id(server);
    reset_server_row(world, id).await;
    let (outcome, online) = run_hello(world, ingress, hello, &[]).await;
    match outcome {
        HelloOutcome::Welcome(w) if w.admission == grpc::AdmissionStatus::Admitted as i32 => {
            assert!(online, "an admitted agent is registered in the hub");
        }
        other => panic!(
            "the hello must be admitted, got {}",
            render_outcome(world, &other, online)
        ),
    }
    let row = world
        .db
        .query_one(
            "SELECT agent_version, arch, COALESCE(last_seen_at > TIMESTAMPTZ '2001-01-01', false) AS seen FROM servers WHERE id = $1",
            &[&id],
        )
        .await
        .expect("the server row");
    (row.get("agent_version"), row.get("arch"), row.get("seen"))
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_one_statement_redeem_of_a_join_stores_the_sanitised_os_and_hostname_together() {
    // VEZHA-166 merged with VEZHA-169: the join's server is now created by `redeem_join_otp`
    // (one statement that also spends the code and issues the licence). It must be handed the
    // sanitised `os` and `hostname`, not the request's text: a dirty os and a dirty hostname in
    // ONE join, each oversized and full of control characters. With the raw os the NUL alone
    // fails the statement (the join, its licence and the code spend are one unit), and an
    // oversized raw os would be stored whole.
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    let owner = world.id("owner");
    let before = probe(&world, main, owner).await;
    let dirty_hostname = format!("we\nb\u{0}-01\u{202e}{}", "h".repeat(OVERSIZED));
    let dirty_os = format!("Win\u{0}dows\n\u{202e}11{}", "o".repeat(OVERSIZED));
    let (name, hostname, os) = joined(&world, &client, &dirty_hostname, &dirty_os).await;
    let expected_hostname: String = format!("web-01{}", "h".repeat(OVERSIZED))
        .chars()
        .take(253)
        .collect();
    let expected_os: String = format!("Windows11{}", "o".repeat(OVERSIZED))
        .chars()
        .take(128)
        .collect();
    assert_eq!(name, expected_hostname, "servers.name");
    assert_eq!(hostname, expected_hostname, "servers.hostname");
    assert_eq!(os, expected_os, "servers.os");
    assert_eq!(os.len(), 128);
    // the whole join is there: one licence and assignment for the one server, the code spent
    let after = probe(&world, main, owner).await;
    assert_eq!(after.join_otps, 0, "the code is spent");
    assert_eq!(after.servers - before.servers, 1);
    assert_eq!(after.licences - before.licences, 1);
    assert_eq!(after.assignments - before.assignments, 1);
    // and the call site passes the sanitised value (a source pin next to the behaviour)
    let source = crate::source_corpus::GRPC_MODES;
    let call = source
        .split("let redeemed = redeem_join_otp(")
        .nth(1)
        .and_then(|rest| rest.split(".await?;").next())
        .expect("the redeem call");
    assert!(
        call.contains("os: &os,") && call.contains("hostname: &hostname,"),
        "the redeem must take the sanitised values: {call}"
    );
    assert!(!call.contains("payload."), "no raw request text: {call}");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_join_with_an_oversized_or_dirty_hostname_or_os_stores_a_bounded_clean_name() {
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;

    // 100 000 bytes: bounded at 253 in BOTH columns (the name is the hostname)
    let (name, hostname, os) = joined(&world, &client, &"h".repeat(OVERSIZED), "linux").await;
    assert_eq!(name, "h".repeat(253), "servers.name");
    assert_eq!(hostname, "h".repeat(253), "servers.hostname");
    assert_eq!(os, "linux");

    // the cut is on a character boundary: 126 two-byte characters (252 bytes), never half of one
    let (name, hostname, _) = joined(&world, &client, &"é".repeat(OVERSIZED), "linux").await;
    assert_eq!(name, "é".repeat(126));
    assert_eq!(hostname, "é".repeat(126));

    // control characters, NUL, newline, tab, DEL, bidi overrides and marks are dropped
    // (a NUL used to make the INSERT fail: Postgres text has none)
    let (name, hostname, _) = joined(
        &world,
        &client,
        "we\nb\u{0}-0\t1\u{7f}\u{202e}.\u{2066}ex\u{200f}\u{200e}am\u{2069}ple\r",
        "linux",
    )
    .await;
    assert_eq!(name, "web-01.example");
    assert_eq!(hostname, "web-01.example");

    // markup is only text: kept as it came, nothing is escaped or removed by the backend
    let (name, hostname, _) = joined(&world, &client, "<script>alert(1)</script>", "linux").await;
    assert_eq!(name, "<script>alert(1)</script>");
    assert_eq!(hostname, "<script>alert(1)</script>");

    // blanks around the value are trimmed
    let (name, _, _) = joined(&world, &client, "  padded  ", "linux").await;
    assert_eq!(name, "padded");

    // nothing is left after sanitising: the existing default name path (`unknown`)
    for empty in ["\n\u{0}\u{202e}\t", "\u{200f}", "  \u{7}  "] {
        let (name, hostname, _) = joined(&world, &client, empty, "linux").await;
        assert_eq!(name, "unknown", "{empty:?}");
        assert_eq!(hostname, "unknown", "{empty:?}");
    }

    // os: 128 bytes, the same charset rule; an empty os stays empty (as before)
    let (_, _, os) = joined(&world, &client, "joiner-01", &"o".repeat(OVERSIZED)).await;
    assert_eq!(os, "o".repeat(128));
    let (_, _, os) = joined(&world, &client, "joiner-01", "Win\u{0}dows\n11").await;
    assert_eq!(os, "Windows11");
    let (_, _, os) = joined(&world, &client, "joiner-01", "\n\u{0}").await;
    assert_eq!(os, "");

    // an ordinary agent keeps exactly what it sent (no change for the agents in the field)
    let (name, hostname, os) =
        joined(&world, &client, "web-01.example.com", "Windows Server 2022").await;
    assert_eq!(
        (name.as_str(), hostname.as_str(), os.as_str()),
        (
            "web-01.example.com",
            "web-01.example.com",
            "Windows Server 2022"
        )
    );
    let (name, _, _) = joined(&world, &client, "сервер-1.例え", "linux").await;
    assert_eq!(name, "сервер-1.例え", "non-ASCII hostnames are kept");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_hello_with_an_oversized_or_dirty_version_or_arch_is_admitted_and_stores_bounded_clean_values()
 {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hello = |version: &str, arch: &str| {
        let mut hello = hello_for(&world, "s_total");
        hello.agent_version = version.to_string();
        hello.arch = arch.to_string();
        hello
    };

    // 100 000 bytes: 64 for the version, 128 for the arch
    let (version, arch, seen) = said(
        &world,
        &ingress,
        "s_total",
        hello(&"v".repeat(OVERSIZED), &"a".repeat(OVERSIZED)),
    )
    .await;
    assert_eq!(version.as_deref(), Some("v".repeat(64).as_str()));
    assert_eq!(arch.as_deref(), Some("a".repeat(128).as_str()));
    assert!(seen, "the row is still stamped last_seen_at");

    // character boundary: three-byte characters, 21 of them (63 bytes) fit in 64
    let (version, _, _) = said(
        &world,
        &ingress,
        "s_total",
        hello(&"€".repeat(OVERSIZED), "x86_64"),
    )
    .await;
    assert_eq!(version.as_deref(), Some("€".repeat(21).as_str()));

    // control characters, NUL (the UPDATE used to fail on it, silently: the row kept no version
    // and no last_seen_at), newline, bidi: dropped; markup stays as text
    let (version, arch, seen) = said(
        &world,
        &ingress,
        "s_total",
        hello("1.2\n.3\u{0}\u{202e}<i>\u{2067}", "x86\u{0}_64\r\n"),
    )
    .await;
    assert_eq!(version.as_deref(), Some("1.2.3<i>"));
    assert_eq!(arch.as_deref(), Some("x86_64"));
    assert!(
        seen,
        "a NUL in the text must not stop the row from being updated"
    );

    // nothing left after sanitising: the existing "empty" paths (version NULL, arch keeps its
    // old value)
    let (version, arch, seen) = said(
        &world,
        &ingress,
        "s_total",
        hello("\n\u{0}\u{202e}", "\t\u{7}"),
    )
    .await;
    assert_eq!(version, None);
    assert_eq!(arch.as_deref(), Some("seed-arch"));
    assert!(seen);

    // an ordinary agent keeps exactly what it sent
    let (version, arch, _) = said(
        &world,
        &ingress,
        "s_total",
        hello("v0.9.14+build.5", "aarch64"),
    )
    .await;
    assert_eq!(version.as_deref(), Some("v0.9.14+build.5"));
    assert_eq!(arch.as_deref(), Some("aarch64"));

    // the other free text of the hello (hostname, os, os_version, proxy, local_ips) is not
    // stored: oversized values change nothing and the hello is admitted
    let mut big = hello_for(&world, "s_total");
    big.hostname = "h".repeat(OVERSIZED);
    big.os = "o".repeat(OVERSIZED);
    big.os_version = "\u{0}".repeat(OVERSIZED);
    big.proxy_type = "p".repeat(OVERSIZED);
    big.local_ips = vec!["i".repeat(OVERSIZED); 3];
    let (version, arch, seen) = said(&world, &ingress, "s_total", big).await;
    assert_eq!(version.as_deref(), Some("0.0.0-fake"));
    assert_eq!(arch.as_deref(), Some("x86_64"));
    assert!(seen);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_signed_hello_whose_signed_fields_hold_control_characters_is_admitted_and_its_text_is_stored_clean()
 {
    // the HMAC is over the RAW session_id, nonce and timestamp: sanitising the hello before the
    // check would change the signed bytes and refuse an agent that signed them correctly
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let now = datetime::unix_now();
    let mut hello = hello_for(&world, "s_secret");
    hello.session_id = "sess\u{0}ion\n\u{202e}-1\t".to_string();
    hello.agent_version = format!("2.0\n{}\u{202e}", "9".repeat(OVERSIZED));
    hello.arch = "arm\u{0}64".to_string();
    let hello = sign_hello(hello, SECRET_HEX, NONCE, now);

    let (version, arch, seen) = said(&world, &ingress, "s_secret", hello.clone()).await;
    assert_eq!(
        version.as_deref(),
        Some(format!("2.0{}", "9".repeat(61)).as_str())
    );
    assert_eq!(arch.as_deref(), Some("arm64"));
    assert!(seen);

    // the proof is still checked: a tampered HMAC is refused, the text is not stored
    let mut tampered = hello;
    let last = tampered.identity_hmac_hex.pop().unwrap();
    tampered
        .identity_hmac_hex
        .push(if last == '0' { '1' } else { '0' });
    tampered.agent_version = "tampered\n".to_string();
    let id = world.id("s_secret");
    reset_server_row(&world, id).await;
    let (outcome, _) = run_hello(&world, &ingress, tampered, &[]).await;
    match outcome {
        HelloOutcome::Welcome(w) => {
            assert_eq!(w.admission, grpc::AdmissionStatus::Rejected as i32)
        }
        other => panic!(
            "a bad HMAC is answered with a rejected welcome: {}",
            render_outcome(&world, &other, false)
        ),
    }
    let stored: Option<String> = world
        .db
        .query_one("SELECT agent_version FROM servers WHERE id = $1", &[&id])
        .await
        .expect("the server row")
        .get(0);
    assert_eq!(stored, None, "a refused hello stores nothing");
}

/// VEZHA-169 / QA: the text an agent sends about itself is never written to the log, in any
/// shape (raw, or after it was cleaned), on the accepted AND the refused paths. The capture is the
/// process-wide one of `enrolment_otp_tests` (warnings and errors only: a value echoed at a lower
/// level is not caught, and the code has no such log). A rejected hello is the positive control:
/// it DOES log (the server id), so an empty capture would not pass for "nothing leaked".
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_text_an_agent_sends_is_never_written_to_the_log() {
    let logs = crate::enrolment_otp_tests::capture_warnings();
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let ingress = Ingress::start(&world.app.state).await;

    // every value carries CANARY169 so that one search covers the raw and the cleaned shapes
    let dirty = |field: &str| {
        format!(
            "CANARY169-{field}\n\u{0}\u{202e}<b>x</b>{}",
            "z".repeat(500)
        )
    };

    // a join that is accepted
    let (name, _, _) = joined(&world, &client, &dirty("host-ok"), &dirty("os-ok")).await;
    assert!(
        name.starts_with("CANARY169-host-ok"),
        "the join stored the clean text: {name}"
    );
    // a join that is refused (wrong code): the text is not even read, and not logged
    let main = world.id("c_main");
    world.seed_join_otp("c_main", "333333", FUTURE).await;
    let mut refused = join_request(main, "999999");
    refused.hostname = dirty("host-refused");
    refused.os = dirty("os-refused");
    refused.os_version = dirty("osver-refused");
    refused.arch = dirty("arch-refused");
    assert!(client.join_with_otp(refused).await.is_err());

    // a hello that is admitted, with dirty text in every field (stored and not stored)
    let mut hello = hello_for(&world, "s_total");
    hello.agent_version = dirty("version");
    hello.arch = dirty("arch");
    hello.hostname = dirty("hello-host");
    hello.os = dirty("hello-os");
    hello.os_version = dirty("hello-osver");
    hello.proxy_type = dirty("proxy");
    hello.local_ips = vec![dirty("ip")];
    let _ = said(&world, &ingress, "s_total", hello).await;

    // a hello that is refused (the server has an identity secret and the hello is unsigned)
    let mut hello = hello_for(&world, "s_secret");
    hello.agent_version = dirty("version-refused");
    hello.arch = dirty("arch-refused");
    hello.hostname = dirty("hello-host-refused");
    let secret_id = world.id("s_secret");
    reset_server_row(&world, secret_id).await;
    let (outcome, _) = run_hello(&world, &ingress, hello, &[]).await;
    match outcome {
        HelloOutcome::Welcome(w) => {
            assert_eq!(w.admission, grpc::AdmissionStatus::Rejected as i32)
        }
        other => panic!(
            "an unsigned hello is answered with a rejected welcome: {}",
            render_outcome(&world, &other, false)
        ),
    }

    let captured = logs.text();
    assert!(
        captured.contains(&secret_id.to_string()),
        "the positive control: the refused hello is logged with its server id, so the capture is live"
    );
    for line in captured.lines() {
        assert!(
            !line.contains("CANARY169"),
            "agent text reached the log: {line}"
        );
    }
}
