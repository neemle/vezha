//! QA (independent), VEZHA-161: what the developer's `geo_fail_closed_tests` do not reach, over the
//! REAL ingress and the test-built GeoIP database (loopback and 192.0.2.0/24 are RU, 198.51.100.0/24
//! is DE, 203.0.113.0/24 is US; RU and CN are blocked globally, owner_geo blocks US, owner_geo2 has
//! the lower-case `de`):
//!
//! * the header as the WIRE carries it: two `x-forwarded-for` lines, spaces, a bracketed IPv6 entry
//!   with a port, a client behind two proxies, a chain full of trusted addresses, an entry equal
//!   to the peer, the 32-entry bound, a unique-local entry;
//! * each block table unreadable ON ITS OWN refuses (the developer's test drops both at once, the
//!   owner's first);
//! * the code of a country as typed (`de` is not `DE`): confirmed as pre-existing behaviour, and
//!   a rule that can never match still demands the database;
//! * a rule added while hellos arrive: every outcome is one the old or the new rule explains,
//!   whichever way the race goes, and the hello after the insert sees the rule;
//! * a LIVE stream whose 30 s refresh cannot decide keeps its mode (pinned: the open end of the
//!   decision, see TESTING.md);
//! * the warnings of a refusal carry neither the header nor a path.

use super::*;

/// The whole refusal text on the wire, pinned as a literal.
const REFUSED: &str = "[0x000C0019] the client address cannot be checked against the geo blocks right now, try again later";

fn geo_options() -> IngressOptions {
    IngressOptions {
        geoip: Some(Arc::new(build_geoip(&geo_entries()))),
        nats: None,
        redis: None,
    }
}

/// What a hello got, as one line: `ACTIVE <ip>`, `BLOCKED <ip>` (admitted, Ignore, GeoBlocked),
/// `REFUSED` (the fixed status, byte for byte) or anything else spelled out.
fn verdict(outcome: &HelloOutcome) -> String {
    match outcome {
        HelloOutcome::Welcome(w) if w.admission == ADMITTED => {
            if w.ingest_mode == grpc::IngestMode::Active as i32 && w.ignore_reasons.is_empty() {
                format!("ACTIVE {}", w.effective_ip)
            } else if w.ingest_mode == grpc::IngestMode::Ignore as i32
                && w.ignore_reasons == [grpc::IgnoreReason::GeoBlocked as i32]
            {
                format!("BLOCKED {}", w.effective_ip)
            } else {
                format!(
                    "ADMITTED mode {} reasons {:?}",
                    w.ingest_mode, w.ignore_reasons
                )
            }
        }
        HelloOutcome::Welcome(w) => format!("NOT ADMITTED {}", w.admission),
        HelloOutcome::Status(status)
            if status.code() == tonic::Code::Unavailable
                && status.message() == REFUSED
                && status.details().is_empty() =>
        {
            "REFUSED".to_string()
        }
        HelloOutcome::Status(status) => format!("STATUS {:?} {}", status.code(), status.message()),
        HelloOutcome::Closed => "CLOSED".to_string(),
    }
}

/// One hello of `server` with the given `x-forwarded-for` LINES (each one a header line).
async fn hello_lines(world: &World, ingress: &Ingress, server: &str, lines: &[&str]) -> String {
    let metadata: Vec<(&str, &str)> = lines.iter().map(|l| ("x-forwarded-for", *l)).collect();
    let id = world.id(server);
    reset_server_row(world, id).await;
    let hello = default_hello(id);
    verdict(&run_hello(world, ingress, hello, &metadata).await.0)
}

async fn seeded_world() -> World {
    let world = World::create().await;
    world.seed_geo_rules().await;
    world
}

/// The header exactly as a proxy chain can write it. The peer is the loopback (RU, trusted by the
/// default set); DE is 198.51.100.7.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_header_as_the_wire_carries_it() {
    let world = seeded_world().await;
    let ingress = Ingress::start_with(&world.app.state, geo_options()).await;

    let chain_31 = format!("198.51.100.7, {}", vec!["10.0.0.1"; 31].join(", "));
    let chain_32 = format!("198.51.100.7, {}", vec!["10.0.0.1"; 32].join(", "));
    let cases: Vec<(&str, Vec<&str>, &str)> = vec![
        // two header lines are one list; the LAST line holds the right end
        (
            "the last of two lines is the proxy's",
            vec!["198.51.100.7", "10.0.0.9"],
            "ACTIVE 198.51.100.7",
        ),
        (
            "the last of two lines is the client's (RU): the DE line before it is never read",
            vec!["198.51.100.7, 10.0.0.9", "192.0.2.1"],
            "BLOCKED 192.0.2.1",
        ),
        (
            "a proxy line AFTER a client line that was itself written by a proxy",
            vec!["192.0.2.1", "198.51.100.7, 10.0.0.9"],
            "ACTIVE 198.51.100.7",
        ),
        // spaces around entries, a bracketed IPv6 with a port, IPv6 against the IPv4 database
        (
            "spaces around the entry",
            vec!["   198.51.100.7   "],
            "ACTIVE 198.51.100.7",
        ),
        (
            "a bracketed IPv4-mapped IPv6 with a port is the IPv4 address",
            vec!["[::ffff:198.51.100.7]:443"],
            "ACTIVE 198.51.100.7",
        ),
        (
            "a bracketed IPv6 with a port: no record in an IPv4 database",
            vec!["[2001:db8::1]:443"],
            "REFUSED",
        ),
        (
            "a unique-local entry is one of our proxies: nothing but it, no record",
            vec!["fd00::1"],
            "REFUSED",
        ),
        // a client behind two proxies of ours
        (
            "two proxies of ours at the right end",
            vec!["198.51.100.7, 10.0.0.1, 172.16.0.9"],
            "ACTIVE 198.51.100.7",
        ),
        (
            "two proxies written as two lines",
            vec!["198.51.100.7", "10.0.0.1", "172.16.0.9"],
            "ACTIVE 198.51.100.7",
        ),
        // only trusted entries: the left-most is the client (a client inside the private ranges)
        (
            "every entry is ours: the left-most, which has no record",
            vec!["10.0.0.1, 127.0.0.2"],
            "REFUSED",
        ),
        // an entry equal to the peer
        (
            "the only entry is the peer itself (RU)",
            vec!["127.0.0.1"],
            "BLOCKED 127.0.0.1",
        ),
        (
            "the peer repeated to the right of a DE client",
            vec!["198.51.100.7, 127.0.0.1"],
            "ACTIVE 198.51.100.7",
        ),
        // the bound of the walk: a client 31 proxies deep is read, 32 deep is not
        (
            "the client is the 32nd entry from the right",
            vec![chain_31.as_str()],
            "ACTIVE 198.51.100.7",
        ),
        (
            "the client would be the 33rd entry from the right: nothing is guessed",
            vec![chain_32.as_str()],
            "REFUSED",
        ),
        // an empty header value from a trusted peer is not an address
        ("an empty header value", vec![""], "REFUSED"),
    ];
    for (why, lines, expected) in cases {
        let got = hello_lines(&world, &ingress, "s_total", &lines).await;
        assert_eq!(got, expected, "{why}: {lines:?}");
    }

    // a client behind TWO proxies where the second one is NOT in the default set: it is the
    // right-most untrusted entry and the client is not reached. Listing it (TRUSTED_PROXY_CIDRS)
    // finds the client.
    let lines = ["198.51.100.7, 203.0.113.9"];
    let got = hello_lines(&world, &ingress, "s_total", &lines).await;
    assert_eq!(got, "ACTIVE 203.0.113.9", "the second proxy is not listed");
    let listed = Ingress::start_trusting(
        &world.app.state,
        geo_options(),
        crate::client_ip::TrustedProxies::parse("127.0.0.1, 203.0.113.0/24").unwrap(),
    )
    .await;
    let got = hello_lines(&world, &listed, "s_total", &lines).await;
    assert_eq!(got, "ACTIVE 198.51.100.7", "the second proxy is listed");
    // the loopback peer is not in a list that does not name it: its header is not read at all
    let other_only = Ingress::start_trusting(
        &world.app.state,
        geo_options(),
        crate::client_ip::TrustedProxies::parse("203.0.113.0/24").unwrap(),
    )
    .await;
    let got = hello_lines(&world, &other_only, "s_total", &["198.51.100.7"]).await;
    assert_eq!(got, "BLOCKED 127.0.0.1", "an unlisted peer is the client");
}

/// The block tables, each unreadable ON ITS OWN. The owner of `s_total` has no rule of its own,
/// so the global table is where its rules are; the table that is NOT dropped is readable, and in
/// the second test the surviving table is emptied so that only the unreadable one can decide.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_global_block_table_unreadable_on_its_own_refuses() {
    let world = seeded_world().await;
    let ingress = Ingress::start_with(&world.app.state, geo_options()).await;
    // DE is allowed: with the tables readable the hello is admitted
    let got = hello_lines(&world, &ingress, "s_geo2", &["198.51.100.7"]).await;
    assert_eq!(got, "ACTIVE 198.51.100.7", "readable tables");
    world.exec("DROP TABLE global_geo_blocks").await;
    for server in ["s_total", "s_geo2"] {
        let got = hello_lines(&world, &ingress, server, &["198.51.100.7"]).await;
        assert_eq!(got, "REFUSED", "global table gone, {server}");
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_owner_block_table_unreadable_on_its_own_refuses_even_with_no_global_rule() {
    let world = seeded_world().await;
    let ingress = Ingress::start_with(&world.app.state, geo_options()).await;
    // no global rule at all: only the owner table can say whether a rule applies
    world.exec("DELETE FROM global_geo_blocks").await;
    let got = hello_lines(&world, &ingress, "s_total", &["198.51.100.7"]).await;
    assert_eq!(got, "ACTIVE 198.51.100.7", "no rule anywhere: admitted");
    world.exec("DROP TABLE geo_blocks").await;
    for server in ["s_total", "s_geo", "s_geo2"] {
        let got = hello_lines(&world, &ingress, server, &["198.51.100.7"]).await;
        assert_eq!(got, "REFUSED", "owner table gone, {server}");
    }
}

/// The code of a rule is compared as typed (`de` never matches `DE`): that is how `matches_geo`
/// always was (VEZHA-161 did not touch it; `git diff` of the commit shows only its context), the
/// seed carries `de` for owner_geo2 on purpose. A rule that can never match still counts as a rule:
/// with only such a rule and no database the hello is refused.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn country_codes_are_compared_as_typed_and_an_unmatchable_rule_still_demands_the_database() {
    let world = seeded_world().await;
    let ingress = Ingress::start_with(&world.app.state, geo_options()).await;
    // owner_geo2 blocks continent AS and country `de` (lower case); the address is DE in EU
    let got = hello_lines(&world, &ingress, "s_geo2", &["198.51.100.7"]).await;
    assert_eq!(got, "ACTIVE 198.51.100.7", "`de` does not block DE");
    // the same code in capitals blocks
    world
        .exec(&format!(
            "INSERT INTO geo_blocks (id, customer_id, level, code) VALUES (gen_random_uuid(), '{}', 'Country', 'DE')",
            world.id("owner_geo2")
        ))
        .await;
    let got = hello_lines(&world, &ingress, "s_geo2", &["198.51.100.7"]).await;
    assert_eq!(got, "BLOCKED 198.51.100.7", "`DE` blocks DE");
    // a level the matcher does not know (and a lower-case level) matches nothing, but is a rule
    world
        .exec("DELETE FROM geo_blocks; DELETE FROM global_geo_blocks")
        .await;
    world
        .exec(&format!(
            "INSERT INTO geo_blocks (id, customer_id, level, code) VALUES
               (gen_random_uuid(), '{}', 'country', 'DE'),
               (gen_random_uuid(), '{}', 'Planet', 'MARS')",
            world.id("owner_geo2"),
            world.id("owner_geo2")
        ))
        .await;
    let got = hello_lines(&world, &ingress, "s_geo2", &["198.51.100.7"]).await;
    assert_eq!(
        got, "ACTIVE 198.51.100.7",
        "a lower-case level blocks nothing"
    );
    let no_database = Ingress::start(&world.app.state).await;
    let got = hello_lines(&world, &no_database, "s_geo2", &["198.51.100.7"]).await;
    assert_eq!(
        got, "REFUSED",
        "a rule that can never match still counts as a rule"
    );
    // ... which is the owner's own, not another owner's
    let got = hello_lines(&world, &no_database, "s_total", &["198.51.100.7"]).await;
    assert_eq!(got, "ACTIVE 198.51.100.7", "another owner's rule");
}

/// A rule is added while hellos arrive. Every assertion holds for BOTH outcomes of the race: a
/// hello that read the tables before the insert is admitted, one that read them after is blocked
/// (global rule) or refused (no database); nothing else is ever answered. After the insert has
/// returned, every new hello sees the rule.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_rule_added_while_hellos_arrive_is_seen_or_not_and_never_garbled() {
    let world = Arc::new(World::create().await);
    let with_db = Arc::new(Ingress::start_with(&world.app.state, geo_options()).await);
    let no_db = Arc::new(Ingress::start(&world.app.state).await);
    let servers = [
        "s_total", "s_360", "s_720", "s_main", "s_other", "s_geo", "s_geo2",
    ];
    for round in 0..qa_rounds() {
        world
            .exec("DELETE FROM geo_blocks; DELETE FROM global_geo_blocks")
            .await;
        // the world has servers that exist; use those present in this fixture
        let names: Vec<&str> = servers
            .iter()
            .copied()
            .filter(|s| world.ids.iter().any(|(n, _)| n == s))
            .collect();
        assert!(names.len() >= 4, "the fixture has servers: {names:?}");

        // (1) a global DE block is inserted while DE hellos arrive over the database
        let barrier = Arc::new(tokio::sync::Barrier::new(names.len() + 1));
        let mut hellos = Vec::new();
        for name in &names {
            let (world, ingress, barrier, name) =
                (world.clone(), with_db.clone(), barrier.clone(), *name);
            hellos.push(tokio::spawn(async move {
                barrier.wait().await;
                hello_lines(&world, &ingress, name, &["198.51.100.7"]).await
            }));
        }
        {
            let world = world.clone();
            let barrier = barrier.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                world
                    .exec("INSERT INTO global_geo_blocks (id, level, code, block_type) VALUES (gen_random_uuid(), 'Country', 'DE', 'Ingress')")
                    .await;
            })
            .await
            .unwrap();
        }
        for hello in hellos {
            let got = hello.await.unwrap();
            assert!(
                got == "ACTIVE 198.51.100.7" || got == "BLOCKED 198.51.100.7",
                "round {round}: the old or the new rule explains it, nothing else: {got}"
            );
        }
        // the insert has returned: every hello now sees the rule
        for name in &names {
            let got = hello_lines(&world, &with_db, name, &["198.51.100.7"]).await;
            assert_eq!(
                got, "BLOCKED 198.51.100.7",
                "round {round}: after the insert, {name}"
            );
        }

        // (2) with NO database: no rule admits, a rule refuses; a rule inserted mid-flight gives
        // one or the other
        world.exec("DELETE FROM global_geo_blocks").await;
        let barrier = Arc::new(tokio::sync::Barrier::new(names.len() + 1));
        let mut hellos = Vec::new();
        for name in &names {
            let (world, ingress, barrier, name) =
                (world.clone(), no_db.clone(), barrier.clone(), *name);
            hellos.push(tokio::spawn(async move {
                barrier.wait().await;
                hello_lines(&world, &ingress, name, &["198.51.100.7"]).await
            }));
        }
        {
            let world = world.clone();
            let barrier = barrier.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                world
                    .exec("INSERT INTO global_geo_blocks (id, level, code, block_type) VALUES (gen_random_uuid(), 'Country', 'RU', 'Total')")
                    .await;
            })
            .await
            .unwrap();
        }
        for hello in hellos {
            let got = hello.await.unwrap();
            assert!(
                got == "ACTIVE 198.51.100.7" || got == "REFUSED",
                "round {round}: no database, before or after the rule: {got}"
            );
        }
        for name in &names {
            let got = hello_lines(&world, &no_db, name, &["198.51.100.7"]).await;
            assert_eq!(
                got, "REFUSED",
                "round {round}: no database, after the insert, {name}"
            );
        }
    }
}

/// PINNED (a finding of this QA, see TESTING.md): the 30 s refresh of a LIVE stream that cannot
/// decide keeps the stream as it is (`policy refresh failed`, the tick is skipped), as every other
/// failed refresh always did. So a stream admitted while its owner had no rule keeps ingesting
/// after a rule is added when the check cannot be made (here: no GeoIP database); only a NEW hello
/// is refused. The test says what is true today, for both the silent tick and the refused
/// reconnect, so that a deliberate change (end such a stream) shows up here.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_live_stream_whose_refresh_cannot_decide_keeps_its_mode() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_total");
    let mut stream = ingress
        .open_stream(
            Some(hello_message(default_hello(server))),
            &[("x-forwarded-for", "198.51.100.7")],
        )
        .await
        .expect("open");
    let welcome = stream.welcome().await;
    assert_eq!(welcome.ingest_mode, grpc::IngestMode::Active as i32);
    wait_online(&hub, server).await;

    // a rule appears; there is no database: a new hello cannot be admitted ...
    world
        .exec("INSERT INTO global_geo_blocks (id, level, code, block_type) VALUES (gen_random_uuid(), 'Country', 'RU', 'Ingress')")
        .await;
    let other = world.id("s_360");
    reset_server_row(&world, other).await;
    let refused = run_hello(&world, &ingress, default_hello(other), &[])
        .await
        .0;
    assert_eq!(verdict(&refused), "REFUSED", "a NEW hello is refused");
    // ... but the live stream is told nothing at its refresh and stays registered and Active
    jump_clock(Duration::from_secs(31)).await;
    let update = policy_after_jump(&mut stream).await;
    assert!(
        update.is_none(),
        "the refresh that cannot decide sent a policy: {update:?} (if this is deliberate, the finding is fixed: update the test and TESTING.md)"
    );
    assert!(
        hub.is_online(server).await,
        "the stream is still registered"
    );
}

/// The next policy of the stream within a short real time; `None` on silence.
async fn policy_after_jump(stream: &mut OpenStream) -> Option<grpc::PolicyUpdate> {
    loop {
        match stream.next(Duration::from_millis(500)).await {
            Inbound::Message(m) => {
                if let Some(grpc::server_to_agent::Payload::PolicyUpdate(p)) = m.payload {
                    return Some(p);
                }
            }
            Inbound::Silent => return None,
            other => panic!("expected a policy or silence, got {other:?}"),
        }
    }
}

/// What the refusal writes to the log carries neither the header nor a path nor the address text
/// of the caller beyond the one word of the cause. The capture is the process-wide WARN one; the
/// refusal warning is rate limited (one per 10 s), so another test may have taken the slot: the
/// assertion is about every line that DOES name the geo refusal or this test's marker.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_warnings_of_a_refusal_carry_neither_the_header_nor_a_path() {
    let log = crate::enrolment_otp_tests::capture_warnings();
    let world = seeded_world().await;
    let ingress = Ingress::start_with(&world.app.state, geo_options()).await;
    let marker = "QA161-MARKER-9f3b";
    for line in [
        format!("198.51.100.7, {marker}"),
        marker.to_string(),
        "8.8.8.8, 8.8.4.4".to_string(),
    ] {
        let got = hello_lines(&world, &ingress, "s_total", &[line.as_str()]).await;
        assert!(
            got == "REFUSED" || got.starts_with("ACTIVE") || got.starts_with("BLOCKED"),
            "{got}"
        );
    }
    let text = log.text();
    for line in text.lines() {
        let about_geo = line.contains("geo blocks are configured") || line.contains(marker);
        if !about_geo {
            continue;
        }
        assert!(!line.contains(marker), "the header reached the log: {line}");
        assert!(
            !line.to_lowercase().contains("x-forwarded"),
            "the header name reached the log: {line}"
        );
        assert!(
            !line.contains(".mmdb"),
            "a database path in the log: {line}"
        );
        assert!(
            !line.contains("8.8.8.8"),
            "the caller's address in a warning: {line}"
        );
    }
}
