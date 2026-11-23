//! VEZHA-161: the address a hello is placed by, and the geo check that fails CLOSED.
//!
//! One test per point of the decision, over the REAL ingress (`Ingress::start_with` /
//! `start_trusting`) and a GeoIP database built by the test (`build_geoip`, `geo_entries`: the
//! loopback peer is RU, 198.51.100.0/24 is DE, 203.0.113.0/24 is US, 100.66/16 is FR):
//!
//! 1. `claim_cannot_change_the_decision`: `agent_public_ip` decides nothing (it is still stored as
//!    `last_ip`);
//! 2. `the_address_is_the_peer_or_behind_a_trusted_proxy_the_right_most_untrusted_entry`: the
//!    header counts only from a trusted peer, several entries, the right-most untrusted one;
//! 3. `with_rules_a_check_that_cannot_be_made_refuses_with_one_fixed_status`: no database, an
//!    address the database does not know, IPv6 against an IPv4 database, no address, unreadable
//!    block tables: the same fixed `Unavailable`, distinct from a block, leaking nothing;
//! 4. `with_no_rule_nothing_is_refused_and_no_database_is_needed`: the same conditions with no
//!    geo rule for the owner admit.
//!
//! Every assertion here is about one hello at a time (no race), and a refused hello registers
//! nothing.

use super::*;

/// The whole refusal text on the wire, pinned as a literal (the constant lives in `grpc_modes`).
const REFUSED: &str =
    "[0x000C0019] the client address could not be verified right now, try again later";

async fn hello_of(
    world: &World,
    ingress: &Ingress,
    server: &str,
    claim: &str,
    xff: Option<&str>,
) -> HelloOutcome {
    let mut hello = default_hello(world.id(server));
    hello.agent_public_ip = claim.to_string();
    let metadata: Vec<(&str, &str)> = xff.map(|v| ("x-forwarded-for", v)).into_iter().collect();
    let id = world.id(server);
    reset_server_row(world, id).await;
    run_hello(world, ingress, hello, &metadata).await.0
}

fn render(world: &World, outcome: &HelloOutcome) -> String {
    render_outcome(world, outcome, false)
}

/// Admitted and told to ingest (no block applies).
#[track_caller]
fn assert_active(world: &World, outcome: &HelloOutcome, effective_ip: &str, why: &str) {
    match outcome {
        HelloOutcome::Welcome(w)
            if w.admission == ADMITTED
                && w.ingest_mode == grpc::IngestMode::Active as i32
                && w.ignore_reasons.is_empty() =>
        {
            assert_eq!(w.effective_ip, effective_ip, "{why}");
        }
        other => panic!(
            "{why}: expected an Active admission, got {}",
            render(world, other)
        ),
    }
}

/// Admitted, told to ignore, with the GeoBlocked reason: the "blocked" answer (not a refusal).
#[track_caller]
fn assert_blocked(world: &World, outcome: &HelloOutcome, effective_ip: &str, why: &str) {
    match outcome {
        HelloOutcome::Welcome(w)
            if w.admission == ADMITTED
                && w.ingest_mode == grpc::IngestMode::Ignore as i32
                && w.ignore_reasons == [grpc::IgnoreReason::GeoBlocked as i32] =>
        {
            assert_eq!(w.effective_ip, effective_ip, "{why}");
        }
        other => panic!(
            "{why}: expected a geo block (Ignore, GeoBlocked), got {}",
            render(world, other)
        ),
    }
}

/// Refused with the fixed status, which is not the blocked answer.
#[track_caller]
fn assert_refused(world: &World, outcome: &HelloOutcome, why: &str) {
    match outcome {
        HelloOutcome::Status(status) => {
            assert_eq!(status.code(), tonic::Code::Unavailable, "{why}");
            assert_eq!(status.message(), REFUSED, "{why}");
        }
        other => panic!(
            "{why}: expected the fixed refusal, got {}",
            render(world, other)
        ),
    }
}

async fn last_ip_of(world: &World, server: &str) -> Option<String> {
    world
        .db
        .query_one(
            "SELECT last_ip FROM servers WHERE id = $1",
            &[&world.id(server)],
        )
        .await
        .expect("the server row")
        .get(0)
}

async fn with_geo(world: &World, trusted: Option<&str>) -> Ingress {
    let options = IngressOptions {
        geoip: Some(Arc::new(build_geoip(&geo_entries()))),
        nats: None,
        redis: None,
    };
    match trusted {
        None => Ingress::start_with(&world.app.state, options).await,
        Some(list) => {
            let proxies = crate::client_ip::TrustedProxies::parse(list).expect("a trusted set");
            Ingress::start_trusting(&world.app.state, options, proxies).await
        }
    }
}

/// Acceptance point 1: a blocked-country peer that claims an allowed public IP is still blocked,
/// and an allowed address that claims a blocked one is still allowed.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn claim_cannot_change_the_decision() {
    let world = World::create().await;
    world.seed_geo_rules().await;
    let ingress = with_geo(&world, None).await;

    // the peer is RU (blocked globally); the agent says it is in DE
    let out = hello_of(&world, &ingress, "s_total", "198.51.100.7", None).await;
    assert_blocked(&world, &out, "127.0.0.1", "a blocked peer claims DE");
    // the claim is shown (stored) and decided nothing
    assert_eq!(
        last_ip_of(&world, "s_total").await.as_deref(),
        Some("198.51.100.7")
    );

    // the trusted proxy says the client is in DE; the agent says it is in RU
    let out = hello_of(
        &world,
        &ingress,
        "s_total",
        "192.0.2.5",
        Some("198.51.100.7"),
    )
    .await;
    assert_active(&world, &out, "198.51.100.7", "an allowed address claims RU");
    assert_eq!(
        last_ip_of(&world, "s_total").await.as_deref(),
        Some("192.0.2.5")
    );

    // an owner block, a different level: the address is in the US (blocked for owner_geo), the
    // claim says DE
    let out = hello_of(
        &world,
        &ingress,
        "s_geo",
        "198.51.100.7",
        Some("203.0.113.9"),
    )
    .await;
    assert_blocked(
        &world,
        &out,
        "203.0.113.9",
        "the owner's US block, claim DE",
    );

    // a claim that is garbage, an IPv6 address or an unknown one changes nothing either
    for claim in ["999.1.1.1", "2001:db8::1", "8.8.8.8", "10.0.0.1"] {
        let out = hello_of(&world, &ingress, "s_total", claim, Some("198.51.100.7")).await;
        assert_active(&world, &out, "198.51.100.7", claim);
        let out = hello_of(&world, &ingress, "s_total", claim, None).await;
        assert_blocked(&world, &out, "127.0.0.1", claim);
    }
}

/// Acceptance point 2: the header is read only from a trusted peer, and then the right-most entry
/// that is not a trusted proxy counts.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_address_is_the_peer_or_behind_a_trusted_proxy_the_right_most_untrusted_entry() {
    let world = World::create().await;
    world.seed_geo_rules().await;

    // the default set trusts the loopback peer
    let trusting = with_geo(&world, None).await;
    for (xff, expect_active, address) in [
        // one entry
        ("198.51.100.7", true, "198.51.100.7"),
        // several entries: the first one (what the client wrote) is RU, the right-most is DE
        ("192.0.2.1, 198.51.100.7", true, "198.51.100.7"),
        // and the other way round: the right-most untrusted entry is RU, what the client put
        // to its left (DE) is never read
        ("198.51.100.7, 192.0.2.1", false, "192.0.2.1"),
        // our own proxies at the right end are skipped
        (
            "192.0.2.1, 198.51.100.7, 10.0.0.1, 127.0.0.1",
            true,
            "198.51.100.7",
        ),
        // IPv4-mapped IPv6 is the IPv4 address
        ("::ffff:198.51.100.7", true, "198.51.100.7"),
        // a port is dropped
        ("198.51.100.7:4433", true, "198.51.100.7"),
    ] {
        let out = hello_of(&world, &trusting, "s_total", "", Some(xff)).await;
        if expect_active {
            assert_active(&world, &out, address, xff);
        } else {
            assert_blocked(&world, &out, address, xff);
        }
    }
    // no header from a trusted peer: the peer (RU) is the client
    let out = hello_of(&world, &trusting, "s_total", "", None).await;
    assert_blocked(&world, &out, "127.0.0.1", "no header");

    // an UNTRUSTED peer (the set names another network): the header is ignored, the peer decides
    let direct = with_geo(&world, Some("203.0.113.0/24")).await;
    for xff in [
        "198.51.100.7",
        "192.0.2.1, 198.51.100.7",
        "198.51.100.7, 127.0.0.1",
    ] {
        let out = hello_of(&world, &direct, "s_total", "", Some(xff)).await;
        assert_blocked(&world, &out, "127.0.0.1", &format!("untrusted peer, {xff}"));
    }
    // `none` trusts nobody
    let nobody = with_geo(&world, Some("none")).await;
    let out = hello_of(&world, &nobody, "s_total", "", Some("198.51.100.7")).await;
    assert_blocked(&world, &out, "127.0.0.1", "none trusts nobody");

    // a header whose right-most entry is not an address is not guessed at: with rules the hello
    // is refused (the proxy is not the client, and nothing else is known)
    for xff in ["198.51.100.7, garbage", "unknown", "198.51.100.7,"] {
        let out = hello_of(&world, &trusting, "s_total", "", Some(xff)).await;
        assert_refused(&world, &out, xff);
    }
}

/// Acceptance point 3: with rules configured, every way the check cannot be made refuses with
/// the one fixed status, which is not the blocked answer and says nothing about the cause.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn with_rules_a_check_that_cannot_be_made_refuses_with_one_fixed_status() {
    let world = World::create().await;
    world.seed_geo_rules().await;
    let hub = world.app.state.agent_hub.clone();
    let ingress = with_geo(&world, None).await;

    // an address the database has no record for
    let out = hello_of(&world, &ingress, "s_total", "", Some("8.8.8.8")).await;
    assert_refused(&world, &out, "unknown address");
    // a private address behind the proxy (every entry is ours): no record either
    let out = hello_of(&world, &ingress, "s_total", "", Some("10.1.2.3")).await;
    assert_refused(&world, &out, "private address, no record");
    // IPv6 against the IPv4-only database
    let out = hello_of(&world, &ingress, "s_total", "", Some("2001:db8::1")).await;
    assert_refused(&world, &out, "IPv6 against an IPv4 database");
    // ... but an IPv4-mapped IPv6 address is its IPv4 address and is judged
    let out = hello_of(&world, &ingress, "s_total", "", Some("::ffff:198.51.100.7")).await;
    assert_active(&world, &out, "198.51.100.7", "IPv4-mapped IPv6");
    // a refused hello registers nothing and does not touch the server row
    assert!(!hub.is_online(world.id("s_total")).await);
    let out = hello_of(&world, &ingress, "s_geo", "", Some("8.8.8.8")).await;
    assert_refused(&world, &out, "owner with blocks, unknown address");
    assert_eq!(
        last_ip_of(&world, "s_geo").await,
        None,
        "no last_ip written by a refused hello"
    );

    // no GeoIP database at all (the ingress was started without one)
    let no_database = Ingress::start(&world.app.state).await;
    for (server, xff) in [
        ("s_total", None),
        ("s_total", Some("198.51.100.7")),
        ("s_geo", None),
    ] {
        let out = hello_of(&world, &no_database, server, "198.51.100.7", xff).await;
        assert_refused(&world, &out, "no GeoIP database");
    }

    // no client address: a served connection always has a peer, so the case is a trusted proxy
    // whose right-most entry is not an address (the other test of this file, `garbage`)
    let out = hello_of(&world, &ingress, "s_total", "", Some("not-an-address")).await;
    assert_refused(&world, &out, "no usable client address");

    // the blocked answer and the refusal are different things: a blocked agent is ADMITTED
    let out = hello_of(&world, &ingress, "s_total", "", Some("192.0.2.5")).await;
    assert_blocked(&world, &out, "192.0.2.5", "blocked is admitted with Ignore");

    // the block tables cannot be read (the owner has no rules of its own in this table: the
    // global one is gone too): refused whoever the owner is, nobody can tell whether a rule applies
    world.exec("DROP TABLE geo_blocks").await;
    let out = hello_of(&world, &ingress, "s_total", "", Some("198.51.100.7")).await;
    assert_refused(&world, &out, "geo_blocks unreadable");
    world.exec("DROP TABLE global_geo_blocks").await;
    let out = hello_of(&world, &ingress, "s_geo", "", Some("198.51.100.7")).await;
    assert_refused(&world, &out, "both block tables unreadable");
}

/// The refusal says nothing about the cause: the same bytes for every cause, none of the words of
/// the tables, the database, the rules, the address or the country, and never the address.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_refusal_leaks_nothing_of_the_internals() {
    let world = World::create().await;
    world.seed_geo_rules().await;
    let ingress = with_geo(&world, None).await;
    let no_database = Ingress::start(&world.app.state).await;
    let mut messages = Vec::new();
    for (ing, xff) in [
        (&ingress, "8.8.8.8"),
        (&ingress, "2001:db8::1"),
        (&ingress, "garbage"),
        (&no_database, "198.51.100.7"),
    ] {
        match hello_of(&world, ing, "s_geo", "", Some(xff)).await {
            HelloOutcome::Status(status) => {
                assert_eq!(status.code(), tonic::Code::Unavailable);
                assert!(status.details().is_empty(), "no details: {status:?}");
                // only the transport's own headers travel with it
                for key in status.metadata().clone().into_headers().keys() {
                    assert!(
                        matches!(key.as_str(), "content-type" | "date" | "server"),
                        "an unexpected header on the refusal: {key:?} in {status:?}"
                    );
                }
                messages.push(status.message().to_string());
            }
            other => panic!("expected a refusal, got {}", render(&world, &other)),
        }
    }
    // dropped tables: the database error must not travel either
    world
        .exec("DROP TABLE geo_blocks; DROP TABLE global_geo_blocks;")
        .await;
    match hello_of(&world, &ingress, "s_geo", "", Some("198.51.100.7")).await {
        HelloOutcome::Status(status) => messages.push(status.message().to_string()),
        other => panic!("expected a refusal, got {}", render(&world, &other)),
    }
    assert!(messages.iter().all(|m| m == REFUSED), "{messages:?}");
    for word in [
        "geo",
        "block",
        "geo_blocks",
        "global",
        "relation",
        "table",
        "database",
        "sql",
        "postgres",
        "IPv6",
        "8.8.8.8",
        "2001",
        "198.51",
        "GeoIP",
        "maxmind",
        "country",
        "Planet",
        "RU",
        "US",
    ] {
        assert!(
            !REFUSED.to_lowercase().contains(&word.to_lowercase()),
            "the refusal text contains `{word}`"
        );
    }
}

/// Acceptance point 3, second half: the SAME conditions with no geo rule for the owner admit, and
/// neither the address nor the database is needed.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn with_no_rule_nothing_is_refused_and_no_database_is_needed() {
    let world = World::create().await;
    // a Business-type global block is not one the ingress enforces: still no rule
    world
        .exec("INSERT INTO global_geo_blocks (id, level, code, block_type) VALUES (gen_random_uuid(), 'Country', 'KP', 'Business')")
        .await;
    let with_database = with_geo(&world, None).await;
    let no_database = Ingress::start(&world.app.state).await;

    // no database
    let out = hello_of(&world, &no_database, "s_total", "", None).await;
    assert_active(&world, &out, "127.0.0.1", "no rule, no database");
    // an address the database does not know, IPv6 against the IPv4 database, a private address
    for xff in ["8.8.8.8", "2001:db8::1", "10.1.2.3"] {
        let out = hello_of(&world, &with_database, "s_total", "", Some(xff)).await;
        assert_active(&world, &out, xff, xff);
        let out = hello_of(&world, &no_database, "s_total", "", Some(xff)).await;
        assert_active(&world, &out, xff, xff);
    }
    // an address that cannot be read at all: nothing to judge, nothing refused (and no address
    // is told)
    let out = hello_of(&world, &no_database, "s_total", "", Some("garbage")).await;
    assert_active(&world, &out, "", "an unreadable header, no rule");

    // rules of ANOTHER owner are not this owner's rules: owner_geo has blocks, s_total's owner none
    world
        .exec(&format!(
            "INSERT INTO geo_blocks (id, customer_id, level, code) VALUES (gen_random_uuid(), '{}', 'Country', 'US')",
            world.id("owner_geo")
        ))
        .await;
    let out = hello_of(&world, &no_database, "s_total", "", Some("8.8.8.8")).await;
    assert_active(&world, &out, "8.8.8.8", "another owner's rule");
    // ... and the owner who has one is refused under the same conditions
    let out = hello_of(&world, &no_database, "s_geo", "", Some("8.8.8.8")).await;
    assert_refused(
        &world,
        &out,
        "this owner has a rule and there is no database",
    );
    let out = hello_of(&world, &with_database, "s_geo", "", Some("8.8.8.8")).await;
    assert_refused(
        &world,
        &out,
        "this owner has a rule and the address is unknown",
    );

    // the rule is removed: admitted again with no database (the check goes with the rule)
    world.exec("DELETE FROM geo_blocks").await;
    let out = hello_of(&world, &no_database, "s_geo", "", Some("8.8.8.8")).await;
    assert_active(&world, &out, "8.8.8.8", "the rule is gone");
}
