//! VEZHA-1 QA (independent): `ip_stick_mode` at the ingress, the cases the dev's `ip_stick_tests`
//! do not name (TESTING.md section "VEZHA-1 QA (independent)"):
//!
//! * a server that connected BEFORE the deploy (`pinned_ip` NULL, `last_ip` set): trust on first
//!   use, `last_ip` is no pin;
//! * what the Welcome shows: the effective address and the pin the decision was made against;
//! * refused hellos (geo fail closed, a failed identity proof) write no pin;
//! * a hello that is admitted but told Ignore because its address is geo-blocked NEVER pins
//!   (flipped in run 3, F3: the first QA run pinned the old behaviour as a finding);
//! * concurrent first hellos of one server from several addresses: the pin is ONE of them, the
//!   first write, and an address is accepted afterwards iff it is the pin;
//! * two live streams of one server (one per address);
//! * an agent behind a trusted proxy: the forwarded address per request, spoofed left entries,
//!   an unreadable right-most entry;
//! * an IPv6 privacy-address rotation inside one /64 is a different address;
//! * the admin's real route (`PUT .../ip-stick-mode`) and its audit row, then the hello;
//! * the mismatch warning is bounded and carries no claim or secret.

use super::ip_stick_tests::{
    IP_MISMATCH, NEW, OLD, assert_active, assert_mismatch, hello_from, licence_state, next_policy,
    pinned_of, set_stick,
};
use super::*;
use crate::metrics::IngestDropReason;

fn refused(outcome: &HelloOutcome) -> bool {
    match outcome {
        HelloOutcome::Welcome(w) => w.admission != ADMITTED,
        HelloOutcome::Status(_) | HelloOutcome::Closed => true,
    }
}

/// Opens one stream per address at once for `server` (the first message is the hello) and
/// collects the Welcome each got (`None`: the stream ended before one was read).
async fn concurrent_hellos(
    ingress: &Ingress,
    server: Uuid,
    addresses: &[&str],
) -> (Vec<(String, Option<grpc::Welcome>)>, Vec<OpenStream>) {
    let opens = addresses.iter().map(|address| async move {
        ingress
            .open_stream(
                Some(hello_message(default_hello(server))),
                &[("x-forwarded-for", *address)],
            )
            .await
    });
    let opened = futures_util::future::join_all(opens).await;
    let mut out = Vec::new();
    let mut streams = Vec::new();
    for (address, stream) in addresses.iter().zip(opened) {
        let mut stream = stream.expect("a stream opens");
        let welcome = match stream.next(STEP).await {
            Inbound::Message(grpc::ServerToAgent {
                payload: Some(grpc::server_to_agent::Payload::Welcome(w)),
            }) => Some(w),
            _ => None,
        };
        out.push((address.to_string(), welcome));
        streams.push(stream);
    }
    (out, streams)
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_server_that_connected_before_the_deploy_is_trusted_on_first_use_and_last_ip_is_no_pin() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    // before the deploy the hub never wrote `pinned_ip`; `last_ip` was written by every hello
    set_stick(&world, "s_total", false, None).await;
    world
        .exec(&format!(
            "UPDATE servers SET last_ip = '192.0.2.77', last_seen_at = NOW() WHERE id = '{}'",
            world.id("s_total")
        ))
        .await;
    // the first hello after the deploy comes from another address than `last_ip`: accepted,
    // the Welcome says nothing was pinned, and the address is the pin from now on
    let first = hello_from(&world, &ingress, "s_total", NEW, "").await;
    assert_active(&first, "trust on first use");
    assert_eq!(first.pinned_ip, "", "nothing was pinned before this hello");
    assert_eq!(first.effective_ip, NEW);
    assert_eq!(pinned_of(&world, "s_total").await.as_deref(), Some(NEW));
    // the address the server used before (`last_ip`) is a stranger now: it was never the pin
    assert_mismatch(
        &hello_from(&world, &ingress, "s_total", "192.0.2.77", "").await,
        "the last_ip of before the deploy",
    );
    assert_active(
        &hello_from(&world, &ingress, "s_total", NEW, "").await,
        "the pinned address",
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_welcome_shows_the_effective_address_and_the_pin_the_decision_was_made_against() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    // stick on: the decision is made against OLD, then NEW is pinned
    set_stick(&world, "s_total", true, Some(OLD)).await;
    let w = hello_from(&world, &ingress, "s_total", NEW, "").await;
    assert_active(&w, "stick on");
    assert_eq!(w.effective_ip, NEW);
    assert_eq!(
        w.pinned_ip, OLD,
        "the pin the decision was made against, not the one this hello writes"
    );
    assert_eq!(pinned_of(&world, "s_total").await.as_deref(), Some(NEW));
    assert_eq!(
        hello_from(&world, &ingress, "s_total", NEW, "")
            .await
            .pinned_ip,
        NEW,
        "the next hello sees the new pin"
    );
    // stick off, elsewhere: told both addresses, the pin stays
    set_stick(&world, "s_total", false, Some(OLD)).await;
    let w = hello_from(&world, &ingress, "s_total", NEW, "").await;
    assert_mismatch(&w, "stick off");
    assert_eq!((w.pinned_ip.as_str(), w.effective_ip.as_str()), (OLD, NEW));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_hello_refused_for_the_geo_check_or_the_identity_proof_pins_nothing() {
    let world = World::create().await;
    world.seed_geo_rules().await;
    // no GeoIP database and a rule for the owner: the check cannot be made, the hello is refused
    let ingress = Ingress::start(&world.app.state).await;
    for (stick, pin) in [(true, Some(OLD)), (true, None), (false, None)] {
        set_stick(&world, "s_geo", stick, pin).await;
        let outcome = run_hello(
            &world,
            &ingress,
            default_hello(world.id("s_geo")),
            &[("x-forwarded-for", NEW)],
        )
        .await
        .0;
        assert!(refused(&outcome), "geo fail closed ({stick}, {pin:?})");
        assert_eq!(
            pinned_of(&world, "s_geo").await.as_deref(),
            pin,
            "a refused hello wrote a pin ({stick}, {pin:?})"
        );
    }
    // a server with an identity secret and a hello without the proof: refused like a wrong proof
    set_stick(&world, "s_secret", true, Some(OLD)).await;
    let outcome = run_hello(
        &world,
        &ingress,
        default_hello(world.id("s_secret")),
        &[("x-forwarded-for", NEW)],
    )
    .await
    .0;
    assert!(refused(&outcome), "no proof");
    assert_eq!(pinned_of(&world, "s_secret").await.as_deref(), Some(OLD));
    // an unknown server id writes nothing anywhere (no row to pin, and no error)
    let outcome = run_hello(
        &world,
        &ingress,
        default_hello(Uuid::new_v4()),
        &[("x-forwarded-for", NEW)],
    )
    .await
    .0;
    assert!(refused(&outcome), "unknown server");
}

/// FLIPPED ROW (run 3, F3). The first QA run found (LOW) that a hello ADMITTED but told Ignore
/// because the geo check DECIDED it is blocked still pinned its address: with the stick on the
/// blocked address became the pinned one, and an admin who then turned the stick off found the
/// blocked address as the one that sticks. The decision of the TL review is that a geo-blocked
/// address is NEVER pinned, in either mode; this test keeps its intent (what happens to the pin
/// of a geo-blocked admitted hello) and asserts the new behaviour: the old pin stands.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_note_an_admitted_hello_told_ignore_for_a_geo_block_never_pins_its_address() {
    let world = World::create().await;
    world.seed_geo_rules().await;
    let ingress = Ingress::start_with(
        &world.app.state,
        IngressOptions {
            geoip: Some(Arc::new(build_geoip(&geo_entries()))),
            nats: None,
            redis: None,
        },
    )
    .await;
    set_stick(&world, "s_geo", true, Some(OLD)).await;
    // 203.0.113.9 is US: blocked by the owner's rule
    let w = hello_from(&world, &ingress, "s_geo", "203.0.113.9", "").await;
    assert_eq!(w.admission, ADMITTED);
    assert_eq!(w.ingest_mode, grpc::IngestMode::Ignore as i32);
    assert_eq!(w.ignore_reasons, [grpc::IgnoreReason::GeoBlocked as i32]);
    assert_eq!(
        pinned_of(&world, "s_geo").await.as_deref(),
        Some(OLD),
        "the blocked address is never pinned: the old pin stands (stick on)"
    );
    // the same with the stick off and no pin: nothing is pinned either
    set_stick(&world, "s_geo", false, None).await;
    let w = hello_from(&world, &ingress, "s_geo", "203.0.113.9", "").await;
    assert_eq!(w.admission, ADMITTED);
    assert_eq!(w.ignore_reasons, [grpc::IgnoreReason::GeoBlocked as i32]);
    assert_eq!(
        pinned_of(&world, "s_geo").await,
        None,
        "the blocked address is never pinned (stick off, no pin)"
    );
}

/// A geo block and an address mismatch together: both reasons, the geo reason first (the hub
/// labels the dropped telemetry by the first one), the pin kept, the licence told as it is.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_geo_block_and_a_mismatch_together_give_both_reasons_geo_first_and_keep_the_pin() {
    let world = World::create().await;
    world.seed_geo_rules().await;
    let ingress = Ingress::start_with(
        &world.app.state,
        IngressOptions {
            geoip: Some(Arc::new(build_geoip(&geo_entries()))),
            nats: None,
            redis: None,
        },
    )
    .await;
    set_stick(&world, "s_geo", false, Some(OLD)).await;
    let w = hello_from(&world, &ingress, "s_geo", "203.0.113.9", "").await;
    assert_eq!(w.admission, ADMITTED);
    assert_eq!(w.ingest_mode, grpc::IngestMode::Ignore as i32);
    assert_eq!(
        w.ignore_reasons,
        [grpc::IgnoreReason::GeoBlocked as i32, IP_MISMATCH],
        "{w:?}"
    );
    assert_eq!(pinned_of(&world, "s_geo").await.as_deref(), Some(OLD));
    // from the pinned address (US as well: still blocked) only the geo reason is left
    set_stick(&world, "s_geo", false, Some("203.0.113.9")).await;
    let w = hello_from(&world, &ingress, "s_geo", "203.0.113.9", "").await;
    assert_eq!(w.ignore_reasons, [grpc::IgnoreReason::GeoBlocked as i32]);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn concurrent_first_hellos_from_several_addresses_keep_exactly_one_pin() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_total");
    let addresses = [
        "198.51.100.1",
        "198.51.100.2",
        "198.51.100.3",
        "198.51.100.4",
        "198.51.100.5",
        "198.51.100.6",
    ];
    for round in 0..3 {
        set_stick(&world, "s_total", false, None).await;
        let (welcomes, streams) = concurrent_hellos(&ingress, server, &addresses).await;
        let pin = pinned_of(&world, "s_total")
            .await
            .unwrap_or_else(|| panic!("round {round}: no pin after six hellos"));
        assert!(addresses.contains(&pin.as_str()), "{pin}");
        // the stream that wrote the pin was admitted Active (nothing was pinned when it decided);
        // every Welcome that arrived is an admission, Active or the mismatch, nothing else
        // FLIPPED ROW (run 3, F7): the first QA run saw that more than one hello could be Active in
        // one round (all read "no pin" before the first write). Since the hello re-decides after
        // its pin attempt, EXACTLY ONE address is Active: the pin winner; the losers are told
        // Ignore / IP_MISMATCH at hello time.
        let mut active = 0;
        for (address, welcome) in &welcomes {
            let Some(w) = welcome else { continue };
            assert_eq!(w.admission, ADMITTED, "{address}: {w:?}");
            if w.ignore_reasons.is_empty() {
                active += 1;
                assert_eq!(w.ingest_mode, grpc::IngestMode::Active as i32, "{w:?}");
                assert_eq!(address, &pin, "the Active hello is the pin winner's: {w:?}");
            } else {
                assert_eq!(w.ignore_reasons, [IP_MISMATCH], "{address}: {w:?}");
                assert_ne!(
                    address, &pin,
                    "the pinned address was told it is a stranger"
                );
            }
        }
        assert!(
            active <= 1,
            "round {round}: more than one hello is Active: {welcomes:?}"
        );
        if welcomes.iter().all(|(_, w)| w.is_some()) {
            assert_eq!(
                active, 1,
                "round {round}: every Welcome was read, exactly one is Active: {welcomes:?}"
            );
        }
        // the winner's own Welcome (when it was read) is Active
        for (address, welcome) in &welcomes {
            if address == &pin
                && let Some(w) = welcome
            {
                assert!(w.ignore_reasons.is_empty(), "{w:?}");
            }
        }
        drop(streams);
        wait_offline(&hub, server).await;
        // afterwards the pin decides: its address is accepted, every other one is a mismatch
        for address in addresses {
            let w = hello_from(&world, &ingress, "s_total", address, "").await;
            if address == pin {
                assert_active(&w, "the pinned address afterwards");
            } else {
                assert_mismatch(&w, "another address afterwards");
            }
        }
        assert_eq!(
            pinned_of(&world, "s_total").await.as_deref(),
            Some(pin.as_str())
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn concurrent_hellos_with_the_stick_on_are_all_accepted_and_the_pin_is_one_of_them() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_total");
    let addresses = [
        "198.51.100.1",
        "198.51.100.2",
        "198.51.100.3",
        "198.51.100.4",
    ];
    set_stick(&world, "s_total", true, Some(OLD)).await;
    let (welcomes, streams) = concurrent_hellos(&ingress, server, &addresses).await;
    for (address, welcome) in &welcomes {
        if let Some(w) = welcome {
            assert_active(w, address);
        }
    }
    let pin = pinned_of(&world, "s_total").await.expect("a pin");
    assert!(addresses.contains(&pin.as_str()), "{pin}");
    drop(streams);
    wait_offline(&hub, server).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn two_streams_of_one_server_one_per_address_only_the_pinned_one_is_stored() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_total");
    set_stick(&world, "s_total", false, Some(OLD)).await;

    // order 1: the pinned address first, then the stranger
    let mut at_home = ingress
        .open_stream(
            Some(hello_message(default_hello(server))),
            &[("x-forwarded-for", OLD)],
        )
        .await
        .expect("open");
    assert_active(&at_home.welcome().await, "the pinned address");
    wait_online(&hub, server).await;
    super::ingest_mode_tests::send_and_settle(
        &hub,
        &at_home,
        server,
        vec![telemetry_frame(server, 1)],
    )
    .await;
    assert_eq!(hub.latest_telemetry(server).await.map(|t| t.seq), Some(1));
    let geo_before = hub.ingest_mode_drops().get(IngestDropReason::GeoBlocked);
    let ignore_before = hub.ingest_mode_drops().get(IngestDropReason::IgnoreMode);

    let mut stranger = ingress
        .open_stream(
            Some(hello_message(default_hello(server))),
            &[("x-forwarded-for", NEW)],
        )
        .await
        .expect("open");
    assert_mismatch(&stranger.welcome().await, "the stranger");
    super::ingest_mode_tests::send_and_settle(
        &hub,
        &stranger,
        server,
        vec![telemetry_frame(server, 100)],
    )
    .await;
    assert_ne!(
        hub.latest_telemetry(server).await.map(|t| t.seq),
        Some(100),
        "the telemetry of a stream told IP_MISMATCH was stored"
    );
    // counted under the existing label of an ignored stream, and under no other
    assert!(hub.ingest_mode_drops().get(IngestDropReason::IgnoreMode) > ignore_before);
    assert_eq!(
        hub.ingest_mode_drops().get(IngestDropReason::GeoBlocked),
        geo_before
    );
    // nothing moved the pin
    assert_eq!(pinned_of(&world, "s_total").await.as_deref(), Some(OLD));
    drop(stranger);
    drop(at_home);
    wait_offline(&hub, server).await;

    // order 2: the stranger first, then the pinned address replaces it and is stored
    let mut stranger = ingress
        .open_stream(
            Some(hello_message(default_hello(server))),
            &[("x-forwarded-for", NEW)],
        )
        .await
        .expect("open");
    assert_mismatch(&stranger.welcome().await, "the stranger first");
    wait_online(&hub, server).await;
    let mut at_home = ingress
        .open_stream(
            Some(hello_message(default_hello(server))),
            &[("x-forwarded-for", OLD)],
        )
        .await
        .expect("open");
    assert_active(&at_home.welcome().await, "the pinned address second");
    super::ingest_mode_tests::send_and_settle(
        &hub,
        &at_home,
        server,
        vec![telemetry_frame(server, 7)],
    )
    .await;
    assert_eq!(
        hub.latest_telemetry(server).await.map(|t| t.seq),
        Some(7),
        "the pinned address is stored whichever stream came first"
    );
    assert_eq!(pinned_of(&world, "s_total").await.as_deref(), Some(OLD));
    drop(at_home);
    drop(stranger);
    wait_offline(&hub, server).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_live_stream_with_the_stick_on_follows_the_pin_that_another_stream_moved() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_total");
    set_stick(&world, "s_total", true, Some(OLD)).await;
    let mut stream = ingress
        .open_stream(
            Some(hello_message(default_hello(server))),
            &[("x-forwarded-for", NEW)],
        )
        .await
        .expect("open");
    assert_active(&stream.welcome().await, "stick on, from NEW");
    wait_online(&hub, server).await;
    assert_eq!(pinned_of(&world, "s_total").await.as_deref(), Some(NEW));
    // something else moved the pin (an admin edit, another hello): the stick is on, so the
    // stream is still Active at its next refresh and the refresh writes ITS address back
    set_stick(&world, "s_total", true, Some(OLD)).await;
    jump_clock(Duration::from_secs(31)).await;
    let policy = next_policy(&mut stream).await;
    assert_eq!(
        policy.ingest_mode,
        grpc::IngestMode::Active as i32,
        "{policy:?}"
    );
    assert!(policy.ignore_reasons.is_empty(), "{policy:?}");
    assert_eq!(pinned_of(&world, "s_total").await.as_deref(), Some(NEW));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn behind_a_trusted_proxy_the_forwarded_address_counts_and_a_spoofed_left_entry_does_not() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    set_stick(&world, "s_total", false, Some(OLD)).await;
    // the proxy appends the peer it saw on the right: the right-most untrusted entry decides
    let w = hello_from(&world, &ingress, "s_total", &format!("{NEW}, {OLD}"), "").await;
    assert_active(&w, "the real client is the pinned address");
    assert_eq!(w.effective_ip, OLD);
    let w = hello_from(&world, &ingress, "s_total", &format!("{OLD}, {NEW}"), "").await;
    assert_mismatch(&w, "a client that spoofs the pinned address on the left");
    assert_eq!(w.effective_ip, NEW);
    // an agent whose forwarded address changes at every request: with the stick off only the
    // pinned one is accepted ...
    for (i, address) in ["198.51.100.20", OLD, "198.51.100.21", OLD]
        .iter()
        .enumerate()
    {
        let w = hello_from(&world, &ingress, "s_total", address, "").await;
        if *address == OLD {
            assert_active(&w, &format!("request {i}"));
        } else {
            assert_mismatch(&w, &format!("request {i}"));
        }
    }
    assert_eq!(pinned_of(&world, "s_total").await.as_deref(), Some(OLD));
    // ... and with the stick on every one is accepted and the pin follows the last
    set_stick(&world, "s_total", true, Some(OLD)).await;
    for address in ["198.51.100.20", OLD, "198.51.100.21"] {
        assert_active(
            &hello_from(&world, &ingress, "s_total", address, "").await,
            address,
        );
        assert_eq!(pinned_of(&world, "s_total").await.as_deref(), Some(address));
    }
    // an unreadable right-most entry resolves no address: nothing to compare, accepted, nothing
    // pinned (the documented rule; the proxy writes the right-most entry, not the client)
    set_stick(&world, "s_total", false, Some(OLD)).await;
    let w = hello_from(&world, &ingress, "s_total", "not-an-address", "").await;
    assert_active(&w, "no address resolved");
    assert_eq!(w.effective_ip, "");
    assert_eq!(pinned_of(&world, "s_total").await.as_deref(), Some(OLD));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_ipv6_privacy_address_rotation_inside_one_64_is_a_different_address() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    // the same host, the same /64, a new temporary interface identifier a few hours later
    let before = "2001:db8:1:2:aaaa:bbbb:cccc:dddd";
    let after = "2001:db8:1:2:1111:2222:3333:4444";
    set_stick(&world, "s_total", false, None).await;
    assert_active(
        &hello_from(&world, &ingress, "s_total", before, "").await,
        "first address",
    );
    assert_eq!(pinned_of(&world, "s_total").await.as_deref(), Some(before));
    // DOCUMENTED (TESTING.md, VEZHA-1 QA): with the stick off the rotation is ignored, the
    // comparison is of whole addresses, not of prefixes
    assert_mismatch(
        &hello_from(&world, &ingress, "s_total", after, "").await,
        "the rotated address of the same host",
    );
    assert_eq!(pinned_of(&world, "s_total").await.as_deref(), Some(before));
    // with the stick on the host is followed
    set_stick(&world, "s_total", true, Some(before)).await;
    assert_active(
        &hello_from(&world, &ingress, "s_total", after, "").await,
        "stick on",
    );
    assert_eq!(pinned_of(&world, "s_total").await.as_deref(), Some(after));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_admins_route_toggles_the_enforcement_leaves_one_clean_audit_row_and_the_licence_alone()
{
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let server = world.id("s_total");
    let licence = licence_state(&world, "s_total").await;
    let root = world.app.stub.mint(
        &crate::oidc_stub::TokenSpec::user("root@vezha.test")
            .sub(world.id("root"))
            .admin(),
    );
    let path = format!("/api/platform-admin/servers/{server}/ip-stick-mode");
    let put = |enabled: bool| {
        let root = root.clone();
        let path = path.clone();
        let world = &world;
        async move {
            world
                .app
                .fetch(
                    TestRequest::new("PUT", &path)
                        .bearer(&root)
                        .json_body(&format!("{{\"enabled\":{enabled}}}"))
                        .client_ip(&next_client_ip()),
                )
                .await
        }
    };
    // the server is seen from OLD with the default (stick on): pinned
    assert_active(
        &hello_from(&world, &ingress, "s_total", OLD, "").await,
        "default stick on",
    );
    assert_eq!(pinned_of(&world, "s_total").await.as_deref(), Some(OLD));
    // the admin turns the stick OFF through the route
    let r = put(false).await;
    assert_eq!(r.status.as_u16(), 204, "{}", r.text());
    assert_mismatch(
        &hello_from(&world, &ingress, "s_total", NEW, "").await,
        "off, from elsewhere",
    );
    assert_active(
        &hello_from(&world, &ingress, "s_total", OLD, "").await,
        "off, at the pin",
    );
    // and ON again: the new address is re-accepted and pinned
    let r = put(true).await;
    assert_eq!(r.status.as_u16(), 204, "{}", r.text());
    assert_active(
        &hello_from(&world, &ingress, "s_total", NEW, "").await,
        "on again",
    );
    assert_eq!(pinned_of(&world, "s_total").await.as_deref(), Some(NEW));
    // the enforcement never touched the licence
    assert_eq!(licence_state(&world, "s_total").await, licence);
    // the audit rows: one per toggle, the metadata is the flag and nothing else
    let rows = world
        .db
        .query(
            "SELECT metadata::text, ip FROM audit_log \
             WHERE action = 'ServerIpStickModeSet' AND resource_id::text = $1 ORDER BY created_at, metadata::text",
            &[&server.to_string()],
        )
        .await
        .expect("the audit rows");
    assert_eq!(rows.len(), 2, "one audit row per toggle");
    let mut metadata: Vec<String> = rows.iter().map(|r| r.get::<_, String>(0)).collect();
    metadata.sort();
    assert_eq!(metadata, [r#"{"enabled": false}"#, r#"{"enabled": true}"#]);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_mismatch_warning_is_bounded_and_carries_no_claim_or_secret() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    set_stick(&world, "s_total", false, Some(OLD)).await;
    let (log, _guard) = crate::auth_db_outage_tests::capture_warnings();
    for i in 0..12 {
        // the agent's own claim must never reach the log
        let w = hello_from(&world, &ingress, "s_total", NEW, "192.0.2.222").await;
        assert_mismatch(&w, &format!("hello {i}"));
    }
    let text = log.text();
    let lines = text.lines().filter(|l| l.contains("IP_MISMATCH")).count();
    // one warning per 10 s for the whole process (a parallel test may have used this window: 0)
    assert!(
        lines <= 2,
        "{lines} warnings for 12 ignored hellos:\n{text}"
    );
    for line in text.lines().filter(|l| l.contains("IP_MISMATCH")) {
        assert!(line.contains(OLD) && line.contains(NEW), "{line}");
        assert!(!line.contains("192.0.2.222"), "the claim is logged: {line}");
        assert!(
            !line.to_ascii_lowercase().contains("secret"),
            "a secret: {line}"
        );
        assert!(line.len() < 800, "unbounded line: {line}");
    }
}
