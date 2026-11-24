//! VEZHA-1: `ip_stick_mode` is enforced at the ingress (OWNER DEFAULT pending veto, TESTING.md
//! section VEZHA-1). Through the real ingress and the real policy resolver:
//!
//! * `ip_stick_mode = FALSE`, a pinned address, and an effective client address (VEZHA-161: the
//!   peer, or the forwarded address behind a trusted proxy, never the agent's own claim) that is
//!   another one: the hello is admitted and told `Ignore` with `IGNORE_REASON_IP_MISMATCH`, the
//!   licence is untouched, the pinned address is kept;
//! * the same address, or `ip_stick_mode = TRUE`: accepted; TRUE pins the address it sees;
//! * no pinned address yet (`''` or `NULL`) and mode FALSE: accepted and pinned (the first
//!   address is kept), the next different one is ignored;
//! * an admin turning the mode back to TRUE re-accepts the new address (at the next hello and at
//!   the next refresh of a live stream) and updates the pinned address;
//! * the hello and the 30 s refresh of a live stream agree, and the hub drops the telemetry of the
//!   ignored stream (`ingest_gate`) and stores it again once the policy is Active;
//! * IPv6 and the spelling of an address: addresses are compared as addresses.
//!
//! Assertions are about one stream at a time and hold on every interleaving (nothing here races).

use super::*;
use crate::metrics::IngestDropReason;

pub(super) const IP_MISMATCH: i32 = grpc::IgnoreReason::IpMismatch as i32;
pub(super) const OLD: &str = "203.0.113.50";
pub(super) const NEW: &str = "198.51.100.9";

pub(super) async fn set_stick(world: &World, server: &str, stick: bool, pinned: Option<&str>) {
    let pinned = pinned.map_or("NULL".to_string(), |p| format!("'{p}'"));
    world
        .exec(&format!(
            "UPDATE servers SET ip_stick_mode = {stick}, pinned_ip = {pinned} WHERE id = '{}'",
            world.id(server)
        ))
        .await;
}

pub(super) async fn pinned_of(world: &World, server: &str) -> Option<String> {
    world
        .db
        .query_one(
            "SELECT pinned_ip FROM servers WHERE id = $1",
            &[&world.id(server)],
        )
        .await
        .expect("the server row")
        .get(0)
}

/// The licence state of the server as one text: what an IP mismatch must leave as it was.
pub(super) async fn licence_state(world: &World, server: &str) -> String {
    let id = world.id(server);
    world
        .db
        .query_one(
            "SELECT coalesce(string_agg(a.id::text || '/' || a.license_id::text || '/' || a.activates_at::text \
                    || '/' || coalesce(a.deactivated_at::text, '-') || '/' || l.is_active::text \
                    || '/' || (l.paused_at IS NOT NULL)::text, ',' ORDER BY a.id), '') \
             FROM server_license_assignments a JOIN licenses l ON l.id = a.license_id \
             WHERE a.server_id = $1",
            &[&id],
        )
        .await
        .expect("the licence rows")
        .get(0)
}

/// One hello (run to the end, as `run_hello` does) of `server` from the effective address `xff`
/// (a forwarded address behind the trusted loopback peer), with the agent's own claim `claim`.
pub(super) async fn hello_from(
    world: &World,
    ingress: &Ingress,
    server: &str,
    xff: &str,
    claim: &str,
) -> grpc::Welcome {
    let mut hello = default_hello(world.id(server));
    hello.agent_public_ip = claim.to_string();
    match run_hello(world, ingress, hello, &[("x-forwarded-for", xff)])
        .await
        .0
    {
        HelloOutcome::Welcome(w) => w,
        _ => panic!("the hello of {server} from {xff} got no Welcome"),
    }
}

#[track_caller]
pub(super) fn assert_active(w: &grpc::Welcome, why: &str) {
    assert_eq!(w.admission, ADMITTED, "{why}: {w:?}");
    assert_eq!(
        w.ingest_mode,
        grpc::IngestMode::Active as i32,
        "{why}: {w:?}"
    );
    assert!(w.ignore_reasons.is_empty(), "{why}: {w:?}");
}

#[track_caller]
pub(super) fn assert_mismatch(w: &grpc::Welcome, why: &str) {
    assert_eq!(
        w.admission, ADMITTED,
        "{why}: admitted, not rejected: {w:?}"
    );
    assert_eq!(
        w.ingest_mode,
        grpc::IngestMode::Ignore as i32,
        "{why}: {w:?}"
    );
    assert_eq!(w.ignore_reasons, [IP_MISMATCH], "{why}: {w:?}");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn stick_off_and_another_address_is_ignored_with_ip_mismatch_and_the_licence_is_untouched() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let before = licence_state(&world, "s_total").await;
    assert!(!before.is_empty(), "the fixture server holds a licence");

    set_stick(&world, "s_total", false, Some(OLD)).await;
    // the same address: Active, and the licence level the mismatch must keep
    let same = hello_from(&world, &ingress, "s_total", OLD, "").await;
    assert_active(&same, "stick off, the pinned address");
    assert_eq!(same.effective_ip, OLD);

    let other = hello_from(&world, &ingress, "s_total", NEW, "").await;
    assert_mismatch(&other, "stick off, another address");
    assert_eq!(other.effective_ip, NEW);
    // the licence is the one the server holds: told, and in the database
    assert_eq!(other.effective_license, same.effective_license);
    assert_eq!(other.license_expires_at, same.license_expires_at);
    assert_eq!(licence_state(&world, "s_total").await, before);
    // the pinned address is kept: it is the address the admin's stick refers to
    assert_eq!(pinned_of(&world, "s_total").await.as_deref(), Some(OLD));
    // and the next hello from the pinned address is accepted again
    assert_active(
        &hello_from(&world, &ingress, "s_total", OLD, "").await,
        "back at the pinned address",
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_mismatch_is_added_to_the_reasons_the_server_already_has() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    // a paused server (reason PlatformPaused) that is also elsewhere: both, the pause first
    world
        .exec(&format!(
            "UPDATE servers SET platform_paused = TRUE WHERE id = '{}'",
            world.id("s_total")
        ))
        .await;
    set_stick(&world, "s_total", false, Some(OLD)).await;
    let w = hello_from(&world, &ingress, "s_total", NEW, "").await;
    assert_eq!(w.admission, ADMITTED);
    assert_eq!(w.ingest_mode, grpc::IngestMode::Ignore as i32);
    assert_eq!(
        w.ignore_reasons,
        [grpc::IgnoreReason::PlatformPaused as i32, IP_MISMATCH],
        "{w:?}"
    );
    // a server that is not paused and sits at its address has neither
    world
        .exec(&format!(
            "UPDATE servers SET platform_paused = FALSE WHERE id = '{}'",
            world.id("s_total")
        ))
        .await;
    assert_active(
        &hello_from(&world, &ingress, "s_total", OLD, "").await,
        "unpaused and at the pinned address",
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn stick_on_accepts_a_new_address_and_pins_it() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    // the default of the column is TRUE: the server may change its address
    set_stick(&world, "s_total", true, Some(OLD)).await;
    let w = hello_from(&world, &ingress, "s_total", NEW, "").await;
    assert_active(&w, "stick on, another address");
    assert_eq!(pinned_of(&world, "s_total").await.as_deref(), Some(NEW));
    // a server that never had an address pinned gets one at its first hello
    set_stick(&world, "s_total", true, None).await;
    assert_active(
        &hello_from(&world, &ingress, "s_total", OLD, "").await,
        "stick on, nothing pinned",
    );
    assert_eq!(pinned_of(&world, "s_total").await.as_deref(), Some(OLD));
    set_stick(&world, "s_total", true, Some("")).await;
    assert_active(
        &hello_from(&world, &ingress, "s_total", NEW, "").await,
        "stick on, an empty pin",
    );
    assert_eq!(pinned_of(&world, "s_total").await.as_deref(), Some(NEW));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn stick_off_with_no_pinned_address_accepts_and_keeps_the_first_one() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    for empty in [None, Some("")] {
        set_stick(&world, "s_total", false, empty).await;
        // nothing is known yet: accepted, and the address becomes the pinned one
        assert_active(
            &hello_from(&world, &ingress, "s_total", OLD, "").await,
            &format!("stick off, pinned {empty:?}"),
        );
        assert_eq!(pinned_of(&world, "s_total").await.as_deref(), Some(OLD));
        // from now on another address is a mismatch, and the pin is not replaced by it
        assert_mismatch(
            &hello_from(&world, &ingress, "s_total", NEW, "").await,
            "the second address",
        );
        assert_eq!(pinned_of(&world, "s_total").await.as_deref(), Some(OLD));
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_admin_turning_the_stick_back_on_re_accepts_the_new_address_at_the_next_hello() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    set_stick(&world, "s_total", false, Some(OLD)).await;
    assert_mismatch(
        &hello_from(&world, &ingress, "s_total", NEW, "").await,
        "off, elsewhere",
    );
    assert_eq!(pinned_of(&world, "s_total").await.as_deref(), Some(OLD));

    // the admin switches the mode back on (the route's own statement is `UPDATE servers SET
    // ip_stick_mode = ...`; the route is proved in the admin suite)
    world
        .exec(&format!(
            "UPDATE servers SET ip_stick_mode = TRUE WHERE id = '{}'",
            world.id("s_total")
        ))
        .await;
    assert_active(
        &hello_from(&world, &ingress, "s_total", NEW, "").await,
        "back on: the new address is accepted",
    );
    assert_eq!(
        pinned_of(&world, "s_total").await.as_deref(),
        Some(NEW),
        "the pinned address follows the server"
    );
    // and when the admin turns it off again, the NEW address is the one that sticks
    world
        .exec(&format!(
            "UPDATE servers SET ip_stick_mode = FALSE WHERE id = '{}'",
            world.id("s_total")
        ))
        .await;
    assert_active(
        &hello_from(&world, &ingress, "s_total", NEW, "").await,
        "off again, the new pinned address",
    );
    assert_mismatch(
        &hello_from(&world, &ingress, "s_total", OLD, "").await,
        "off again, the old address is the stranger now",
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_address_that_counts_is_the_resolved_one_not_the_agents_claim_or_the_text() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;

    // the agent's own claim decides nothing, either way
    set_stick(&world, "s_total", false, Some(OLD)).await;
    assert_mismatch(
        &hello_from(&world, &ingress, "s_total", NEW, OLD).await,
        "the agent claims the pinned address from another one",
    );
    assert_active(
        &hello_from(&world, &ingress, "s_total", OLD, NEW).await,
        "the agent claims another address from the pinned one",
    );

    // an ingress that trusts no proxy ignores the header: the peer (loopback) is the address
    let no_proxy = Ingress::start_trusting(
        &world.app.state,
        IngressOptions {
            geoip: None,
            nats: None,
            redis: None,
        },
        crate::client_ip::TrustedProxies::parse("none").expect("an empty trusted set"),
    )
    .await;
    let w = hello_from(&world, &no_proxy, "s_total", OLD, "").await;
    assert_mismatch(
        &w,
        "the forwarded address of an untrusted peer is not an address",
    );
    assert_eq!(w.effective_ip, "127.0.0.1");
    // pinned to the loopback peer, the same ingress accepts it
    set_stick(&world, "s_total", false, Some("127.0.0.1")).await;
    assert_active(
        &hello_from(&world, &no_proxy, "s_total", OLD, "").await,
        "the peer is the pinned address",
    );

    // IPv6: the spelling does not matter, the address does
    set_stick(&world, "s_total", false, Some("2001:db8::1")).await;
    assert_active(
        &hello_from(&world, &ingress, "s_total", "2001:0db8:0:0:0:0:0:1", "").await,
        "IPv6, spelled out",
    );
    assert_active(
        &hello_from(&world, &ingress, "s_total", "[2001:db8::1]:443", "").await,
        "IPv6, as a proxy writes it",
    );
    assert_mismatch(
        &hello_from(&world, &ingress, "s_total", "2001:db8::2", "").await,
        "another IPv6 address",
    );
    // an IPv4 address and its IPv4-mapped IPv6 form are one address
    set_stick(&world, "s_total", false, Some(OLD)).await;
    assert_active(
        &hello_from(&world, &ingress, "s_total", "::ffff:203.0.113.50", "").await,
        "IPv4-mapped IPv6",
    );
    // an IPv6 address is stored as written canonically
    set_stick(&world, "s_total", true, Some(OLD)).await;
    assert_active(
        &hello_from(&world, &ingress, "s_total", "2001:0db8:0:0:0:0:0:1", "").await,
        "stick on",
    );
    assert_eq!(
        pinned_of(&world, "s_total").await.as_deref(),
        Some("2001:db8::1")
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_refused_hello_pins_nothing() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    // the owner of this cluster is blocked: the hello is refused (CLUSTER_DISABLED) before
    // anything is written
    set_stick(&world, "s_blocked_owner", true, Some(OLD)).await;
    let mut hello = default_hello(world.id("s_blocked_owner"));
    hello.agent_public_ip = String::new();
    let outcome = run_hello(&world, &ingress, hello, &[("x-forwarded-for", NEW)])
        .await
        .0;
    match outcome {
        HelloOutcome::Welcome(w) => assert_ne!(w.admission, ADMITTED, "{w:?}"),
        _ => panic!("a refusal is a Welcome"),
    }
    assert_eq!(
        pinned_of(&world, "s_blocked_owner").await.as_deref(),
        Some(OLD)
    );
}

/// The next PolicyUpdate (a ConfigUpdate before it is skipped).
pub(super) async fn next_policy(stream: &mut OpenStream) -> grpc::PolicyUpdate {
    loop {
        match stream.next(STEP).await {
            Inbound::Message(m) => {
                if let Some(grpc::server_to_agent::Payload::PolicyUpdate(p)) = m.payload {
                    return p;
                }
            }
            other => panic!("expected a PolicyUpdate, got {other:?}"),
        }
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_refresh_of_a_live_stream_agrees_with_the_hello_and_the_hub_holds_the_stream_to_it() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_total");
    let licence = licence_state(&world, "s_total").await;

    // the stream is admitted from NEW while the stick is on: Active, and NEW is pinned
    set_stick(&world, "s_total", true, Some(OLD)).await;
    let mut stream = ingress
        .open_stream(
            Some(hello_message(default_hello(server))),
            &[("x-forwarded-for", NEW)],
        )
        .await
        .expect("open");
    let welcome = stream.welcome().await;
    assert_active(&welcome, "the hello of the stream");
    wait_online(&hub, server).await;
    assert_eq!(pinned_of(&world, "s_total").await.as_deref(), Some(NEW));
    super::ingest_mode_tests::send_and_settle(
        &hub,
        &stream,
        server,
        vec![telemetry_frame(server, 1)],
    )
    .await;
    assert_eq!(hub.latest_telemetry(server).await.map(|t| t.seq), Some(1));

    // the admin turns the stick off for another address (the pinned one is elsewhere): the
    // next refresh tells the stream Ignore / IP_MISMATCH, and a NEW hello says the same
    set_stick(&world, "s_total", false, Some(OLD)).await;
    jump_clock(Duration::from_secs(31)).await;
    let policy = next_policy(&mut stream).await;
    assert_eq!(
        policy.ingest_mode,
        grpc::IngestMode::Ignore as i32,
        "{policy:?}"
    );
    assert_eq!(policy.ignore_reasons, [IP_MISMATCH], "{policy:?}");
    assert_eq!(policy.effective_license, welcome.effective_license);
    let hello_again = hello_from(&world, &ingress, "s_total", NEW, "").await;
    assert_mismatch(&hello_again, "the hello agrees with the refresh");
    // (the second stream replaced the first on the hub: the hub-side checks below use a fresh one)
    assert_eq!(licence_state(&world, "s_total").await, licence);
    assert_eq!(pinned_of(&world, "s_total").await.as_deref(), Some(OLD));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_hub_drops_the_telemetry_of_an_ignored_stream_and_recovers_when_the_stick_is_back_on() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_total");

    // admitted from NEW with the stick on (pinned: NEW) ...
    set_stick(&world, "s_total", true, Some(OLD)).await;
    let mut stream = ingress
        .open_stream(
            Some(hello_message(default_hello(server))),
            &[("x-forwarded-for", NEW)],
        )
        .await
        .expect("open");
    assert_active(&stream.welcome().await, "the hello");
    wait_online(&hub, server).await;

    // ... then the admin turns the stick off with the pin elsewhere: the next refresh is Ignore
    set_stick(&world, "s_total", false, Some(OLD)).await;
    jump_clock(Duration::from_secs(31)).await;
    let policy = next_policy(&mut stream).await;
    assert_eq!(policy.ignore_reasons, [IP_MISMATCH], "{policy:?}");
    let before = hub.ingest_mode_drops().get(IngestDropReason::IgnoreMode);
    super::ingest_mode_tests::send_and_settle(
        &hub,
        &stream,
        server,
        vec![telemetry_frame(server, 2), telemetry_frame(server, 3)],
    )
    .await;
    assert!(
        hub.latest_telemetry(server).await.is_none(),
        "the telemetry of a stream ignored for its address was stored"
    );
    assert_eq!(
        hub.ingest_mode_drops().get(IngestDropReason::IgnoreMode),
        before + 2,
        "both samples are counted as dropped"
    );

    // the admin turns the stick back on: the next refresh says Active (same stream, no
    // reconnect), updates the pinned address to the stream's, and the telemetry is stored again
    world
        .exec(&format!(
            "UPDATE servers SET ip_stick_mode = TRUE WHERE id = '{server}'"
        ))
        .await;
    jump_clock(Duration::from_secs(30)).await;
    let policy = next_policy(&mut stream).await;
    assert_eq!(
        policy.ingest_mode,
        grpc::IngestMode::Active as i32,
        "{policy:?}"
    );
    assert!(policy.ignore_reasons.is_empty(), "{policy:?}");
    // (the pin is the last statement of the refresh's licence-days step, which runs BEFORE the
    // PolicyUpdate is sent: it has landed by the time the update is read)
    assert_eq!(
        pinned_of(&world, "s_total").await.as_deref(),
        Some(NEW),
        "the refresh pinned the address of the stream"
    );
    super::ingest_mode_tests::send_and_settle(
        &hub,
        &stream,
        server,
        vec![telemetry_frame(server, 4)],
    )
    .await;
    assert_eq!(hub.latest_telemetry(server).await.map(|t| t.seq), Some(4));

    // the stick off again: the stream sits at the address that is now pinned, so it stays Active
    world
        .exec(&format!(
            "UPDATE servers SET ip_stick_mode = FALSE WHERE id = '{server}'"
        ))
        .await;
    jump_clock(Duration::from_secs(30)).await;
    let policy = next_policy(&mut stream).await;
    assert_eq!(
        policy.ingest_mode,
        grpc::IngestMode::Active as i32,
        "{policy:?}"
    );
    assert!(policy.ignore_reasons.is_empty(), "{policy:?}");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_stream_opened_ignored_at_its_hello_is_held_to_it_by_the_hub() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_total");
    set_stick(&world, "s_total", false, Some(OLD)).await;
    let mut stream = ingress
        .open_stream(
            Some(hello_message(default_hello(server))),
            &[("x-forwarded-for", NEW)],
        )
        .await
        .expect("open");
    let welcome = stream.welcome().await;
    assert_mismatch(&welcome, "the hello");
    wait_online(&hub, server).await;
    super::ingest_mode_tests::send_and_settle(
        &hub,
        &stream,
        server,
        vec![telemetry_frame(server, 1)],
    )
    .await;
    assert!(
        hub.latest_telemetry(server).await.is_none(),
        "a stream told Ignore at its hello stored telemetry"
    );
    // the refresh keeps it ignored while the address is not the pinned one ...
    jump_clock(Duration::from_secs(31)).await;
    let policy = next_policy(&mut stream).await;
    assert_eq!(policy.ignore_reasons, [IP_MISMATCH], "{policy:?}");
    // ... and the stream is accepted at the first refresh after the admin moves the pin to it
    set_stick(&world, "s_total", false, Some(NEW)).await;
    jump_clock(Duration::from_secs(30)).await;
    let policy = next_policy(&mut stream).await;
    assert_eq!(
        policy.ingest_mode,
        grpc::IngestMode::Active as i32,
        "{policy:?}"
    );
    super::ingest_mode_tests::send_and_settle(
        &hub,
        &stream,
        server,
        vec![telemetry_frame(server, 2)],
    )
    .await;
    assert_eq!(hub.latest_telemetry(server).await.map(|t| t.seq), Some(2));
}
