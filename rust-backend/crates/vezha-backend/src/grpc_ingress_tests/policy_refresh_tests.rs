//! VEZHA-183 (leftovers of the VEZHA-49 review): the 30 s policy refresh of a live stream
//! (`run_policy_loop`), two things `handshake_policy_refresh` does not pin.
//!
//! * THE PERIOD, exactly. `handshake_policy_refresh` jumps 25 s (nothing) and then 10 s more
//!   (a refresh), so a period of 26 to 35 s passed it. Here the paused clock stops at 29 s of
//!   a period (no refresh, over two periods) and takes the 30th second (a refresh): a period of
//!   29 s or of 31 s fails.
//! * THE GEO RECHECK. `handshake_policy_refresh` runs on an ingress without a GeoIP reader (it
//!   says so in its snapshot), so a policy loop that never looked at its reader passed every
//!   test. Here the ingress has a reader built by the test (`build_geoip`): a global block
//!   added after the hello reaches the stream at the next refresh as Ignore with the GeoBlocked
//!   reason, is enforced by the hub, and goes away at the refresh after the block is removed.
//!   The loop looks up the IP the HELLO reported (the loopback peer is RU in this database, and
//!   RU is blocked globally, so a loop that looked at the peer would block at once).
//!
//! The clock is driven by `jump_clock`, as in `handshake_policy_refresh`. Nothing here is
//! recorded in a snapshot: the labels of `handshake_policy_refresh` are unchanged.

use super::*;
use crate::metrics::IngestDropReason;

/// Real time that may pass between the welcome of a stream and the last "nothing yet" check of
/// the exact-period test. The paused clock keeps running in real time after `resume`, and the
/// refresh timer is set when the policy loop starts (a few milliseconds after the welcome), so
/// "nothing yet" at 29 s of a period holds only while less than a second of real time has passed
/// since then (29 s + that < 30 s); this leaves 300 ms for the start of the loop. An attempt
/// that was slower than that (a loaded machine) is thrown away and made again on a new stream,
/// never judged.
const FRESH: Duration = Duration::from_millis(700);

/// How long "no message" is waited for in real time after a jump that must not refresh: long
/// enough for the database reads of a refresh to arrive if the timer had fired.
const ABSENCE: Duration = Duration::from_millis(200);

/// The next `PolicyUpdate` of the stream within `limit` of real time (a `ConfigUpdate` before it
/// is skipped); `None` when the stream was silent that long.
async fn policy_within(stream: &mut OpenStream, limit: Duration) -> Option<grpc::PolicyUpdate> {
    loop {
        match stream.next(limit).await {
            Inbound::Message(m) => {
                if let Some(grpc::server_to_agent::Payload::PolicyUpdate(p)) = m.payload {
                    return Some(p);
                }
            }
            Inbound::Silent => return None,
            other => panic!("expected a refresh message or silence, got {other:?}"),
        }
    }
}

/// One attempt of the exact-period check on a new stream; `None` when the machine was too slow
/// for its premise (see [`FRESH`]).
async fn pin_the_period(ingress: &Ingress, hub: &Hub, server: Uuid, attempt: u32) -> Option<()> {
    let mut stream = ingress
        .open_stream(Some(hello_message(default_hello(server))), &[])
        .await
        .expect("open");
    let welcome = stream.welcome().await;
    let began = std::time::Instant::now();
    assert_eq!(welcome.admission, grpc::AdmissionStatus::Admitted as i32);
    wait_online(hub, server).await;
    let too_slow = |what: &str| {
        eprintln!(
            "attempt {attempt}: {:?} since the welcome {what}, discarded",
            began.elapsed()
        );
    };
    for period in 1..=2 {
        // 29 s of the period: the timer has not fired, nothing is sent
        jump_clock(Duration::from_secs(29)).await;
        let early = stream.next(ABSENCE).await;
        if began.elapsed() > FRESH {
            too_slow("at 29 s of the period");
            return None;
        }
        assert!(
            matches!(early, Inbound::Silent),
            "period {period}: a message after 29 s of the period ({early:?}): the refresh period is shorter than 30 s"
        );
        // the 30th second: the refresh is sent (a ConfigUpdate, then the PolicyUpdate). It must
        // come AT the jump: a period of 31 s also sends it, but only once the resumed clock has
        // run for the missing second in real time, which is what the FRESH bound on its arrival
        // refuses (such a refresh is "too slow", three times in a row, and the test fails)
        jump_clock(Duration::from_secs(1)).await;
        let refreshed = policy_within(&mut stream, STEP).await;
        assert!(
            refreshed.is_some(),
            "period {period}: no refresh at 30 s of the period: the refresh period is longer than 30 s"
        );
        if began.elapsed() > FRESH {
            too_slow("when the refresh at 30 s arrived");
            return None;
        }
    }
    Some(())
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_policy_refresh_period_is_exactly_30_seconds() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_total");
    for attempt in 1..=3 {
        if pin_the_period(&ingress, &hub, server, attempt)
            .await
            .is_some()
        {
            return;
        }
    }
    panic!(
        "three attempts in a row took over {FRESH:?} of real time from the welcome to the check at 29 s or to the refresh at 30 s: the machine is too slow to pin the period, or the refresh only comes after real time has passed (a period longer than 30 s)"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_policy_refresh_rereads_the_geo_blocks_for_the_ip_the_hello_reported() {
    let world = World::create().await;
    world.seed_geo_rules().await;
    let reader = Arc::new(build_geoip(&geo_entries()));
    let ingress = Ingress::start_with(
        &world.app.state,
        IngressOptions {
            geoip: Some(reader),
            nats: None,
            redis: None,
        },
    )
    .await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_total");
    // VEZHA-161: the address of the hello is not the agent's own claim any more. The agent is in
    // DE (198.51.100.7) as far as the trusted proxy (the loopback peer) says, in `x-forwarded-for`;
    // the loopback peer itself is RU, which is blocked globally
    let hello = default_hello(server);
    let mut stream = ingress
        .open_stream(
            Some(hello_message(hello)),
            &[("x-forwarded-for", "198.51.100.7")],
        )
        .await
        .expect("open");
    let welcome = stream.welcome().await;
    assert_eq!(welcome.admission, grpc::AdmissionStatus::Admitted as i32);
    assert_eq!(
        welcome.ingest_mode,
        grpc::IngestMode::Active as i32,
        "DE is not blocked at the hello: {welcome:?}"
    );
    wait_online(&hub, server).await;

    // a refresh with nothing changed: still Active. The loop looks up the IP of the hello (DE),
    // not the peer's (RU, blocked): a refresh that used the peer would block here
    jump_clock(Duration::from_secs(31)).await;
    let policy = policy_within(&mut stream, STEP)
        .await
        .expect("the first refresh");
    assert_eq!(
        policy.ingest_mode,
        grpc::IngestMode::Active as i32,
        "the refresh blocked an agent whose reported IP is in DE: {policy:?}"
    );
    assert!(policy.ignore_reasons.is_empty(), "{policy:?}");

    // DE is blocked globally (type Ingress) after the hello: the next refresh tells the agent
    world
        .exec("INSERT INTO global_geo_blocks (id, level, code, block_type) VALUES (gen_random_uuid(), 'Country', 'DE', 'Ingress')")
        .await;
    jump_clock(Duration::from_secs(30)).await;
    let policy = policy_within(&mut stream, STEP)
        .await
        .expect("the refresh after the block");
    assert_eq!(
        policy.ingest_mode,
        grpc::IngestMode::Ignore as i32,
        "the refresh did not apply a geo block added after the hello (a loop without its GeoIP reader): {policy:?}"
    );
    assert_eq!(
        policy.ignore_reasons,
        [grpc::IgnoreReason::GeoBlocked as i32],
        "{policy:?}"
    );
    // and the hub enforces it on the same stream, under its own reason
    let before = hub.ingest_mode_drops().get(IngestDropReason::GeoBlocked);
    super::ingest_mode_tests::send_and_settle(
        &hub,
        &stream,
        server,
        vec![telemetry_frame(server, 5)],
    )
    .await;
    assert!(
        hub.latest_telemetry(server).await.is_none(),
        "telemetry of a geo-blocked stream was stored"
    );
    assert_eq!(
        hub.ingest_mode_drops().get(IngestDropReason::GeoBlocked),
        before + 1,
        "the drop is counted under the GeoBlocked reason"
    );

    // the block is removed: the next refresh says Active again, and the same stream is stored again
    world
        .exec("DELETE FROM global_geo_blocks WHERE code = 'DE'")
        .await;
    jump_clock(Duration::from_secs(30)).await;
    let policy = policy_within(&mut stream, STEP)
        .await
        .expect("the refresh after the block was removed");
    assert_eq!(
        policy.ingest_mode,
        grpc::IngestMode::Active as i32,
        "the refresh kept a geo block that is gone: {policy:?}"
    );
    assert!(policy.ignore_reasons.is_empty(), "{policy:?}");
    super::ingest_mode_tests::send_and_settle(
        &hub,
        &stream,
        server,
        vec![telemetry_frame(server, 6)],
    )
    .await;
    assert_eq!(hub.latest_telemetry(server).await.map(|t| t.seq), Some(6));
}
