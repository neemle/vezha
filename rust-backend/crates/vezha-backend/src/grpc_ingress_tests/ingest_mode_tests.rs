//! VEZHA-160: the hub ENFORCES the ingest mode it tells an agent. Through the real ingress, a fake
//! agent, the hub, NATS (a stub), the real alert evaluator and the metrics database
//! (`telemetry_world`):
//!
//! * a stream that is not Active (told so at the hello, or at a policy refresh) has its telemetry
//!   neither stored in the hub nor published to NATS nor written to the metrics database, and
//!   every dropped sample moves `vezha_telemetry_ingest_mode_dropped_total{reason}`;
//! * heartbeats, events and command results of that stream still pass;
//! * the same stream is stored and published again at the first refresh that says Active (no
//!   reconnect), and is dropped again when the policy turns back, each with its own reason;
//! * an Active stream is unchanged and moves no counter.
//!
//! The refresh is driven by the paused clock's jump (`jump_clock`), as `handshake_policy_refresh`
//! does. Which frames were handled is known from a heartbeat sent after them: one task reads a
//! stream's frames in order, so once the heartbeat is counted the frames before it are done.

use super::*;
use crate::metrics::IngestDropReason;

const SERIES: &str = "vezha_telemetry_ingest_mode_dropped_total{";

pub(super) fn heartbeat_frame(server: Uuid, seq: u64) -> grpc::AgentToServer {
    grpc::AgentToServer {
        payload: Some(grpc::agent_to_server::Payload::Heartbeat(
            grpc::HeartbeatEvent {
                server_id: server.to_string(),
                seq,
                ..Default::default()
            },
        )),
    }
}

/// Waits until the hub has counted more than `above` heartbeats.
pub(super) async fn wait_heartbeats(hub: &Hub, above: u64) {
    within("the heartbeat to be read", STEP, async {
        while hub.agent_frame_stats().heartbeats <= above {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}

/// Sends `frames` then a heartbeat on `stream` and waits for the heartbeat: the frames are done.
pub(super) async fn send_and_settle(
    hub: &Hub,
    stream: &OpenStream,
    server: Uuid,
    frames: Vec<grpc::AgentToServer>,
) {
    let before = hub.agent_frame_stats().heartbeats;
    for frame in frames {
        stream.send(frame).await;
    }
    stream.send(heartbeat_frame(server, before + 1)).await;
    wait_heartbeats(hub, before).await;
}

/// The next PolicyUpdate the stream is sent (a ConfigUpdate before it is skipped).
async fn next_policy_update(stream: &mut OpenStream) -> grpc::PolicyUpdate {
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

fn dropped(hub: &Hub, reason: IngestDropReason) -> u64 {
    hub.ingest_mode_drops().get(reason)
}

fn all_dropped(hub: &Hub) -> u64 {
    [
        IngestDropReason::LicenseExpired,
        IngestDropReason::PlatformPaused,
        IngestDropReason::GeoBlocked,
        IngestDropReason::IgnoreMode,
    ]
    .into_iter()
    .map(|r| dropped(hub, r))
    .sum()
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_ignore_mode_stream_stores_and_publishes_nothing_and_counts_the_drops() {
    let t = telemetry_world().await;
    let hub = t.world.app.state.agent_hub.clone();
    let server = t.world.id("s_ignore");
    let mut stream = t
        .ingress
        .open_stream(Some(hello_message(default_hello(server))), &[])
        .await
        .expect("open");
    let welcome = stream.welcome().await;
    assert_eq!(welcome.admission, grpc::AdmissionStatus::Admitted as i32);
    assert_eq!(welcome.ingest_mode, grpc::IngestMode::Ignore as i32);
    wait_online(&hub, server).await;

    // three samples (an agent that ignores its policy), then a heartbeat after them
    send_and_settle(
        &hub,
        &stream,
        server,
        (1..=3).map(|seq| telemetry_frame(server, seq)).collect(),
    )
    .await;

    assert!(
        hub.latest_telemetry(server).await.is_none(),
        "nothing is stored in the hub"
    );
    assert!(t.accepted().is_empty(), "nothing is published to NATS");
    assert!(
        t.rows_of(server).await.is_empty(),
        "nothing reaches the metrics database"
    );
    assert_eq!(dropped(&hub, IngestDropReason::IgnoreMode), 3);
    assert_eq!(all_dropped(&hub), 3, "and under no other reason");
    // the same counter is in the scrape registry of the process
    let scrape = t.world.app.state.metrics.encode();
    assert!(
        scrape.contains("vezha_telemetry_ingest_mode_dropped_total{reason=\"ignore_mode\"} 3"),
        "{scrape}"
    );

    // heartbeats, events and command results still pass on the stream
    let counts = hub.agent_frame_stats();
    assert_eq!(counts.heartbeats, 1, "the heartbeat was read");
    stream
        .send(grpc::AgentToServer {
            payload: Some(grpc::agent_to_server::Payload::UserSessionEvent(
                Default::default(),
            )),
        })
        .await;
    within("the event to be read", STEP, async {
        while hub.agent_frame_stats().user_session_events == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(hub.is_online(server).await, "the stream stays open");
    drop(stream);
    wait_offline(&hub, server).await;

    // a command round trip with an agent that answers (a fresh stream: the policy is the same)
    let agent = FakeAgent::connect(&t.ingress, server, AgentScript::Obliging).await;
    wait_online(&hub, server).await;
    let result = answer_hub_command(&hub, server, 10, Default::default())
        .await
        .expect("a result");
    assert!(
        result.success,
        "the command result of an Ignore stream is delivered: {result:?}"
    );
    assert_eq!(agent.received().len(), 1);
    assert!(hub.latest_telemetry(server).await.is_none());
    assert!(t.accepted().is_empty());
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_active_stream_is_stored_and_published_and_moves_no_drop_counter() {
    let t = telemetry_world().await;
    let hub = t.world.app.state.agent_hub.clone();
    let server = t.world.id("s_total");
    let agent = FakeAgent::connect(&t.ingress, server, AgentScript::Obliging).await;
    wait_online(&hub, server).await;
    let mut sample = sample_telemetry(server);
    sample.seq = 1;
    agent.send_telemetry(sample).await;
    wait_sample(&hub, server, 1).await;
    t.wait_accepted(1).await;
    t.wait_rows(server, 3).await;
    assert_eq!(all_dropped(&hub), 0);
    let scrape = t.world.app.state.metrics.encode();
    assert!(
        !scrape.contains(SERIES),
        "no series without a drop: {scrape}"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_stream_is_dropped_while_the_policy_says_ignore_and_stored_again_when_it_says_active() {
    let t = telemetry_world().await;
    let world = &t.world;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_total");
    let mut stream = raw_agent(world, &t.ingress, "s_total").await;

    // Active at the hello: stored and published
    stream.send(telemetry_frame(server, 1)).await;
    wait_sample(&hub, server, 1).await;
    t.wait_accepted(1).await;

    // the server is paused; the next refresh tells the agent, and the hub follows what it told
    world
        .exec(&format!(
            "UPDATE servers SET platform_paused = TRUE WHERE id = '{server}'"
        ))
        .await;
    jump_clock(Duration::from_secs(35)).await;
    let update = next_policy_update(&mut stream).await;
    assert_eq!(update.ingest_mode, grpc::IngestMode::Ignore as i32);
    assert_eq!(
        update.ignore_reasons,
        [grpc::IgnoreReason::PlatformPaused as i32]
    );
    send_and_settle(
        &hub,
        &stream,
        server,
        vec![telemetry_frame(server, 2), telemetry_frame(server, 3)],
    )
    .await;
    assert_eq!(
        hub.latest_telemetry(server)
            .await
            .expect("the first one")
            .seq,
        1,
        "the two samples of the paused stream were not stored"
    );
    assert_eq!(t.accepted().len(), 1, "and not published");
    assert_eq!(dropped(&hub, IngestDropReason::PlatformPaused), 2);

    // the server is resumed: the SAME stream is stored and published again, no reconnect
    world
        .exec(&format!(
            "UPDATE servers SET platform_paused = FALSE WHERE id = '{server}'"
        ))
        .await;
    jump_clock(Duration::from_secs(30)).await;
    let update = next_policy_update(&mut stream).await;
    assert_eq!(update.ingest_mode, grpc::IngestMode::Active as i32);
    stream.send(telemetry_frame(server, 4)).await;
    wait_sample(&hub, server, 4).await;
    t.wait_accepted(2).await;
    assert!(hub.is_online(server).await);
    assert_eq!(
        dropped(&hub, IngestDropReason::PlatformPaused),
        2,
        "unchanged"
    );

    // the licence ends: dropped again, under the reason of the policy
    world
        .exec(&format!(
            "UPDATE licenses SET end_date = CURRENT_DATE - 1 WHERE id IN (SELECT license_id FROM server_license_assignments WHERE server_id = '{server}')"
        ))
        .await;
    jump_clock(Duration::from_secs(30)).await;
    let update = next_policy_update(&mut stream).await;
    assert_eq!(update.ingest_mode, grpc::IngestMode::Ignore as i32);
    assert_eq!(
        update.ignore_reasons,
        [grpc::IgnoreReason::LicenseExpired as i32]
    );
    send_and_settle(&hub, &stream, server, vec![telemetry_frame(server, 5)]).await;
    assert_eq!(hub.latest_telemetry(server).await.expect("seq 4").seq, 4);
    assert_eq!(t.accepted().len(), 2);
    assert_eq!(dropped(&hub, IngestDropReason::LicenseExpired), 1);
    assert_eq!(all_dropped(&hub), 3);
    let scrape = world.app.state.metrics.encode();
    for line in [
        "vezha_telemetry_ingest_mode_dropped_total{reason=\"platform_paused\"} 2",
        "vezha_telemetry_ingest_mode_dropped_total{reason=\"license_expired\"} 1",
    ] {
        assert!(scrape.contains(line), "{line} in {scrape}");
    }
}

// ---------------------------------------------------------------------------
// VEZHA-160 QA: the flows the policy puts in front of the gate
// ---------------------------------------------------------------------------

/// A server with no licence at all is told Ignore (the licence reason) and its telemetry is
/// dropped; the licence assigned to it later is picked up by the same stream at the next refresh,
/// and the telemetry is stored and published from then on (no reconnect).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_server_with_no_licence_is_dropped_until_a_licence_is_assigned_then_stored() {
    let t = telemetry_world().await;
    let world = &t.world;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_nolic");
    let mut stream = t
        .ingress
        .open_stream(Some(hello_message(default_hello(server))), &[])
        .await
        .expect("open");
    let welcome = stream.welcome().await;
    assert_eq!(welcome.ingest_mode, grpc::IngestMode::Ignore as i32);
    assert_eq!(
        welcome.ignore_reasons,
        [grpc::IgnoreReason::LicenseExpired as i32]
    );
    wait_online(&hub, server).await;
    send_and_settle(&hub, &stream, server, vec![telemetry_frame(server, 1)]).await;
    assert!(hub.latest_telemetry(server).await.is_none());
    assert!(t.accepted().is_empty());
    assert!(t.rows_of(server).await.is_empty());
    assert_eq!(dropped(&hub, IngestDropReason::LicenseExpired), 1);
    assert_eq!(all_dropped(&hub), 1);

    // a licence is assigned today (what a trial or an issued licence is)
    world
        .exec(&format!(
            "WITH l AS (
               INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id)
               SELECT gen_random_uuid(), c.owner_id, 'Total', CURRENT_DATE, 12, CURRENT_DATE + 300, c.owner_id
                 FROM servers s JOIN clusters c ON c.id = s.cluster_id WHERE s.id = '{server}'
               RETURNING id)
             INSERT INTO server_license_assignments (id, server_id, license_id, activates_at)
               SELECT gen_random_uuid(), '{server}', l.id, CURRENT_DATE FROM l"
        ))
        .await;
    jump_clock(Duration::from_secs(35)).await;
    let update = next_policy_update(&mut stream).await;
    assert_eq!(update.ingest_mode, grpc::IngestMode::Active as i32);
    stream.send(telemetry_frame(server, 2)).await;
    wait_sample(&hub, server, 2).await;
    t.wait_accepted(1).await;
    t.wait_rows(server, 3).await;
    assert_eq!(all_dropped(&hub), 1, "unchanged");
    assert!(hub.is_online(server).await, "the same stream, no reconnect");
}

/// The real enrolment flow: JoinWithOtp issues the trial licence in the same statement as the
/// server, so the server's first stream is Active and its first telemetry is stored and
/// published at once (nothing is dropped in a new server's first minutes).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_freshly_joined_server_is_stored_from_its_first_sample() {
    let t = telemetry_world().await;
    let world = &t.world;
    let hub = world.app.state.agent_hub.clone();
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let server = join_fresh_server(world, &client, "222222").await;
    let mut stream = t
        .ingress
        .open_stream(Some(hello_message(default_hello(server))), &[])
        .await
        .expect("open");
    let welcome = stream.welcome().await;
    assert_eq!(welcome.admission, grpc::AdmissionStatus::Admitted as i32);
    assert_eq!(welcome.ingest_mode, grpc::IngestMode::Active as i32);
    wait_online(&hub, server).await;
    stream.send(telemetry_frame(server, 1)).await;
    wait_sample(&hub, server, 1).await;
    t.wait_accepted(1).await;
    t.wait_rows(server, 3).await;
    assert_eq!(all_dropped(&hub), 0);
}

/// A reconnect (a new stream, a new generation) is judged by the mode ITS Welcome told, from the
/// first frame, with no refresh in between: ignored, then Active, then ignored again; and no gate
/// is left behind once the streams are gone.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_reconnect_starts_from_the_mode_of_its_own_welcome() {
    let t = telemetry_world().await;
    let world = &t.world;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_paused");

    let mut first = t
        .ingress
        .open_stream(Some(hello_message(default_hello(server))), &[])
        .await
        .expect("open");
    assert_eq!(
        first.welcome().await.ingest_mode,
        grpc::IngestMode::Ignore as i32
    );
    wait_online(&hub, server).await;
    send_and_settle(&hub, &first, server, vec![telemetry_frame(server, 1)]).await;
    assert!(hub.latest_telemetry(server).await.is_none());
    assert_eq!(dropped(&hub, IngestDropReason::PlatformPaused), 1);
    drop(first);
    wait_offline(&hub, server).await;

    // resumed: the reconnected stream is Active at its hello and stored at once
    world
        .exec(&format!(
            "UPDATE servers SET platform_paused = FALSE WHERE id = '{server}'"
        ))
        .await;
    let mut second = t
        .ingress
        .open_stream(Some(hello_message(default_hello(server))), &[])
        .await
        .expect("open");
    assert_eq!(
        second.welcome().await.ingest_mode,
        grpc::IngestMode::Active as i32
    );
    wait_online(&hub, server).await;
    second.send(telemetry_frame(server, 2)).await;
    wait_sample(&hub, server, 2).await;
    t.wait_accepted(1).await;
    drop(second);
    wait_offline(&hub, server).await;

    // paused again: the third stream is dropped from its first frame, before any refresh
    world
        .exec(&format!(
            "UPDATE servers SET platform_paused = TRUE WHERE id = '{server}'"
        ))
        .await;
    let mut third = t
        .ingress
        .open_stream(Some(hello_message(default_hello(server))), &[])
        .await
        .expect("open");
    assert_eq!(
        third.welcome().await.ingest_mode,
        grpc::IngestMode::Ignore as i32
    );
    wait_online(&hub, server).await;
    send_and_settle(&hub, &third, server, vec![telemetry_frame(server, 3)]).await;
    // (the second stream's sample went with its registration, so any sample is the third's)
    assert!(
        hub.latest_telemetry(server).await.is_none(),
        "the third stream's sample was not stored"
    );
    assert_eq!(t.accepted().len(), 1);
    assert_eq!(dropped(&hub, IngestDropReason::PlatformPaused), 2);
    drop(third);
    wait_offline(&hub, server).await;
    within("the gate of the last stream to be removed", STEP, async {
        while hub.ingest_gates_len() != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}
