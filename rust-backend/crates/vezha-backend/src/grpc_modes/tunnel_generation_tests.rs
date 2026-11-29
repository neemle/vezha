//! VEZHA-249: a tunnel frame must come from the STREAM that owns the session, not only from the
//! right server.
//!
//! When the flap breaker (VEZHA-175) refuses to evict a stream that a newer registration of the
//! same server id replaced, that older stream stays open and passes every server-id check. Its
//! frames are dropped and counted (`stale_generation_tunnel_frames`) before they reach a hub
//! session ([`AgentHub::deliver_tunnel_data_from`]), before they end one
//! ([`AgentHub::end_session_of_agent`]) and before they are published for a NATS-relayed session
//! ([`AgentHub::route_agent_tunnel_frame`]). The owning stream behaves as it always did.
//!
//! No database, no sleeps: the frames go through `handle_agent_message`, the function the stream
//! loop calls for every frame, with the generation of the stream they came in on.

use super::*;
use crate::alert_pipeline::wait_until;
use crate::nats_stub::NatsStub;

fn frame_of(kind: &str, session: &str, data: &[u8], action: i32) -> grpc::AgentToServer {
    let payload = if kind == "vnc" {
        grpc::agent_to_server::Payload::VncData(grpc::VncData {
            session_id: session.to_string(),
            data: data.to_vec(),
            action,
        })
    } else {
        grpc::agent_to_server::Payload::TerminalData(grpc::TerminalData {
            session_id: session.to_string(),
            data: data.to_vec(),
            action,
            ..Default::default()
        })
    };
    grpc::AgentToServer {
        payload: Some(payload),
    }
}

const DATA: i32 = 1;
const EXITED: i32 = 4; // TerminalAction::Exited; also VncAction::Stopped

/// One server with two live streams: the OLD one (a refused duplicate, still open) and the NEW
/// one that owns the server. The breaker allows no eviction, so the old stream is not cancelled.
struct Duplicate {
    hub: Arc<AgentHub>,
    server: Uuid,
    old: StreamGeneration,
    new: StreamGeneration,
    // keeps the channels of both streams open
    _streams: [AgentRx; 2],
}

type AgentRx = mpsc::Receiver<Result<grpc::ServerToAgent, Status>>;

async fn duplicate() -> Duplicate {
    let hub = AgentHub::new_with_flap_limit(0);
    let server = Uuid::new_v4();
    let (old_tx, old_rx) = mpsc::channel(64);
    let (new_tx, new_rx) = mpsc::channel(64);
    let old = hub.register(server, old_tx).await;
    let new = hub.register(server, new_tx).await;
    assert!(new.generation > old.generation);
    assert!(
        !old.cancel.is_cancelled(),
        "the breaker refused the eviction: the old stream stays open"
    );
    Duplicate {
        hub,
        server,
        old: old.generation,
        new: new.generation,
        _streams: [old_rx, new_rx],
    }
}

impl Duplicate {
    async fn frame(
        &self,
        generation: StreamGeneration,
        kind: &str,
        session: &str,
        data: &[u8],
        action: i32,
        nats: &Option<async_nats::Client>,
    ) {
        handle_agent_message(
            &self.hub,
            self.server,
            generation,
            frame_of(kind, session, data, action),
            &crate::redis_stub::disabled_cache(),
            nats,
        )
        .await;
    }
}

#[tokio::test]
async fn a_refused_duplicate_stream_cannot_feed_a_session_it_was_not_given() {
    for kind in ["terminal", "vnc"] {
        let rig = duplicate().await;
        let (tunnel_tx, mut tunnel_rx) = mpsc::channel(16);
        let _guard = rig
            .hub
            .register_tunnel_guarded(rig.server, "s".to_string(), tunnel_tx)
            .await;

        // the duplicate names the owner's session: same server id, other stream
        for _ in 0..5 {
            rig.frame(rig.old, kind, "s", b"forged", DATA, &None).await;
        }
        let stats = rig.hub.agent_frame_stats();
        assert_eq!(stats.stale_generation_tunnel_frames, 5, "{kind}: {stats:?}");
        assert_eq!(
            (
                stats.wrong_server_tunnel_frames,
                stats.unrouted_tunnel_frames
            ),
            (0, 0),
            "{kind}: it is the right server and a real session: only the new counter moves"
        );
        assert!(
            tunnel_rx.try_recv().is_err(),
            "{kind}: the session got nothing"
        );

        // the owning stream still works, and moves no counter
        rig.frame(rig.new, kind, "s", b"mine", DATA, &None).await;
        assert_eq!(tunnel_rx.try_recv().expect("the owner's bytes"), b"mine");
        assert!(tunnel_rx.try_recv().is_err());
        assert_eq!(
            rig.hub.agent_frame_stats(),
            stats,
            "{kind}: nothing else counted"
        );
    }
}

#[tokio::test]
async fn a_frame_of_a_replaced_stream_that_names_a_session_of_the_newer_one_is_dropped_and_counted()
{
    // the same through `deliver_tunnel_data_from` directly, the generation as an argument
    let rig = duplicate().await;
    let (tunnel_tx, mut tunnel_rx) = mpsc::channel(16);
    let _guard = rig
        .hub
        .register_tunnel_guarded(rig.server, "s".to_string(), tunnel_tx)
        .await;
    rig.hub
        .deliver_tunnel_data_from("s", b"old".to_vec(), rig.server, rig.old)
        .await;
    assert!(tunnel_rx.try_recv().is_err());
    assert_eq!(
        rig.hub.agent_frame_stats().stale_generation_tunnel_frames,
        1
    );
    // a generation that never existed is as stale as an old one
    rig.hub
        .deliver_tunnel_data_from("s", b"future".to_vec(), rig.server, rig.new + 7)
        .await;
    assert!(tunnel_rx.try_recv().is_err());
    assert_eq!(
        rig.hub.agent_frame_stats().stale_generation_tunnel_frames,
        2
    );
    rig.hub
        .deliver_tunnel_data_from("s", b"new".to_vec(), rig.server, rig.new)
        .await;
    assert_eq!(tunnel_rx.try_recv().expect("the owner"), b"new");
    assert_eq!(
        rig.hub.agent_frame_stats().stale_generation_tunnel_frames,
        2
    );
}

#[tokio::test]
async fn the_end_of_a_session_reported_by_a_refused_duplicate_does_not_end_the_owners_session() {
    for kind in ["terminal", "vnc"] {
        let rig = duplicate().await;
        let (tunnel_tx, mut tunnel_rx) = mpsc::channel(16);
        let _guard = rig
            .hub
            .register_tunnel_guarded(rig.server, "s".to_string(), tunnel_tx)
            .await;

        // `Exited` / `Stopped` with a payload, and the silent kind without one
        rig.frame(rig.old, kind, "s", b"bye", EXITED, &None).await;
        rig.frame(rig.old, kind, "s", b"", EXITED, &None).await;
        assert!(
            rig.hub.tunnel_senders.read().await.contains_key("s"),
            "{kind}: the duplicate did not end the owner's session"
        );
        assert!(tunnel_rx.try_recv().is_err(), "{kind}: nothing was relayed");
        assert!(
            rig.hub.agent_frame_stats().stale_generation_tunnel_frames >= 1,
            "{kind}: counted"
        );

        // the owner can end it
        rig.frame(rig.new, kind, "s", b"bye", EXITED, &None).await;
        assert_eq!(tunnel_rx.try_recv().expect("the last words"), b"bye");
        assert!(
            !rig.hub.tunnel_senders.read().await.contains_key("s"),
            "{kind}: the owner's own end still works"
        );
    }
}

#[tokio::test]
async fn a_nats_session_takes_frames_only_from_the_stream_it_was_started_on() {
    let rig = duplicate().await;
    assert_eq!(
        rig.hub.record_nats_session(rig.server, "n").await,
        NatsSessionRecord::Recorded
    );
    // recorded with the generation of the stream that owns the server now
    let route = |generation| {
        let hub = rig.hub.clone();
        let server = rig.server;
        async move {
            hub.route_agent_tunnel_frame("n", server, generation, "terminal", 4)
                .await
        }
    };
    assert_eq!(route(rig.old).await, TunnelFrameRoute::Refused);
    assert_eq!(route(rig.old).await, TunnelFrameRoute::Refused);
    let stats = rig.hub.agent_frame_stats();
    assert_eq!(stats.stale_generation_tunnel_frames, 2, "{stats:?}");
    let relay = rig.hub.tunnel_relay_stats();
    assert_eq!(
        (
            relay.refused_foreign,
            relay.refused_unknown,
            relay.published
        ),
        (0, 0, 0),
        "a stale frame is neither a foreign one nor an unknown one"
    );
    assert_eq!(route(rig.new).await, TunnelFrameRoute::Publish);
    assert_eq!(
        rig.hub.agent_frame_stats().stale_generation_tunnel_frames,
        2,
        "the owner's frame moved no counter"
    );
    // the session's other server is still told apart (refused_foreign, not the new counter)
    let other = Uuid::new_v4();
    assert_eq!(
        rig.hub
            .route_agent_tunnel_frame("n", other, rig.new, "terminal", 4)
            .await,
        TunnelFrameRoute::Refused
    );
    assert_eq!(rig.hub.tunnel_relay_stats().refused_foreign, 1);
    assert_eq!(
        rig.hub.agent_frame_stats().stale_generation_tunnel_frames,
        2
    );
}

#[tokio::test]
async fn a_refused_duplicate_publishes_nothing_for_a_nats_session_and_the_owner_does() {
    let rig = duplicate().await;
    let stub = NatsStub::start().await;
    let nats = Some(async_nats::connect(stub.url()).await.expect("connect"));
    assert_eq!(
        rig.hub.record_nats_session(rig.server, "n").await,
        NatsSessionRecord::Recorded
    );
    for _ in 0..3 {
        rig.frame(rig.old, "terminal", "n", b"forged", DATA, &nats)
            .await;
    }
    rig.frame(rig.new, "terminal", "n", b"mine", DATA, &nats)
        .await;

    // everything published before the marker has reached the stub
    let client = nats.as_ref().unwrap();
    let marker = format!("vezha.marker.{}", Uuid::new_v4());
    client.publish(marker.clone(), "m".into()).await.unwrap();
    client.flush().await.unwrap();
    wait_until("the marker to reach the stub", || {
        stub.published().iter().any(|p| p.subject == marker)
    })
    .await;
    let out = stub.published_on("vezha.tunnel-out.");
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].payload, b"mine");
    assert_eq!(
        rig.hub.agent_frame_stats().stale_generation_tunnel_frames,
        3
    );
    assert_eq!(rig.hub.tunnel_relay_stats().published, 1);
}

#[tokio::test]
async fn the_end_of_a_nats_session_reported_by_a_refused_duplicate_leaves_the_record() {
    let rig = duplicate().await;
    assert_eq!(
        rig.hub.record_nats_session(rig.server, "n").await,
        NatsSessionRecord::Recorded
    );
    rig.frame(rig.old, "terminal", "n", b"", EXITED, &None)
        .await;
    assert_eq!(
        rig.hub.nats_session_count().await,
        1,
        "the duplicate ended nothing"
    );
    rig.frame(rig.new, "terminal", "n", b"", EXITED, &None)
        .await;
    assert_eq!(rig.hub.nats_session_count().await, 0, "the owner ended it");
}

#[tokio::test]
async fn without_a_duplicate_every_frame_of_the_owning_stream_works_as_before() {
    // one stream per server, generations that are not 1: the common case moves no counter
    let hub = AgentHub::new();
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    let (tx_a, _rx_a) = mpsc::channel(8);
    let (tx_b, _rx_b) = mpsc::channel(8);
    let _ra = hub.register(a, tx_a).await;
    let rb = hub.register(b, tx_b).await;
    let (tunnel_tx, mut tunnel_rx) = mpsc::channel(16);
    let _guard = hub
        .register_tunnel_guarded(b, "s".to_string(), tunnel_tx)
        .await;
    handle_agent_message(
        &hub,
        b,
        rb.generation,
        frame_of("terminal", "s", b"x", DATA),
        &crate::redis_stub::disabled_cache(),
        &None,
    )
    .await;
    assert_eq!(tunnel_rx.try_recv().expect("delivered"), b"x");
    assert_eq!(hub.agent_frame_stats().stale_generation_tunnel_frames, 0);
}

// --- VEZHA-249 QA -------------------------------------------------------------------------
//
// The dev tests use a hub whose flap breaker refuses every eviction. The cases below are the
// ones an agent that RECONNECTS meets (the default hub, which evicts), and the ones where the
// owner of the server ends: the new stream of a legitimate agent is never locked out of the
// sessions it opens, a late frame of the evicted stream never reaches (or ends) a session of the
// same id that the new stream opened, and nothing of the owner's is left behind when it ends.

#[tokio::test]
async fn a_reconnected_agents_new_stream_feeds_its_sessions_and_the_evicted_stream_cannot() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (old_tx, _old_rx) = mpsc::channel(64);
    let (new_tx, _new_rx) = mpsc::channel(64);
    let old = hub.register(server, old_tx).await;

    // a session on the first stream, then the agent reconnects: the hub closes it with the eviction
    let (first_tx, mut first_rx) = mpsc::channel(16);
    let _first = hub
        .register_tunnel_guarded(server, "s".to_string(), first_tx)
        .await;
    let new = hub.register(server, new_tx).await;
    assert!(old.cancel.is_cancelled(), "the default hub evicts");
    assert_eq!(
        hub.tunnel_count().await,
        0,
        "the old stream's session was closed"
    );
    assert!(first_rx.try_recv().is_err());

    // the browser opens the same session id again: it belongs to the NEW stream
    let (tunnel_tx, mut tunnel_rx) = mpsc::channel(16);
    let _guard = hub
        .register_tunnel_guarded(server, "s".to_string(), tunnel_tx)
        .await;
    let frame = |generation, data: &'static [u8], action| {
        let hub = hub.clone();
        async move {
            handle_agent_message(
                &hub,
                server,
                generation,
                frame_of("terminal", "s", data, action),
                &crate::redis_stub::disabled_cache(),
                &None,
            )
            .await;
        }
    };

    // the evicted stream's frames that were already in flight: dropped and counted, and a
    // report of the end (`Exited`, with and without a payload) does not end the new session
    frame(old.generation, b"late", DATA).await;
    frame(old.generation, b"late-bye", EXITED).await;
    frame(old.generation, b"", EXITED).await;
    assert!(
        tunnel_rx.try_recv().is_err(),
        "nothing of the old stream arrived"
    );
    assert!(hub.tunnel_senders.read().await.contains_key("s"));
    assert_eq!(hub.agent_frame_stats().stale_generation_tunnel_frames, 2);

    // a generation of 0 (never handed out) is as stale as an old one
    hub.deliver_tunnel_data_from("s", b"zero".to_vec(), server, 0)
        .await;
    assert!(tunnel_rx.try_recv().is_err());
    assert_eq!(hub.agent_frame_stats().stale_generation_tunnel_frames, 3);

    // the new stream is not locked out: bytes arrive, and it can end its own session
    frame(new.generation, b"hello", DATA).await;
    assert_eq!(
        tunnel_rx.try_recv().expect("the new stream's bytes"),
        b"hello"
    );
    frame(new.generation, b"bye", EXITED).await;
    assert_eq!(tunnel_rx.try_recv().expect("the last words"), b"bye");
    assert!(!hub.tunnel_senders.read().await.contains_key("s"));
    assert_eq!(
        hub.agent_frame_stats().stale_generation_tunnel_frames,
        3,
        "the owner's frames moved nothing"
    );
}

#[tokio::test]
async fn when_the_owner_ends_nothing_of_it_is_left_and_a_stream_that_comes_later_is_not_locked_out()
{
    let rig = duplicate().await;
    let (tunnel_tx, mut tunnel_rx) = mpsc::channel(16);
    let _guard = rig
        .hub
        .register_tunnel_guarded(rig.server, "s".to_string(), tunnel_tx)
        .await;
    assert_eq!(
        rig.hub.record_nats_session(rig.server, "n").await,
        NatsSessionRecord::Recorded
    );

    // the owner's stream ends: its sessions (hub-local and NATS) are swept, none is leaked
    assert!(rig.hub.deregister_if_current(rig.server, rig.new).await);
    assert_eq!(rig.hub.tunnel_count().await, 0);
    assert_eq!(rig.hub.nats_session_count().await, 0);
    assert!(
        tunnel_rx.recv().await.is_none(),
        "the session's channel closed"
    );

    // the duplicate's frames now name nothing: unrouted, not "stale" (there is no owner to
    // compare with), and they end and feed nothing
    rig.frame(rig.old, "terminal", "s", b"x", DATA, &None).await;
    rig.frame(rig.old, "terminal", "s", b"", EXITED, &None)
        .await;
    let stats = rig.hub.agent_frame_stats();
    assert_eq!(stats.stale_generation_tunnel_frames, 0, "{stats:?}");
    assert!(stats.unrouted_tunnel_frames >= 1, "{stats:?}");

    // the agent reconnects (a third stream): it opens sessions and feeds them; the duplicate
    // that is still named by its generation stays out
    let (third_tx, _third_rx) = mpsc::channel(64);
    let third = rig.hub.register(rig.server, third_tx).await;
    assert!(third.generation > rig.new);
    let (tunnel_tx, mut tunnel_rx) = mpsc::channel(16);
    let _again = rig
        .hub
        .register_tunnel_guarded(rig.server, "s".to_string(), tunnel_tx)
        .await;
    assert_eq!(
        rig.hub.record_nats_session(rig.server, "n").await,
        NatsSessionRecord::Recorded
    );
    rig.frame(rig.old, "terminal", "s", b"forged", DATA, &None)
        .await;
    rig.frame(rig.new, "terminal", "s", b"dead stream", DATA, &None)
        .await;
    assert!(tunnel_rx.try_recv().is_err());
    assert_eq!(
        rig.hub.agent_frame_stats().stale_generation_tunnel_frames,
        2
    );
    rig.frame(third.generation, "terminal", "s", b"mine", DATA, &None)
        .await;
    assert_eq!(tunnel_rx.try_recv().expect("the new stream"), b"mine");
    assert_eq!(
        rig.hub
            .route_agent_tunnel_frame("n", rig.server, third.generation, "terminal", 4)
            .await,
        TunnelFrameRoute::Publish
    );
    assert_eq!(
        rig.hub
            .route_agent_tunnel_frame("n", rig.server, rig.old, "terminal", 4)
            .await,
        TunnelFrameRoute::Refused
    );
}

#[tokio::test]
async fn the_generation_check_does_not_blur_the_wrong_server_check() {
    // generations are handed out across all servers: a frame of the right generation number
    // but of another server's session is still a wrong-server frame, and one of the right
    // server with another generation a stale one; each moves its own counter only
    let hub = AgentHub::new();
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    let (tx_a, _rx_a) = mpsc::channel(8);
    let (tx_b, _rx_b) = mpsc::channel(8);
    let ra = hub.register(a, tx_a).await;
    let rb = hub.register(b, tx_b).await;
    let (tunnel_tx, mut tunnel_rx) = mpsc::channel(16);
    let _guard = hub
        .register_tunnel_guarded(a, "s".to_string(), tunnel_tx)
        .await;
    hub.deliver_tunnel_data_from("s", b"x".to_vec(), b, rb.generation)
        .await;
    let stats = hub.agent_frame_stats();
    assert_eq!(
        (
            stats.wrong_server_tunnel_frames,
            stats.stale_generation_tunnel_frames
        ),
        (1, 0)
    );
    hub.deliver_tunnel_data_from("s", b"x".to_vec(), a, rb.generation)
        .await;
    let stats = hub.agent_frame_stats();
    assert_eq!(
        (
            stats.wrong_server_tunnel_frames,
            stats.stale_generation_tunnel_frames
        ),
        (1, 1)
    );
    assert!(tunnel_rx.try_recv().is_err());
    hub.deliver_tunnel_data_from("s", b"ok".to_vec(), a, ra.generation)
        .await;
    assert_eq!(tunnel_rx.try_recv().expect("owner"), b"ok");
}
