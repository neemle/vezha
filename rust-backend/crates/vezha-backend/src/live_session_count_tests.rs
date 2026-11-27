//! The live browser sessions the dashboard counts (VEZHA-149). `activeTerminalSessions` and
//! `activeVncSessions` are derived from the hub's tunnel registry, one entry per session
//! ([`AgentHub::live_session_counts`]), plus the sessions relayed over NATS whose browser socket is
//! on this node ([`AgentHub::track_remote_session`]).
//!
//! Before, `activeVncSessions` was the constant 0 and `activeTerminalSessions` paired a
//! `TerminalClose` audit row with EVERY earlier `TerminalOpen` row of the same user and server, so
//! closing one of two concurrent terminals made both stop counting. These tests drive the hub
//! directly (no database, no sockets), so they run in every `cargo test`; the same scenario through
//! the real dashboard WebSocket is `the_dashboard_counts_live_sessions_from_the_tunnel_registry`
//! in `http_characterization_streaming_tests.rs`.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{Barrier, mpsc};
use uuid::Uuid;

use crate::grpc_modes::{AgentHub, LiveSessionCounts, TunnelGuard, TunnelKind};

/// The stop commands of the three tunnel kinds (`CommandType`): terminal, VNC, docker exec.
const TERMINAL: Option<i32> = Some(9);
const VNC: Option<i32> = Some(4);
const EXEC: Option<i32> = Some(17);

/// The bound that turns a deadlock of the storm into a failure.
const TIMEOUT: Duration = Duration::from_secs(60);

async fn bounded<F: Future<Output = ()>>(test: &str, body: F) {
    if tokio::time::timeout(TIMEOUT, body).await.is_err() {
        panic!("{test}: not finished after {TIMEOUT:?}: the hub is deadlocked or starved");
    }
}

fn counts(terminals: i64, vnc: i64, docker_exec: i64) -> LiveSessionCounts {
    LiveSessionCounts {
        terminals,
        vnc,
        docker_exec,
    }
}

/// A server with a registered agent stream (a tunnel is recorded only on a registered stream).
async fn online_server(hub: &AgentHub) -> Uuid {
    let server = Uuid::new_v4();
    let (tx, rx) = mpsc::channel(16);
    hub.register(server, tx).await;
    // the stream's channel stays open for the whole test
    std::mem::forget(rx);
    server
}

async fn open(hub: &AgentHub, server: Uuid, stop_cmd: Option<i32>) -> TunnelGuard {
    hub.register_tunnel_with_stop(
        server,
        Uuid::new_v4().to_string(),
        mpsc::channel(4).0,
        stop_cmd,
    )
    .await
}

/// The counts once every removal that a contended guard drop handed to a task
/// (`TunnelGuard::drop` falls back to a spawned removal when the registry is locked) has run:
/// waits (bounded) until they are `want`, then returns what it read.
async fn quiesced(hub: &AgentHub, want: LiveSessionCounts) -> LiveSessionCounts {
    let mut seen = hub.live_session_counts().await;
    for _ in 0..10_000 {
        if seen == want {
            break;
        }
        tokio::task::yield_now().await;
        seen = hub.live_session_counts().await;
    }
    assert_eq!(seen, want, "the counts did not settle");
    seen
}

#[tokio::test]
async fn two_terminals_of_one_server_close_one_and_the_count_goes_two_one_zero() {
    let hub = AgentHub::new();
    let server = online_server(&hub).await;
    assert_eq!(hub.live_session_counts().await, counts(0, 0, 0));
    let first = open(&hub, server, TERMINAL).await;
    let second = open(&hub, server, TERMINAL).await;
    assert_eq!(hub.live_session_counts().await, counts(2, 0, 0));
    // closing ONE takes ONE off (the audit-row SQL took both)
    drop(second);
    assert_eq!(hub.live_session_counts().await, counts(1, 0, 0));
    drop(first);
    assert_eq!(hub.live_session_counts().await, counts(0, 0, 0));
}

#[tokio::test]
async fn a_vnc_session_is_counted_while_it_is_open_and_not_as_a_terminal() {
    let hub = AgentHub::new();
    let server = online_server(&hub).await;
    let vnc = open(&hub, server, VNC).await;
    assert_eq!(hub.live_session_counts().await, counts(0, 1, 0));
    // a terminal next to it, and a second VNC session
    let terminal = open(&hub, server, TERMINAL).await;
    let vnc2 = open(&hub, server, VNC).await;
    assert_eq!(hub.live_session_counts().await, counts(1, 2, 0));
    drop(vnc);
    assert_eq!(hub.live_session_counts().await, counts(1, 1, 0));
    drop(vnc2);
    assert_eq!(hub.live_session_counts().await, counts(1, 0, 0));
    drop(terminal);
    assert_eq!(hub.live_session_counts().await, counts(0, 0, 0));
}

#[tokio::test]
async fn docker_exec_and_unclassified_tunnels_are_in_the_registry_but_in_neither_dashboard_field() {
    let hub = AgentHub::new();
    let server = online_server(&hub).await;
    let _exec = open(&hub, server, EXEC).await;
    let _none = open(&hub, server, None).await;
    let _other = open(&hub, server, Some(12345)).await;
    assert_eq!(hub.tunnel_count().await, 3);
    assert_eq!(hub.live_session_counts().await, counts(0, 0, 1));
}

#[tokio::test]
async fn the_counts_are_per_server_and_the_total_is_their_sum() {
    let hub = AgentHub::new();
    let (a, b) = (online_server(&hub).await, online_server(&hub).await);
    let _a1 = open(&hub, a, TERMINAL).await;
    let _a2 = open(&hub, a, TERMINAL).await;
    let a_vnc = open(&hub, a, VNC).await;
    let _b1 = open(&hub, b, TERMINAL).await;
    assert_eq!(hub.live_session_counts_of(a).await, counts(2, 1, 0));
    assert_eq!(hub.live_session_counts_of(b).await, counts(1, 0, 0));
    assert_eq!(
        hub.live_session_counts_of(Uuid::new_v4()).await,
        counts(0, 0, 0)
    );
    assert_eq!(hub.live_session_counts().await, counts(3, 1, 0));
    drop(a_vnc);
    assert_eq!(hub.live_session_counts_of(a).await, counts(2, 0, 0));
    assert_eq!(hub.live_session_counts().await, counts(3, 0, 0));
}

#[tokio::test]
async fn an_ended_stream_takes_its_sessions_off_the_count_and_a_late_guard_drop_changes_nothing() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (tx, _rx) = mpsc::channel(16);
    let generation = hub.register(server, tx).await.generation;
    let other = online_server(&hub).await;
    let terminal = open(&hub, server, TERMINAL).await;
    let terminal2 = open(&hub, server, TERMINAL).await;
    let vnc = open(&hub, server, VNC).await;
    let _elsewhere = open(&hub, other, VNC).await;
    assert_eq!(hub.live_session_counts().await, counts(2, 2, 0));
    // the stream ends with the three tunnels open
    hub.deregister_if_current(server, generation).await;
    assert_eq!(hub.live_session_counts_of(server).await, counts(0, 0, 0));
    // the other server's session is not touched
    assert_eq!(hub.live_session_counts().await, counts(0, 1, 0));
    // the relay loops end afterwards and drop their guards: nothing is subtracted twice
    drop(terminal);
    drop(vnc);
    drop(terminal2);
    assert_eq!(hub.live_session_counts().await, counts(0, 1, 0));
}

#[tokio::test]
async fn a_replaced_stream_takes_its_sessions_off_the_count_and_the_new_streams_are_counted() {
    let hub = AgentHub::new_with_flap_limit(usize::MAX);
    let server = Uuid::new_v4();
    let (tx, _old_rx) = mpsc::channel(16);
    hub.register(server, tx).await;
    let terminal = open(&hub, server, TERMINAL).await;
    let vnc = open(&hub, server, VNC).await;
    assert_eq!(hub.live_session_counts().await, counts(1, 1, 0));
    // the agent reconnects: the new registration closes the tunnels of the stream it replaces
    let (tx, _new_rx) = mpsc::channel(16);
    hub.register(server, tx).await;
    assert_eq!(hub.live_session_counts().await, counts(0, 0, 0));
    // a session opened on the new stream is counted, and the old guards' drops do not take it off
    let fresh = open(&hub, server, TERMINAL).await;
    drop(terminal);
    drop(vnc);
    assert_eq!(hub.live_session_counts().await, counts(1, 0, 0));
    drop(fresh);
    assert_eq!(hub.live_session_counts().await, counts(0, 0, 0));
}

#[tokio::test]
async fn a_tunnel_opened_while_no_stream_is_registered_is_not_counted() {
    let hub = AgentHub::new();
    let guard = open(&hub, Uuid::new_v4(), TERMINAL).await;
    assert!(guard.agent_stream_ended());
    assert_eq!(hub.live_session_counts().await, counts(0, 0, 0));
}

/// Every order of closing four sessions (3 terminals and a VNC) leaves, after each close, exactly
/// the sessions that are still open: never a count that dropped by more than one, never below 0.
#[tokio::test]
async fn closing_four_sessions_in_every_order_counts_the_open_ones_each_time() {
    fn permutations(items: &mut Vec<usize>, from: usize, out: &mut Vec<Vec<usize>>) {
        if from == items.len() {
            out.push(items.clone());
            return;
        }
        for i in from..items.len() {
            items.swap(from, i);
            permutations(items, from + 1, out);
            items.swap(from, i);
        }
    }
    let kinds = [TERMINAL, TERMINAL, TERMINAL, VNC];
    let mut orders = Vec::new();
    permutations(&mut vec![0, 1, 2, 3], 0, &mut orders);
    assert_eq!(orders.len(), 24);
    let hub = AgentHub::new();
    let server = online_server(&hub).await;
    for order in orders {
        let mut guards: Vec<Option<TunnelGuard>> = Vec::new();
        for kind in kinds {
            guards.push(Some(open(&hub, server, kind).await));
        }
        assert_eq!(hub.live_session_counts().await, counts(3, 1, 0));
        let (mut terminals, mut vnc) = (3, 1);
        for index in order {
            drop(guards[index].take());
            if kinds[index] == VNC {
                vnc -= 1;
            } else {
                terminals -= 1;
            }
            let seen = hub.live_session_counts().await;
            assert_eq!(seen, counts(terminals, vnc, 0), "closing order {index}");
            assert!(seen.terminals >= 0 && seen.vnc >= 0);
        }
        assert_eq!(hub.live_session_counts().await, counts(0, 0, 0));
        assert_eq!(hub.tunnel_count().await, 0);
    }
}

/// Many tasks open and close sessions of three kinds on three servers at once. While they churn no
/// count exceeds what the tasks can hold; at the two points where every task stands still (all
/// open, then half closed) the counts equal the registry exactly; at the end both are 0.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_storm_of_opens_and_closes_leaves_the_counts_equal_to_the_registry() {
    bounded(
        "a_storm_of_opens_and_closes_leaves_the_counts_equal_to_the_registry",
        async {
            const TASKS: usize = 12;
            const ROUNDS: usize = 60;
            let hub = AgentHub::new();
            let servers = [
                online_server(&hub).await,
                online_server(&hub).await,
                online_server(&hub).await,
            ];
            let barrier = Arc::new(Barrier::new(TASKS + 1));
            let mut tasks = Vec::new();
            for task in 0..TASKS {
                let hub = hub.clone();
                let barrier = barrier.clone();
                let server = servers[task % servers.len()];
                tasks.push(tokio::spawn(async move {
                    // churn: open a terminal, a VNC and an exec, close them in a varying order
                    for round in 0..ROUNDS {
                        let t = open(&hub, server, TERMINAL).await;
                        let v = open(&hub, server, VNC).await;
                        let e = open(&hub, server, EXEC).await;
                        tokio::task::yield_now().await;
                        match round % 3 {
                            0 => drop((t, v, e)),
                            1 => drop((e, v, t)),
                            _ => drop((v, t, e)),
                        }
                    }
                    // every task holds 2 terminals, 1 VNC, 1 exec
                    let held = vec![
                        open(&hub, server, TERMINAL).await,
                        open(&hub, server, TERMINAL).await,
                        open(&hub, server, VNC).await,
                        open(&hub, server, EXEC).await,
                    ];
                    barrier.wait().await; // all open
                    barrier.wait().await; // checked
                    let mut held = held.into_iter();
                    drop(held.next()); // one terminal closes
                    barrier.wait().await; // half closed
                    barrier.wait().await; // checked
                    drop(held);
                }));
            }
            // a sampler that runs through the churn: a count is never above what can be held
            let sampler = {
                let hub = hub.clone();
                tokio::spawn(async move {
                    for _ in 0..200 {
                        let seen = hub.live_session_counts().await;
                        let most = TASKS as i64 * 3;
                        assert!(
                            (0..=most).contains(&seen.terminals)
                                && (0..=most).contains(&seen.vnc)
                                && (0..=most).contains(&seen.docker_exec),
                            "{seen:?}"
                        );
                        tokio::task::yield_now().await;
                    }
                })
            };
            let t = TASKS as i64;
            barrier.wait().await;
            let all_open = quiesced(&hub, counts(2 * t, t, t)).await;
            assert_eq!(
                (all_open.terminals + all_open.vnc + all_open.docker_exec) as usize,
                hub.tunnel_count().await,
                "the counts are not the registry"
            );
            barrier.wait().await;
            barrier.wait().await;
            let half = quiesced(&hub, counts(t, t, t)).await;
            assert_eq!(
                (half.terminals + half.vnc + half.docker_exec) as usize,
                hub.tunnel_count().await
            );
            barrier.wait().await;
            for task in tasks {
                task.await.expect("task");
            }
            sampler.await.expect("sampler");
            quiesced(&hub, counts(0, 0, 0)).await;
            assert_eq!(hub.tunnel_count().await, 0, "tunnels leaked in the hub");
        },
    )
    .await;
}

#[tokio::test]
async fn a_session_relayed_over_nats_is_counted_until_its_guard_is_dropped() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let local = online_server(&hub).await;
    let _local = open(&hub, local, TERMINAL).await;
    let first = hub.track_remote_session(server, TunnelKind::Terminal);
    let second = hub.track_remote_session(server, TunnelKind::Terminal);
    let vnc = hub.track_remote_session(server, TunnelKind::from_nats_stop_kind("stop-vnc"));
    let exec =
        hub.track_remote_session(server, TunnelKind::from_nats_stop_kind("stop-docker-exec"));
    assert_eq!(hub.live_session_counts().await, counts(3, 1, 1));
    assert_eq!(hub.live_session_counts_of(server).await, counts(2, 1, 1));
    drop(second);
    assert_eq!(hub.live_session_counts().await, counts(2, 1, 1));
    drop(vnc);
    drop(exec);
    assert_eq!(hub.live_session_counts_of(server).await, counts(1, 0, 0));
    drop(first);
    assert_eq!(hub.live_session_counts().await, counts(1, 0, 0));
    // the relayed sessions are not tunnels of the registry
    assert_eq!(hub.tunnel_count().await, 1);
}

#[tokio::test]
async fn a_relayed_session_whose_task_panics_or_is_dropped_is_not_counted_any_more() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let panicking = {
        let hub = hub.clone();
        tokio::spawn(async move {
            let _guard = hub.track_remote_session(server, TunnelKind::Terminal);
            panic!("a relay loop that panics");
        })
    };
    assert!(panicking.await.is_err());
    assert_eq!(hub.live_session_counts().await, counts(0, 0, 0));
    // the watchdog drops the whole future of a session that must end
    let parked = {
        let hub = hub.clone();
        tokio::spawn(async move {
            let _guard = hub.track_remote_session(server, TunnelKind::Vnc);
            std::future::pending::<()>().await;
        })
    };
    for _ in 0..10_000 {
        if hub.live_session_counts().await.vnc == 1 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(hub.live_session_counts().await, counts(0, 1, 0));
    parked.abort();
    let _ = parked.await;
    assert_eq!(hub.live_session_counts().await, counts(0, 0, 0));
}

/// The kind is read from the stop command the three call sites register with, and from the NATS
/// `stop-*` kind; an unknown one is counted nowhere.
#[test]
fn the_kind_of_a_session_is_the_kind_of_its_stop_command() {
    assert_eq!(TunnelKind::from_stop_cmd(TERMINAL), TunnelKind::Terminal);
    assert_eq!(TunnelKind::from_stop_cmd(VNC), TunnelKind::Vnc);
    assert_eq!(TunnelKind::from_stop_cmd(EXEC), TunnelKind::DockerExec);
    assert_eq!(TunnelKind::from_stop_cmd(None), TunnelKind::Other);
    assert_eq!(TunnelKind::from_stop_cmd(Some(8)), TunnelKind::Other);
    assert_eq!(TunnelKind::from_stop_cmd(Some(3)), TunnelKind::Other);
    for (stop, kind) in [
        ("stop-terminal", TunnelKind::Terminal),
        ("stop-vnc", TunnelKind::Vnc),
        ("stop-docker-exec", TunnelKind::DockerExec),
        ("start-vnc", TunnelKind::Other),
    ] {
        assert_eq!(TunnelKind::from_nats_stop_kind(stop), kind, "{stop}");
    }
}

/// Where the dashboard takes its numbers is a few lines in a 21 000-line file and the payload keeps
/// its shape whatever the source, so the source is pinned: the snapshot builder reads the hub, no
/// field is a constant any more, and both NATS relays record their session.
#[test]
fn the_dashboard_reads_the_registry_and_both_nats_relays_record_their_session() {
    let main = crate::source_corpus::MAIN;
    assert_eq!(
        main.matches("state.agent_hub.live_session_counts().await")
            .count(),
        1,
        "the database snapshot reads the live sessions from the hub (VEZHA-33 D3: the in-memory snapshot is gone)"
    );
    assert!(main.contains("active_terminal_sessions: live.terminals,"));
    assert!(main.contains("active_vnc_sessions: live.vnc,"));
    let builder = &main[main
        .find("async fn build_admin_dashboard_snapshot(")
        .expect("the snapshot builder")..];
    let builder = &builder[..builder
        .find("async fn query_count(")
        .expect("the end of the builders")];
    assert!(
        !builder.contains("audit_log") && !builder.contains("TerminalOpen"),
        "the snapshot counts audit rows again"
    );
    assert!(
        !builder.contains("active_vnc_sessions: 0"),
        "activeVncSessions is a constant again"
    );
    assert_eq!(
        main.matches(".track_remote_session(").count(),
        2,
        "a NATS relay (terminal, or VNC and exec) does not record its session"
    );
}

/// A row of the platform-admin server list for `server`, both flags off.
pub(crate) fn admin_row(server: Uuid) -> crate::AdminServerRow {
    crate::AdminServerRow {
        id: server.to_string(),
        name: "web-01".to_string(),
        alias: None,
        hostname: None,
        os: None,
        cluster_id: Uuid::nil().to_string(),
        cluster_name: "c".to_string(),
        owner_id: Uuid::nil().to_string(),
        owner_email: "o@example.test".to_string(),
        platform_paused: false,
        ip_stick_mode: true,
        ingest_mode: "Active".to_string(),
        active_license_level: None,
        active_license_id: None,
        license_days_remaining: None,
        active_ssh_session: false,
        active_vnc_session: false,
        pinned_ip: None,
        ip_mismatch_ignored: false,
        created_at: "2025-01-01T00:00:00+00:00".to_string(),
    }
}

/// VEZHA-93: the platform-admin server list's `activeSshSession` / `activeVncSession` (constants
/// `false` before) come from the hub's live sessions of each server: a terminal is SSH only, a
/// VNC session VNC only, a docker-exec tunnel neither, a session relayed over NATS counts like a
/// local one, and a closed session takes its flag off.
#[tokio::test]
async fn the_server_list_flags_follow_the_live_sessions_of_each_server() {
    let hub = AgentHub::new();
    let (terminal_server, vnc_server, exec_server, quiet_server) = (
        online_server(&hub).await,
        online_server(&hub).await,
        online_server(&hub).await,
        online_server(&hub).await,
    );
    let flags = |rows: &[crate::AdminServerRow]| -> Vec<(bool, bool)> {
        rows.iter()
            .map(|row| (row.active_ssh_session, row.active_vnc_session))
            .collect()
    };
    let mut rows: Vec<_> = [terminal_server, vnc_server, exec_server, quiet_server]
        .into_iter()
        .map(admin_row)
        .collect();
    crate::mark_live_sessions(&hub, &mut rows).await;
    assert_eq!(flags(&rows), vec![(false, false); 4], "nothing is open");

    let terminal = open(&hub, terminal_server, TERMINAL).await;
    let vnc = open(&hub, vnc_server, VNC).await;
    let _exec = open(&hub, exec_server, EXEC).await;
    crate::mark_live_sessions(&hub, &mut rows).await;
    assert_eq!(
        flags(&rows),
        vec![(true, false), (false, true), (false, false), (false, false)]
    );

    // a session whose browser socket is here and whose agent stream is on another node
    let relayed = hub.track_remote_session(quiet_server, TunnelKind::Terminal);
    crate::mark_live_sessions(&hub, &mut rows).await;
    assert!(rows[3].active_ssh_session, "a relayed session counts");

    drop((terminal, vnc, relayed));
    crate::mark_live_sessions(&hub, &mut rows).await;
    assert_eq!(
        flags(&rows),
        vec![(false, false); 4],
        "closed sessions take their flags off (the flags are recomputed, never kept)"
    );
}
