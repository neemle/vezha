//! VEZHA-160 QA: the ingest gate of a stream is bound to the stream's GENERATION in the hub. The
//! gate belongs to one stream: a newer stream's mode is never changed, replaced or removed by an
//! older one, and nothing is left behind when the streams end.
//!
//! No database, no sockets, no sleeps: a real hub and the gates of the streams, bound and
//! unbound the way the stream task does (`bind_ingest_gate` after `register_relaying`,
//! `unbind_ingest_gate` after `deregister_relaying`).

use super::*;
use crate::metrics::IngestDropReason;

const ACTIVE: i32 = grpc::IngestMode::Active as i32;
const IGNORE: i32 = grpc::IngestMode::Ignore as i32;
const PAUSED: i32 = grpc::IgnoreReason::PlatformPaused as i32;
const LICENCE: i32 = grpc::IgnoreReason::LicenseExpired as i32;

fn gate(mode: i32, reasons: &[i32]) -> Arc<IngestGate> {
    Arc::new(IngestGate::from_policy(mode, reasons))
}

fn gates_held(hub: &AgentHub) -> usize {
    hub.ingest_gates.lock().unwrap().len()
}

#[tokio::test]
async fn a_stream_with_no_gate_or_one_of_another_generation_reads_as_active() {
    // (the hub tests register streams by hand and bind nothing)
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    assert_eq!(hub.ingest_drop_reason(server, 1), None);
    hub.bind_ingest_gate(server, 1, gate(IGNORE, &[PAUSED]));
    assert_eq!(
        hub.ingest_drop_reason(server, 1),
        Some(IngestDropReason::PlatformPaused)
    );
    assert_eq!(
        hub.ingest_drop_reason(server, 2),
        None,
        "the gate of generation 1 says nothing about generation 2"
    );
    assert_eq!(
        hub.ingest_drop_reason(Uuid::new_v4(), 1),
        None,
        "nor about another server"
    );
}

/// VEZHA-1 TL review (F1): the admin list's `ipMismatchIgnored` is read from the gate of the
/// stream the hub holds: on while that stream is decided Ignore / IP_MISMATCH, cleared by the
/// next policy that is not, gone when the stream's gate is unbound, never taken from a server
/// that has no stream or from another server's stream, and merged into the list rows by
/// `mark_live_sessions` the way the session flags are.
#[tokio::test]
async fn the_hub_tells_which_servers_stream_is_ignored_for_its_address() {
    const MISMATCH: i32 = grpc::IgnoreReason::IpMismatch as i32;
    let hub = AgentHub::new();
    let (server, other) = (Uuid::new_v4(), Uuid::new_v4());
    assert!(!hub.ip_mismatch_ignored_of(server), "no stream, no flag");

    let stream = gate(IGNORE, &[MISMATCH]);
    hub.bind_ingest_gate(server, 1, stream.clone());
    hub.bind_ingest_gate(other, 1, gate(IGNORE, &[PAUSED]));
    assert!(hub.ip_mismatch_ignored_of(server));
    assert!(
        !hub.ip_mismatch_ignored_of(other),
        "another server, ignored for another reason"
    );
    assert!(!hub.ip_mismatch_ignored_of(Uuid::new_v4()));

    // the merge into a list row, the way `list_admin_servers` does it
    let mut rows = vec![crate::live_session_count_tests::admin_row(server)];
    rows.push(crate::live_session_count_tests::admin_row(other));
    crate::mark_live_sessions(
        &crate::grpc_modes::LocalAgentLink::new(hub.clone()),
        &crate::grpc_modes::LocalAgentDirectory::new(hub.clone()),
        &mut rows,
    )
    .await;
    assert!(rows[0].ip_mismatch_ignored && !rows[1].ip_mismatch_ignored);

    // the decision changes at a refresh: cleared; changes back: set again
    stream.set(ACTIVE, &[]);
    assert!(!hub.ip_mismatch_ignored_of(server));
    stream.set(IGNORE, &[PAUSED, MISMATCH]);
    assert!(hub.ip_mismatch_ignored_of(server), "not the first reason");
    crate::mark_live_sessions(
        &crate::grpc_modes::LocalAgentLink::new(hub.clone()),
        &crate::grpc_modes::LocalAgentDirectory::new(hub.clone()),
        &mut rows,
    )
    .await;
    assert!(rows[0].ip_mismatch_ignored);

    // the stream ends: its gate is unbound and the flag is gone, and the row is recomputed
    hub.unbind_ingest_gate(server, 1);
    assert!(!hub.ip_mismatch_ignored_of(server));
    crate::mark_live_sessions(
        &crate::grpc_modes::LocalAgentLink::new(hub.clone()),
        &crate::grpc_modes::LocalAgentDirectory::new(hub.clone()),
        &mut rows,
    )
    .await;
    assert!(!rows[0].ip_mismatch_ignored, "recomputed, never kept");
}

#[tokio::test]
async fn an_older_streams_late_bind_does_not_take_the_newer_streams_gate() {
    // `register_relaying` awaits after the generation is handed out: the task of the older stream
    // can come to bind its gate after the newer stream has bound its own
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let newer = gate(IGNORE, &[LICENCE]);
    hub.bind_ingest_gate(server, 2, newer.clone());
    hub.bind_ingest_gate(server, 1, gate(ACTIVE, &[])); // the late one
    assert_eq!(
        hub.ingest_drop_reason(server, 2),
        Some(IngestDropReason::LicenseExpired),
        "the newer stream is still judged by its own mode"
    );
    // and its policy refresh still reaches the gate the hub reads
    newer.set(ACTIVE, &[]);
    assert_eq!(hub.ingest_drop_reason(server, 2), None);
    newer.set(IGNORE, &[PAUSED]);
    assert_eq!(
        hub.ingest_drop_reason(server, 2),
        Some(IngestDropReason::PlatformPaused)
    );
    assert_eq!(gates_held(&hub), 1);
}

#[tokio::test]
async fn a_newer_streams_bind_takes_over_and_the_older_streams_mode_cannot_move_it() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let older = gate(ACTIVE, &[]);
    hub.bind_ingest_gate(server, 1, older.clone());
    let newer = gate(IGNORE, &[PAUSED]);
    hub.bind_ingest_gate(server, 2, newer.clone());
    assert_eq!(
        hub.ingest_drop_reason(server, 2),
        Some(IngestDropReason::PlatformPaused)
    );
    // the older stream's policy loop is still running until it is cancelled: whatever it records
    // is its own gate, never the newer stream's
    older.set(ACTIVE, &[]);
    older.set(IGNORE, &[LICENCE]);
    assert_eq!(
        hub.ingest_drop_reason(server, 2),
        Some(IngestDropReason::PlatformPaused)
    );
    // and the older stream (its generation is no longer the recorded one) is not judged by the
    // newer one's mode
    assert_eq!(hub.ingest_drop_reason(server, 1), None);
}

#[tokio::test]
async fn the_end_of_a_stream_removes_its_own_gate_only_and_nothing_is_left() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    hub.bind_ingest_gate(server, 1, gate(ACTIVE, &[]));
    hub.bind_ingest_gate(server, 2, gate(IGNORE, &[PAUSED]));
    // the older stream ends after the newer one took over: the newer gate stays
    hub.unbind_ingest_gate(server, 1);
    assert_eq!(gates_held(&hub), 1);
    assert_eq!(
        hub.ingest_drop_reason(server, 2),
        Some(IngestDropReason::PlatformPaused)
    );
    // the newer stream ends: the map is empty (no entry per server is left behind)
    hub.unbind_ingest_gate(server, 2);
    assert_eq!(gates_held(&hub), 0);
    // an unbind of a stream that was never bound, or twice, changes nothing
    hub.unbind_ingest_gate(server, 2);
    hub.unbind_ingest_gate(Uuid::new_v4(), 1);
    assert_eq!(gates_held(&hub), 0);

    // a reconnect cycle many times over leaves no entry
    for generation in 1..=50 {
        hub.bind_ingest_gate(server, generation, gate(IGNORE, &[]));
        if generation > 1 {
            hub.unbind_ingest_gate(server, generation - 1);
        }
    }
    hub.unbind_ingest_gate(server, 50);
    assert_eq!(gates_held(&hub), 0);
}

#[tokio::test]
async fn a_reconnect_starts_from_the_mode_its_own_welcome_told() {
    // an ignored stream is replaced by one whose Welcome says Active (and the other way round):
    // each is judged by its own hello, never by the stream before it
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    hub.bind_ingest_gate(server, 1, gate(IGNORE, &[LICENCE]));
    hub.bind_ingest_gate(server, 2, gate(ACTIVE, &[]));
    assert_eq!(hub.ingest_drop_reason(server, 2), None);
    hub.bind_ingest_gate(server, 3, gate(IGNORE, &[]));
    assert_eq!(
        hub.ingest_drop_reason(server, 3),
        Some(IngestDropReason::IgnoreMode)
    );
}
