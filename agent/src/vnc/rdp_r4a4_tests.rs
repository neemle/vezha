//! VEZHA-26 R4a-4 (F4c): what the bridge sends and writes ends with the session.
//!
//! At R4a-3 only the waits of the reactivation ended with the cancel: a bridge stuck in a write to
//! the server, in an awaited send to the gRPC stream, or in the goodbye write of its own cancel arm
//! was ended neither by `stop_session` nor by the reaper, and held its host guard (Remote Desktop
//! stayed ON) until the agent process ended. Now:
//!
//! * [`Out`] carries the session's cancel: an awaited send that must wait for room ends with it;
//! * every write of the session loop goes through [`write_to_server`] (ended by the cancel) or, in
//!   the cancel arm, [`write_goodbye`] (bounded by a clock);
//!
//! The RDP session itself cannot be run without an RDP server (the xrdp harness of the runbook),
//! so the pieces are tested where they can be: the helpers against a writer that never takes a
//! byte (and one that fails, and one that stalls on its second frame), under a paused clock; the
//! bridge itself against a stream that never has room; and the text of the loop, which must use
//! them.

use super::*;
use crate::vnc::rdp_host::{HostGuard, HostOps, HostState};
use ironrdp_tokio::TokioFramed;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::AsyncReadExt;

// ----- writers ---------------------------------------------------------------------------------

/// A server that never takes a byte: every write waits for ever.
struct Stalled;

impl AsyncWrite for Stalled {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Pending
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Pending
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Pending
    }
}

/// A server that takes the first write and then stops reading.
struct StallsAfterOne {
    taken: bool,
}

impl AsyncWrite for StallsAfterOne {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.taken {
            return Poll::Pending;
        }
        self.taken = true;
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// A server whose connection is gone: every write is an error.
struct Gone;

impl AsyncWrite for Gone {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

// ----- write_to_server ------------------------------------------------------------------------

#[tokio::test]
async fn a_write_to_a_server_that_takes_it_succeeds() {
    let (client, mut server) = tokio::io::duplex(1024);
    let mut writer = TokioFramed::new(client);
    let cancel = CancellationToken::new();
    assert!(write_to_server(&cancel, &mut writer, &[1, 2, 3]).await);
    let mut got = [0u8; 3];
    server.read_exact(&mut got).await.unwrap();
    assert_eq!(got, [1, 2, 3]);
}

#[tokio::test]
async fn a_write_that_fails_is_false() {
    let mut writer = TokioFramed::new(Gone);
    assert!(!write_to_server(&CancellationToken::new(), &mut writer, &[1]).await);
}

#[tokio::test]
async fn a_write_to_a_server_that_never_reads_ends_with_the_cancel() {
    let mut writer = TokioFramed::new(Stalled);
    let cancel = CancellationToken::new();
    let stop = cancel.clone();
    // the stop comes from outside, after the write has been waiting: yield until it has
    let stopper = tokio::spawn(async move {
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        stop.cancel();
    });
    // a write that never ended would never return: the cancel is the only way out
    assert!(!within(10, write_to_server(&cancel, &mut writer, &[1, 2, 3])).await);
    stopper.await.unwrap();
}

#[tokio::test]
async fn a_write_after_the_cancel_is_not_started() {
    // the cancel is looked at first: a stopped session does not begin one more write
    let (client, mut server) = tokio::io::duplex(1024);
    let mut writer = TokioFramed::new(client);
    let cancel = CancellationToken::new();
    cancel.cancel();
    assert!(!write_to_server(&cancel, &mut writer, &[9, 9]).await);
    drop(writer);
    let mut rest = Vec::new();
    server.read_to_end(&mut rest).await.unwrap();
    assert!(rest.is_empty(), "nothing was written: {rest:?}");
}

// ----- write_goodbye (paused clock) ----------------------------------------------------------

/// Run `f` on a clock that is paused: time only moves when everything is waiting for a timer, so
/// a bound is measured in virtual time and a slow machine cannot change the answer.
async fn virtual_elapsed<F: std::future::Future>(f: F) -> (F::Output, Duration) {
    let start = tokio::time::Instant::now();
    let out = f.await;
    (out, start.elapsed())
}

/// The timer wheel rounds a deadline up to the next millisecond.
const SLACK: Duration = Duration::from_millis(5);

#[tokio::test(start_paused = true)]
async fn the_goodbye_to_a_server_that_never_reads_ends_at_the_limit_and_not_before() {
    let mut writer = TokioFramed::new(Stalled);
    let (ok, took) = virtual_elapsed(write_goodbye(
        &mut writer,
        &[vec![1, 2, 3]],
        GOODBYE_WRITE_LIMIT,
    ))
    .await;
    assert!(!ok);
    assert!(took >= GOODBYE_WRITE_LIMIT, "{took:?}");
    assert!(took <= GOODBYE_WRITE_LIMIT + SLACK, "{took:?}");
}

#[tokio::test(start_paused = true)]
async fn the_goodbye_honours_the_limit_it_is_given() {
    let mut writer = TokioFramed::new(Stalled);
    let limit = Duration::from_millis(300);
    let (ok, took) = virtual_elapsed(write_goodbye(&mut writer, &[vec![1]], limit)).await;
    assert!(!ok);
    assert!(took >= limit && took <= limit + SLACK, "{took:?}");
}

#[tokio::test(start_paused = true)]
async fn the_limit_is_for_all_the_goodbye_frames_not_for_each() {
    let mut writer = TokioFramed::new(StallsAfterOne { taken: false });
    let frames = [vec![1], vec![2], vec![3]];
    let (ok, took) =
        virtual_elapsed(write_goodbye(&mut writer, &frames, GOODBYE_WRITE_LIMIT)).await;
    assert!(!ok, "the second frame never went");
    assert!(
        took >= GOODBYE_WRITE_LIMIT && took <= GOODBYE_WRITE_LIMIT + SLACK,
        "{took:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_goodbye_the_server_takes_is_written_whole_at_once_in_order() {
    let (client, mut server) = tokio::io::duplex(1024);
    let mut writer = TokioFramed::new(client);
    let (ok, took) = virtual_elapsed(write_goodbye(
        &mut writer,
        &[vec![1, 2], vec![3], vec![4, 5, 6]],
        GOODBYE_WRITE_LIMIT,
    ))
    .await;
    assert!(ok);
    assert!(took < SLACK, "no waiting for the clock: {took:?}");
    drop(writer);
    let mut got = Vec::new();
    server.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, vec![1, 2, 3, 4, 5, 6]);
}

#[tokio::test(start_paused = true)]
async fn a_goodbye_with_nothing_to_say_is_a_success_and_writes_nothing() {
    let mut writer = TokioFramed::new(Stalled);
    let (ok, took) = virtual_elapsed(write_goodbye(&mut writer, &[], GOODBYE_WRITE_LIMIT)).await;
    assert!(ok);
    assert!(took < SLACK, "{took:?}");
}

#[tokio::test(start_paused = true)]
async fn a_goodbye_to_a_gone_server_fails_at_once() {
    let mut writer = TokioFramed::new(Gone);
    let (ok, took) =
        virtual_elapsed(write_goodbye(&mut writer, &[vec![1]], GOODBYE_WRITE_LIMIT)).await;
    assert!(!ok);
    assert!(took < SLACK, "{took:?}");
}

#[test]
fn only_the_response_frames_of_a_graceful_shutdown_are_written_and_in_order() {
    let outputs = vec![
        ActiveStageOutput::PointerDefault,
        ActiveStageOutput::ResponseFrame(vec![1, 2]),
        ActiveStageOutput::PointerHidden,
        ActiveStageOutput::ResponseFrame(vec![3]),
        ActiveStageOutput::PointerPosition { x: 1, y: 2 },
    ];
    assert_eq!(response_frames(outputs), vec![vec![1, 2], vec![3]]);
    assert!(response_frames(Vec::new()).is_empty());
    assert!(response_frames(vec![ActiveStageOutput::PointerHidden]).is_empty());
}

#[test]
fn the_goodbye_limit_is_short() {
    // a courtesy to a server that is being closed on: seconds, not the 120 s of the viewer
    assert!(GOODBYE_WRITE_LIMIT >= Duration::from_millis(500));
    assert!(GOODBYE_WRITE_LIMIT <= Duration::from_secs(5));
}

// ----- Out::send ----------------------------------------------------------------------------

fn out_with(capacity: usize) -> (Out, mpsc::Receiver<AgentToServer>, CancellationToken) {
    let (tx, rx) = mpsc::channel(capacity);
    let cancel = CancellationToken::new();
    (Out::new(tx, "s".to_owned(), cancel.clone()), rx, cancel)
}

async fn within<F: std::future::Future>(secs: u64, f: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(secs), f)
        .await
        .expect("did not end: the cancel did not end the wait")
}

fn payload_of(m: AgentToServer) -> Vec<u8> {
    match m.payload {
        Some(agent_to_server::Payload::VncData(d)) => d.data,
        other => panic!("unexpected payload {other:?}"),
    }
}

#[tokio::test]
async fn a_send_that_finds_room_goes_even_after_the_cancel() {
    // the last status of an ending session (an error, the connection closed) still reaches the
    // viewer when the stream has room
    let (out, mut rx, cancel) = out_with(4);
    cancel.cancel();
    assert!(out.send(vec![7]).await);
    assert_eq!(payload_of(rx.try_recv().unwrap()), vec![7]);
}

#[tokio::test]
async fn a_send_to_a_closed_stream_is_false() {
    let (out, rx, _cancel) = out_with(4);
    drop(rx);
    assert!(!out.send(vec![1]).await);
}

#[tokio::test]
async fn a_send_waits_for_room_and_goes_when_there_is_some() {
    // back-pressure is kept: without a cancel the send waits for the receiver
    let (out, mut rx, _cancel) = out_with(1);
    assert!(out.send(vec![1]).await);
    let waiting = tokio::spawn({
        let out = out.clone();
        async move { out.send(vec![2]).await }
    });
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(!waiting.is_finished(), "no room yet: it waits");
    assert_eq!(payload_of(rx.recv().await.unwrap()), vec![1]);
    assert!(within(10, waiting).await.unwrap());
    assert_eq!(payload_of(rx.recv().await.unwrap()), vec![2]);
}

#[tokio::test]
async fn a_send_that_waits_for_room_ends_with_the_cancel_and_sends_nothing() {
    let (out, mut rx, cancel) = out_with(1);
    assert!(out.send(vec![1]).await); // full, and nobody reads
    let waiting = tokio::spawn({
        let out = out.clone();
        async move { out.send(vec![2]).await }
    });
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(!waiting.is_finished());
    cancel.cancel();
    assert!(
        !within(10, waiting).await.unwrap(),
        "the stop ends the wait"
    );
    assert_eq!(payload_of(rx.try_recv().unwrap()), vec![1]);
    assert!(
        rx.try_recv().is_err(),
        "the message that waited was not queued"
    );
}

#[tokio::test]
async fn a_send_to_a_full_stream_after_the_cancel_returns_at_once() {
    let (out, _rx, cancel) = out_with(1);
    assert!(out.send(vec![1]).await);
    cancel.cancel();
    assert!(!within(10, out.send(vec![2])).await);
}

#[tokio::test]
async fn the_status_and_try_send_helpers_follow_the_same_rules() {
    let (out, mut rx, cancel) = out_with(1);
    out.try_send(vec![1]);
    out.try_send(vec![2]); // dropped, not queued, not waited for
    cancel.cancel();
    within(10, out.status(vec![3])).await; // full and cancelled: gone, and it returns
    assert_eq!(payload_of(rx.try_recv().unwrap()), vec![1]);
    assert!(rx.try_recv().is_err());
}

// ----- the bridge ------------------------------------------------------------------------------

struct FakeHost {
    port: u16,
    deny: Mutex<u32>,
    sets: Mutex<Vec<u32>>,
}

impl HostOps for FakeHost {
    fn read_dword(&self, _key: &str, name: &str) -> Option<u32> {
        match name {
            "PortNumber" => Some(u32::from(self.port)),
            "fDenyTSConnections" => Some(*self.deny.lock().unwrap()),
            _ => None,
        }
    }
    fn set_deny_ts_connections(&self, value: u32) -> Result<(), String> {
        *self.deny.lock().unwrap() = value;
        self.sets.lock().unwrap().push(value);
        Ok(())
    }
    fn start_term_service(&self) {}
    fn wait_listening(&self, _port: u16) -> bool {
        true
    }
    fn rdp_auto_enable(&self) -> bool {
        true
    }
}

fn a_login() -> Login {
    Login {
        username: "user".to_owned(),
        password: Secret::new("pw-r4a4".to_owned()),
        domain: None,
        width: 1280,
        height: 720,
    }
}

#[tokio::test(start_paused = true)]
async fn a_bridge_stuck_on_a_stream_with_no_room_is_ended_by_the_cancel_and_releases_the_host() {
    // The gRPC stream has no room and nobody reads it (a stuck backend): before R4a-4 the first
    // awaited send of the bridge (the `rdp_connecting` status) never returned, the bridge never
    // got to look at its cancel, and the host guard it would have taken - Remote Desktop ENABLED
    // by us - was never released (here: never taken, the bridge stuck before it; the cancel then
    // takes it through the whole start and out again).
    let (_held, port) = super::wire_tests::closed_port();
    let host = Arc::new(FakeHost {
        port,
        deny: Mutex::new(1),
        sets: Mutex::new(Vec::new()),
    });
    let (tx, mut rx) = mpsc::channel(1);
    let filler = Out::new(tx.clone(), "sess-9".to_owned(), CancellationToken::new());
    assert!(filler.send(vec![0xEE]).await, "the stream is full now");
    let cancel = CancellationToken::new();
    let (_input_tx, input_rx) = input_queue::channel();
    let ops: Arc<dyn HostOps> = host.clone();
    let mut done = Box::pin(run_with_host(
        async move { HostGuard::acquire_with(ops, Arc::new(HostState::default())) },
        "sess-9".to_owned(),
        tx,
        a_login(),
        70,
        10,
        cancel.clone(),
        input_rx,
    ));
    // stuck: on a paused clock the runtime moves time to the next timer when everything waits, so
    // this ends (as `Err`) only because the bridge is waiting for room that never comes
    assert!(
        tokio::time::timeout(Duration::from_secs(60), &mut done)
            .await
            .is_err(),
        "the bridge ended with no room and no cancel"
    );
    assert!(
        host.sets.lock().unwrap().is_empty(),
        "stuck before the host"
    );
    cancel.cancel();
    within(10, done).await;
    // it went on through the start, took the host, and the end of the session put it back
    let sets = host.sets.lock().unwrap().clone();
    assert_eq!(sets, vec![0, 1], "a flip that is not restored");
    assert_eq!(
        *host.deny.lock().unwrap(),
        1,
        "Remote Desktop left as it was"
    );
    // nothing was queued behind the filler
    assert_eq!(payload_of(rx.try_recv().unwrap()), vec![0xEE]);
    assert!(rx.try_recv().is_err());
}

// ----- the text of the session loop -------------------------------------------------------------

fn session_source() -> Option<String> {
    let text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/vnc/rdp.rs"),
    )
    .ok()?
    .replace("\r\n", "\n");
    Some(text.split("#[cfg(test)]\nmod tests").next()?.to_owned())
}

fn squash(text: &str) -> String {
    text.chars().filter(|c| !c.is_whitespace()).collect()
}

fn run_bridge_body(text: &str) -> &str {
    text.split("async fn run_bridge<H>(")
        .nth(1)
        .expect("run_bridge")
}

#[test]
fn the_bridge_gives_its_out_the_cancel_of_the_session() {
    let Some(text) = session_source() else { return };
    let flat = squash(run_bridge_body(&text));
    assert!(
        flat.contains("letout=Out::new(tx,sid.clone(),cancel.clone());"),
        "the Out of the bridge does not carry the session's cancel"
    );
    // and the one send of the channel goes through the cancel
    let all = squash(&text);
    assert_eq!(all.matches("self.tx.send(").count(), 1);
    assert!(all.contains("until_cancelled(&self.cancel,self.tx.send(msg))"));
}

#[test]
fn every_write_of_the_session_loop_is_ended_by_the_cancel_or_bounded() {
    let Some(text) = session_source() else { return };
    let body = run_bridge_body(&text);
    // the only direct write in the loop is the reactivation's, inside `until_cancelled` (pinned in
    // `rdp_r4a3_tests`); the frame writes and the goodbye go through the helpers
    assert_eq!(
        body.matches("writer.write_all(").count(),
        1,
        "a write of the session loop that is not ended by the cancel"
    );
    let flat = squash(body);
    assert!(flat.contains("write_to_server(&cancel,&mutwriter,&f).await"));
    // (E-STALL-2, F1: a write that FAILED by itself is told to the viewer before the session ends;
    // a cancelled one ends in silence)
    assert!(flat.contains(
        "if!write_to_server(&cancel,&mutwriter,&f).await{if!cancel.is_cancelled(){out.status(build_connection_closed()).await;}break'session;}"
    ));
    // the goodbye of the cancel arm is the bounded one
    let arm = body
        .split("'session: loop {")
        .nth(1)
        .expect("the loop")
        .split("_ = cancel.cancelled() => {")
        .nth(1)
        .expect("the cancel arm")
        .split("frame = reader.read_pdu()")
        .next()
        .unwrap();
    let arm = squash(arm);
    assert!(
        arm.contains("write_goodbye(&mutwriter,&frames,GOODBYE_WRITE_LIMIT).await"),
        "{arm}"
    );
    assert!(arm.contains("letframes=response_frames(o);"), "{arm}");
    assert!(!arm.contains("writer.write_all("), "{arm}");
    assert!(arm.ends_with("break'session;}") || arm.contains("break'session;"));
}

#[test]
fn the_helpers_use_the_cancel_and_the_clock() {
    let Some(text) = session_source() else { return };
    let flat = squash(&text);
    assert!(flat
        .contains("matches!(until_cancelled(cancel,writer.write_all(frame)).await,Some(Ok(())))"));
    assert!(flat.contains("tokio::time::timeout(limit,async{"));
    assert!(flat.contains("constGOODBYE_WRITE_LIMIT:Duration=Duration::from_secs(2);"));
}
