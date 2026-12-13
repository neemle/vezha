//! VEZHA-26 R4a-4 QA: attacks on what the bridge sends and writes (F4c).
//!
//! The RDP session itself cannot be run without an RDP server (the xrdp harness of the runbook), so
//! as in the slice's own tests the pieces are tested where they can be: a writer that takes the
//! frame a few bytes at a time and stops, the awaited send against a stream that is full, closed or
//! raced with the cancel, and the text of the loop.

use super::*;
use ironrdp_tokio::TokioFramed;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};

/// A server that takes at most `step` bytes per write and in all at most `limit` bytes, then never
/// takes another: what a cut-short write leaves on the connection is `sink`.
struct Trickle {
    sink: Arc<Mutex<Vec<u8>>>,
    step: usize,
    limit: usize,
}

impl AsyncWrite for Trickle {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let mut sink = self.sink.lock().unwrap();
        if sink.len() >= self.limit {
            return Poll::Pending;
        }
        let take = buf.len().min(self.step).min(self.limit - sink.len());
        sink.extend_from_slice(&buf[..take]);
        Poll::Ready(Ok(take))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn trickle(step: usize, limit: usize) -> (TokioFramed<Trickle>, Arc<Mutex<Vec<u8>>>) {
    let sink = Arc::new(Mutex::new(Vec::new()));
    (
        TokioFramed::new(Trickle {
            sink: sink.clone(),
            step,
            limit,
        }),
        sink,
    )
}

fn frame_of(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

async fn within<F: std::future::Future>(secs: u64, f: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(secs), f)
        .await
        .expect("did not end")
}

#[tokio::test]
async fn qa_a_cancelled_write_leaves_a_prefix_of_the_frame_and_nothing_follows_it() {
    // The question of the half-written frame: the connection holds the first bytes of the frame and
    // nothing else, and a session that has been cancelled writes nothing more (the loop breaks and
    // the connection is dropped), so the server sees a connection that ends inside a PDU - a client
    // that went away - and never a PDU that is followed by a different one.
    let frame = frame_of(1000);
    let (mut writer, sink) = trickle(7, 100);
    let cancel = CancellationToken::new();
    let stop = cancel.clone();
    let stopper = tokio::spawn(async move {
        for _ in 0..32 {
            tokio::task::yield_now().await;
        }
        stop.cancel();
    });
    assert!(!within(10, write_to_server(&cancel, &mut writer, &frame)).await);
    stopper.await.unwrap();
    let after_cut = sink.lock().unwrap().clone();
    assert_eq!(after_cut.len(), 100, "the writer took exactly its limit");
    assert_eq!(&after_cut[..], &frame[..100], "a prefix, byte for byte");
    // nothing more is written once the session is cancelled, not even by a later call
    assert!(!write_to_server(&cancel, &mut writer, &[9, 9, 9]).await);
    assert_eq!(*sink.lock().unwrap(), after_cut);
}

#[tokio::test(start_paused = true)]
async fn qa_a_goodbye_cut_short_by_its_clock_leaves_a_prefix_of_the_frames_in_order() {
    let a = frame_of(300);
    let b: Vec<u8> = frame_of(300).iter().map(|x| x ^ 0xFF).collect();
    let (mut writer, sink) = trickle(64, 450);
    let ok = write_goodbye(
        &mut writer,
        &[a.clone(), b.clone()],
        Duration::from_millis(500),
    )
    .await;
    assert!(!ok);
    let got = sink.lock().unwrap().clone();
    let all: Vec<u8> = a.iter().chain(b.iter()).copied().collect();
    assert_eq!(got.len(), 450);
    assert_eq!(
        &got[..],
        &all[..450],
        "the first frame whole, then the start of the second"
    );
}

#[tokio::test(start_paused = true)]
async fn qa_a_goodbye_of_a_thousand_frames_takes_one_limit_not_a_thousand() {
    let frames: Vec<Vec<u8>> = (0..1000).map(|i| vec![(i % 256) as u8; 16]).collect();
    // a server that takes 10 frames and stops
    let (mut writer, sink) = trickle(16, 160);
    let t = tokio::time::Instant::now();
    let ok = write_goodbye(&mut writer, &frames, GOODBYE_WRITE_LIMIT).await;
    assert!(!ok);
    assert!(t.elapsed() <= GOODBYE_WRITE_LIMIT + Duration::from_millis(5));
    assert_eq!(sink.lock().unwrap().len(), 160);
}

#[tokio::test]
async fn qa_a_send_to_a_full_stream_whose_receiver_goes_away_is_false_not_true() {
    let (tx, rx) = mpsc::channel(1);
    let out = Out::new(tx, "s".to_owned(), CancellationToken::new());
    assert!(out.send(vec![1]).await);
    let waiting = tokio::spawn({
        let out = out.clone();
        async move { out.send(vec![2]).await }
    });
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert!(!waiting.is_finished());
    drop(rx);
    assert!(
        !within(10, waiting).await.unwrap(),
        "a message nobody can receive was reported sent"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn qa_the_answer_of_a_send_raced_with_the_cancel_and_the_reader_is_always_true_to_the_queue()
{
    // 400 interleavings: the message waits for room, and the receiver reads and the cancel fires in
    // an order that varies. `true` if and only if the message is in the stream.
    for i in 0..400u32 {
        let (tx, mut rx) = mpsc::channel(1);
        let cancel = CancellationToken::new();
        let out = Out::new(tx, "s".to_owned(), cancel.clone());
        assert!(out.send(vec![0]).await);
        let sent = tokio::spawn({
            let out = out.clone();
            async move { out.send(vec![1]).await }
        });
        for _ in 0..(i % 7) {
            tokio::task::yield_now().await;
        }
        match i % 3 {
            0 => cancel.cancel(),
            1 => {
                let reader = tokio::spawn(async move {
                    let mut seen = Vec::new();
                    while let Ok(Some(m)) =
                        tokio::time::timeout(Duration::from_millis(50), rx.recv()).await
                    {
                        seen.push(payload_of(m));
                    }
                    seen
                });
                cancel.cancel();
                let answer = within(10, sent).await.unwrap();
                let seen = reader.await.unwrap();
                assert_eq!(answer, seen.contains(&vec![1]), "interleaving {i}");
                continue;
            }
            _ => {
                let first = rx.recv().await.unwrap();
                assert_eq!(payload_of(first), vec![0]);
            }
        }
        let answer = within(10, sent).await.unwrap();
        let mut seen = Vec::new();
        while let Ok(m) = rx.try_recv() {
            seen.push(payload_of(m));
        }
        if i % 3 == 0 {
            // cancelled while it waited, and nothing was read: it was not queued
            assert!(!answer, "interleaving {i}");
            assert!(!seen.contains(&vec![1]), "interleaving {i}: {seen:?}");
        } else {
            assert_eq!(answer, seen.contains(&vec![1]), "interleaving {i}");
        }
    }
}

fn payload_of(m: AgentToServer) -> Vec<u8> {
    match m.payload {
        Some(agent_to_server::Payload::VncData(d)) => d.data,
        other => panic!("unexpected payload {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn qa_many_senders_on_a_full_stream_are_all_ended_by_one_cancel() {
    let (tx, rx) = mpsc::channel(1);
    let cancel = CancellationToken::new();
    let out = Out::new(tx, "s".to_owned(), cancel.clone());
    assert!(out.send(vec![0]).await);
    let ended = Arc::new(AtomicUsize::new(0));
    let mut tasks = Vec::new();
    for n in 0..200u8 {
        let (out, ended) = (out.clone(), ended.clone());
        tasks.push(tokio::spawn(async move {
            let ok = out.send(vec![n]).await;
            ended.fetch_add(1, Ordering::SeqCst);
            ok
        }));
    }
    for _ in 0..32 {
        tokio::task::yield_now().await;
    }
    assert_eq!(ended.load(Ordering::SeqCst), 0, "all of them wait for room");
    cancel.cancel();
    for t in tasks {
        assert!(!within(20, t).await.unwrap());
    }
    drop(rx);
}

// ===== the text of the loop ==============================================================================

fn run_bridge_text() -> Option<String> {
    let text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/vnc/rdp.rs"),
    )
    .ok()?
    .replace("\r\n", "\n");
    let production = text.split("#[cfg(test)]\nmod tests").next()?.to_owned();
    Some(
        production
            .split("async fn run_bridge<H>(")
            .nth(1)?
            .to_owned(),
    )
}

#[test]
fn qa_nothing_is_written_to_the_server_after_the_loop_and_the_host_is_the_last_thing_dropped() {
    let Some(body) = run_bridge_text() else {
        return;
    };
    let tail = body
        .rsplit_once("tracing::info!(\"RDP bridge {} ended\", sid);")
        .expect("the end of the session")
        .1;
    // `run_bridge` ends there; `run_session` (VEZHA-26 E-STALL: the loop, moved out of
    // `run_bridge` unchanged) follows it in the file, and is checked below
    let end = tail.find("\n}\n").expect("the end of run_bridge") + 2;
    let tail = &tail[..end];
    assert!(
        !tail.contains("writer"),
        "something touches the writer after the loop: {tail}"
    );
    assert!(!tail.contains("write_all"), "{tail}");
    let flat: String = tail.chars().filter(|c| !c.is_whitespace()).collect();
    assert!(flat.starts_with("drop(host);}"), "{flat}");
}

#[test]
fn qa_a_frame_that_cannot_be_sent_ends_the_session() {
    // `Out::send` is false when the stream is gone (and, since R4a-4, when the cancel ended a wait
    // for room). A bridge that kept going after a closed stream would run until the reaper: the
    // tick arm must break on it. No double reaches the loop, so the text is the pin (the mutant
    // that ignores the answer survived every behavioural test of the slice).
    let Some(body) = run_bridge_text() else {
        return;
    };
    let flat: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    assert!(
        flat.contains("if!out.send(jpeg).await{break'session;}"),
        "the tick arm does not end the session when a frame cannot be sent"
    );
}

#[test]
fn qa_every_exit_of_the_loop_but_the_cancel_arm_writes_nothing_before_it_breaks() {
    // a `break 'session` is never preceded, in its own block, by a direct write: the goodbye is
    // written by the cancel arm only, and by `write_goodbye`
    let Some(body) = run_bridge_text() else {
        return;
    };
    let writes: Vec<&str> = body.matches("write_goodbye(").collect();
    assert_eq!(writes.len(), 1, "one goodbye, in the cancel arm");
    assert_eq!(body.matches("graceful_shutdown()").count(), 1);
}
