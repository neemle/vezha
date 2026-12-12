//! VEZHA-26 E-STALL-2 QA: the input queue under attack (a child of the dev's `tests` module).
//!
//! What the dev's tests do not do, and these do:
//!
//! * a randomised ORACLE test: a stream of pushes and takes of every message shape, against small
//!   limits so that every boundary (merge depth, messages, bytes, message cap) is crossed many times
//!   per run; the expected content of the queue is rebuilt from what `push` REPORTS (`Queued`,
//!   `Coalesced`, a refusal) and checked against what comes out, against `len` and `bytes`, and every
//!   report is checked against the rules (a merge only of two adjacent moves, only from the depth, a
//!   refusal only when a limit is really crossed, never a lost or reordered message);
//! * many producers on one queue (real threads) with a consumer that takes at the same time, and a
//!   consumer that cancels `recv` all the time (`select!`): no message lost, none twice, per-producer
//!   order kept, the byte count back at 0;
//! * the stall clock after a long idle period and with a `now` older than the stamp;
//! * closing: producer after the end, consumer after the end, drop with items waiting;
//! * probes (ignored, they print): the cost of a push of a large JSON move while the queue is deep,
//!   and what a bridge that takes nothing really holds.
//!
//! No test asserts a wall-clock threshold; every wait for another thread has a generous guard.

use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

// ----- a tiny deterministic generator (xorshift64*) ----------------------------------------------

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// The oracle's own idea of "a mouse move" (not the production function).
fn is_move(data: &[u8]) -> bool {
    match serde_json::from_slice::<serde_json::Value>(data) {
        Ok(serde_json::Value::Object(map)) => {
            map.get("type") == Some(&serde_json::Value::String("mousemove".to_owned()))
        }
        _ => false,
    }
}

/// A message of a random shape. `serial` makes every message distinct; the length varies.
fn random_message(rng: &mut Rng, serial: u64) -> Vec<u8> {
    // now and then a message over the cap of the small limits (200 B)
    if rng.below(700) == 0 {
        return vec![0x02u8; 201 + rng.below(200) as usize];
    }
    match rng.below(9) {
        // moves of varying length (the position grows: 9 -> 10 -> 100 changes the byte count)
        0..=3 => format!(
            r#"{{"type":"mousemove","x":{},"y":{}}}"#,
            serial * (1 + rng.below(40)),
            rng.below(100_000)
        )
        .into_bytes(),
        4 => format!(
            r#"{{"type":"{}","key":"a","code":"K{serial}"}}"#,
            if rng.below(2) == 0 {
                "keydown"
            } else {
                "keyup"
            }
        )
        .into_bytes(),
        5 => {
            // audio: tag 2, then the serial, then padding
            let mut chunk = vec![0x02u8];
            chunk.extend_from_slice(&serial.to_le_bytes());
            chunk.resize(1 + 8 + rng.below(150) as usize, 7);
            chunk
        }
        6 => format!(r#"{{"type":"mousedown","x":{serial},"y":3,"button":0}}"#).into_bytes(),
        7 => format!(r#"{{"type":"wheel","x":{serial},"y":3,"dx":0,"dy":100}}"#).into_bytes(),
        // looks like a move to a lazy parser, is not one
        _ => match rng.below(3) {
            0 => {
                format!(r#"{{"type":"keydown","key":"mousemove","code":"K{serial}"}}"#).into_bytes()
            }
            1 => format!(r#"{{"type":"mousemoved","x":{serial}}}"#).into_bytes(),
            _ => format!("mousemove {serial}").into_bytes(),
        },
    }
}

/// One run of the oracle test with `limits`: pushes and takes at random until a refusal ends the
/// queue (then the rest is drained and the end of the queue is checked) or `ops` operations are done.
/// Returns (queued, coalesced, refusals seen).
fn oracle_run(seed: u64, limits: Limits, ops: usize, take_per_mille: u64) -> (usize, usize, usize) {
    let mut rng = Rng::new(seed);
    let (tx, mut rx) = channel_with(limits);
    // what must be waiting, rebuilt from what the pushes reported
    let mut expect: std::collections::VecDeque<Vec<u8>> = std::collections::VecDeque::new();
    let (mut queued, mut coalesced, mut refusals) = (0, 0, 0);
    // the oracle's copy of "the last item was pushed while the queue was deep" (the merge rule)
    let mut last_deep_move = false;
    let from = limits.coalesce_from.expect("a merging queue");
    let mut ended = false;
    for serial in 0..ops as u64 {
        if rng.below(1000) < take_per_mille {
            let got = rx.try_recv();
            match expect.pop_front() {
                Some(want) => assert_eq!(got.unwrap(), want, "seed {seed} op {serial}: order"),
                None => assert_eq!(got, Err(TryRecvError::Empty), "seed {seed}: empty"),
            }
            if expect.is_empty() {
                last_deep_move = false;
            }
        } else {
            let message = random_message(&mut rng, serial);
            let len_before = expect.len();
            let bytes_before: usize = expect.iter().map(Vec::len).sum();
            match tx.push(&message) {
                Ok(Accepted::Queued) => {
                    assert!(!ended, "seed {seed}: accepted after the end");
                    assert!(message.len() <= limits.message);
                    assert!(
                        len_before < limits.messages,
                        "queued over the message limit"
                    );
                    assert!(
                        bytes_before + message.len() <= limits.bytes,
                        "queued over the byte limit"
                    );
                    // the merge rule: a move that follows a move pushed while deep, while deep,
                    // MUST have been merged
                    let deep = len_before >= from;
                    let mv = deep && is_move(&message);
                    assert!(
                        !(mv && last_deep_move),
                        "seed {seed} op {serial}: two deep moves in a row were not merged"
                    );
                    last_deep_move = mv;
                    expect.push_back(message);
                    queued += 1;
                }
                Ok(Accepted::Coalesced) => {
                    assert!(!ended, "seed {seed}: accepted after the end");
                    assert!(len_before >= from, "merged while shallow");
                    assert!(is_move(&message), "a non-move replaced something");
                    let last = expect.back().expect("something to replace");
                    assert!(is_move(last), "a move replaced a non-move");
                    assert!(last_deep_move, "replaced a move that was not pushed deep");
                    assert!(
                        bytes_before - last.len() + message.len() <= limits.bytes,
                        "merged over the byte limit"
                    );
                    *expect.back_mut().unwrap() = message;
                    coalesced += 1;
                }
                Err(Refusal::Closed) => {
                    assert!(ended, "seed {seed}: Closed on a queue that never ended");
                }
                Err(Refusal::TooLarge) => {
                    assert!(!ended);
                    assert!(
                        message.len() > limits.message,
                        "refused for size, but small"
                    );
                    ended = true;
                    refusals += 1;
                }
                Err(Refusal::Backlog) => {
                    assert!(!ended);
                    // a refusal is justified by a limit really crossed (a merge is judged on the
                    // bytes after the swap, a queue on messages and bytes after the add)
                    let deep = len_before >= from;
                    let merge_candidate = deep && is_move(&message) && last_deep_move;
                    if merge_candidate {
                        let last = expect.back().unwrap().len();
                        assert!(bytes_before - last + message.len() > limits.bytes);
                    } else {
                        assert!(
                            len_before >= limits.messages
                                || bytes_before + message.len() > limits.bytes,
                            "seed {seed} op {serial}: refused with room ({len_before} msgs, {bytes_before} bytes)"
                        );
                    }
                    ended = true;
                    refusals += 1;
                }
            }
        }
        // the accounting, after EVERY operation
        assert_eq!(tx.len(), expect.len(), "seed {seed} op {serial}: len");
        assert_eq!(
            tx.bytes(),
            expect.iter().map(Vec::len).sum::<usize>(),
            "seed {seed} op {serial}: bytes"
        );
        assert!(tx.bytes() <= limits.bytes && tx.len() <= limits.messages);
    }
    // whatever was accepted is still there, in order, whether or not the queue ended
    for want in expect.drain(..) {
        assert_eq!(
            rx.try_recv().unwrap(),
            want,
            "seed {seed}: the rest, in order"
        );
    }
    assert_eq!(rx.try_recv(), Err(TryRecvError::Empty));
    assert_eq!(tx.bytes(), 0, "seed {seed}: bytes back to 0");
    if ended {
        assert_eq!(tx.push(b"x"), Err(Refusal::Closed));
    }
    (queued, coalesced, refusals)
}

/// Small bounds so that every boundary is crossed within a few hundred operations.
fn small(coalesce_from: usize, messages: usize, bytes: usize) -> Limits {
    Limits {
        messages,
        bytes,
        message: 200,
        coalesce_from: Some(coalesce_from),
        stall: Duration::from_secs(30),
    }
}

#[test]
fn qa_the_oracle_holds_for_every_shape_across_the_boundaries() {
    let (mut queued, mut coalesced, mut refusals) = (0, 0, 0);
    // shallow merge depth, takes rare (the queue gets deep and merges a lot)
    for seed in 0..40 {
        let (q, c, r) = oracle_run(seed, small(8, 100_000, 10_000_000), 3_000, 40);
        queued += q;
        coalesced += c;
        refusals += r;
    }
    // a message limit that is hit (with enough takes that some runs get there late)
    for seed in 100..140 {
        let (q, c, r) = oracle_run(seed, small(8, 60, 10_000_000), 3_000, 120);
        queued += q;
        coalesced += c;
        refusals += r;
    }
    // a byte limit that is hit
    for seed in 200..240 {
        let (q, c, r) = oracle_run(seed, small(8, 100_000, 3_000), 3_000, 100);
        queued += q;
        coalesced += c;
        refusals += r;
    }
    // depth 1: every move after a deep move merges; depth 0 would merge from an empty queue
    for seed in 300..320 {
        let (q, c, r) = oracle_run(seed, small(1, 100_000, 10_000_000), 3_000, 300);
        queued += q;
        coalesced += c;
        refusals += r;
    }
    assert!(queued > 20_000, "queued {queued}");
    assert!(coalesced > 1_000, "the merge was exercised: {coalesced}");
    assert!(refusals > 40, "the refusals were exercised: {refusals}");
}

/// The production limits through the oracle too (the merge depth of 256, a byte limit not reached:
/// it is the merge that is exercised).
#[test]
fn qa_the_oracle_holds_with_the_production_limits() {
    let mut coalesced = 0;
    for seed in 400..420 {
        let (_, c, _) = oracle_run(seed, Limits::production(), 4_000, 8);
        coalesced += c;
    }
    assert!(coalesced > 100, "{coalesced}");
}

// ----- many producers ----------------------------------------------------------------------------

fn parse_code(message: &[u8]) -> Option<(usize, usize)> {
    let v: serde_json::Value = serde_json::from_slice(message).ok()?;
    let code = v.get("code")?.as_str()?;
    let (p, s) = code.strip_prefix('P')?.split_once('S')?;
    Some((p.parse().ok()?, s.parse().ok()?))
}

/// 8 threads push keys and moves into ONE queue while the consumer thread takes at the same time:
/// every key arrives once and in its producer's order; the moves that were queued or merged add up
/// to the moves sent; nothing is refused; the byte count ends at 0.
#[test]
fn qa_many_producers_one_consumer_lose_nothing_and_keep_each_producers_order() {
    const PRODUCERS: usize = 8;
    const PER: usize = 6_000;
    let (tx, mut rx) = channel();
    let done = Arc::new(AtomicUsize::new(0));
    let merged = Arc::new(AtomicUsize::new(0));
    let queued_moves = Arc::new(AtomicUsize::new(0));
    let mut threads = Vec::new();
    for p in 0..PRODUCERS {
        let (tx, done, merged, queued_moves) = (
            tx.clone(),
            done.clone(),
            merged.clone(),
            queued_moves.clone(),
        );
        threads.push(std::thread::spawn(move || {
            for s in 0..PER {
                let result = if s % 3 == 0 {
                    let m = format!(r#"{{"type":"mousemove","x":{s},"y":{p}}}"#);
                    match tx.push(m.as_bytes()) {
                        Ok(Accepted::Queued) => {
                            queued_moves.fetch_add(1, Ordering::SeqCst);
                            Ok(())
                        }
                        Ok(Accepted::Coalesced) => {
                            merged.fetch_add(1, Ordering::SeqCst);
                            Ok(())
                        }
                        Err(e) => Err(e),
                    }
                } else {
                    let m = format!(r#"{{"type":"keydown","key":"a","code":"P{p}S{s}"}}"#);
                    tx.push(m.as_bytes()).map(|_| ())
                };
                assert_eq!(result, Ok(()), "producer {p} message {s}");
                if s % 512 == 0 {
                    std::thread::yield_now();
                }
            }
            done.fetch_add(1, Ordering::SeqCst);
        }));
    }
    drop(tx);
    // the consumer, on this thread, starts late so that the queue gets deep and merges
    std::thread::sleep(Duration::from_millis(20));
    let keys_seq: Vec<usize> = (0..PER).filter(|s| s % 3 != 0).collect();
    let mut next_idx = [0usize; PRODUCERS];
    let mut moves_seen = 0usize;
    let mut idle_after_done = 0;
    loop {
        match rx.try_recv() {
            Ok(m) => {
                if let Some((p, s)) = parse_code(&m) {
                    // this producer's keys, strictly in its own order, none skipped
                    assert_eq!(s, keys_seq[next_idx[p]], "producer {p}: the next key");
                    next_idx[p] += 1;
                } else {
                    moves_seen += 1;
                }
            }
            Err(TryRecvError::Empty) => {
                if done.load(Ordering::SeqCst) == PRODUCERS {
                    idle_after_done += 1;
                    if idle_after_done > 3 {
                        break;
                    }
                }
                std::thread::yield_now();
            }
            Err(TryRecvError::Disconnected) => break,
        }
    }
    for t in threads {
        t.join().unwrap();
    }
    for (p, n) in next_idx.iter().enumerate() {
        assert_eq!(*n, keys_seq.len(), "producer {p}: every key arrived");
    }
    let sent_moves = PRODUCERS * (0..PER).filter(|s| s % 3 == 0).count();
    assert_eq!(
        queued_moves.load(Ordering::SeqCst) + merged.load(Ordering::SeqCst),
        sent_moves,
        "queued + merged = sent"
    );
    assert_eq!(
        moves_seen,
        queued_moves.load(Ordering::SeqCst),
        "every move that was queued came out; none was lost behind a merge's back"
    );
    // the receiver sees the end of the stream once the producers are gone
    assert_eq!(rx.try_recv(), Err(TryRecvError::Disconnected));
}

/// A consumer that cancels `recv` all the time (the `select!` of the session loop, with a timer branch
/// that keeps winning) and producers on other threads: the wake-up is never lost, nothing is lost.
#[test]
fn qa_a_cancelling_consumer_never_loses_a_wakeup_or_a_message() {
    const TOTAL: usize = 30_000;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (tx, mut rx) = channel();
        let producers: Vec<_> = (0..3usize)
            .map(|p| {
                let tx = tx.clone();
                tokio::spawn(async move {
                    for s in 0..TOTAL / 3 {
                        let m = format!(r#"{{"type":"keydown","key":"a","code":"P{p}S{s}"}}"#);
                        tx.push(m.as_bytes()).unwrap();
                        if s % 37 == 0 {
                            tokio::task::yield_now().await;
                        }
                        if s % 997 == 0 {
                            tokio::time::sleep(Duration::from_micros(200)).await;
                        }
                    }
                })
            })
            .collect();
        drop(tx);
        let mut seen = [0usize; 3];
        let mut total = 0usize;
        let mut cancelled = 0usize;
        let guard = tokio::time::timeout(Duration::from_secs(120), async {
            loop {
                tokio::select! {
                    got = rx.recv() => match got {
                        Some(m) => {
                            let (p, s) = parse_code(&m).unwrap();
                            assert_eq!(s, seen[p], "producer {p}: in order, none missing");
                            seen[p] += 1;
                            total += 1;
                        }
                        None => break,
                    },
                    // wins whenever nothing is ready right now: the `recv` future is dropped
                    _ = tokio::time::sleep(Duration::from_micros(30)) => { cancelled += 1; }
                }
            }
        })
        .await;
        assert!(guard.is_ok(), "a defect: a wake-up was lost (guard)");
        for p in producers {
            p.await.unwrap();
        }
        assert_eq!(total, TOTAL);
        assert_eq!(seen, [TOTAL / 3; 3]);
        println!("QA-WAKE: {cancelled} cancelled recv calls, {total} delivered");
    });
}

// ----- the stall clock ---------------------------------------------------------------------------

/// An old empty-queue timestamp must not count: the first push after a day of idling starts a fresh
/// clock, and so does the first push after a take that emptied the queue long ago.
#[tokio::test(start_paused = true)]
async fn qa_a_flood_after_a_long_idle_period_is_not_a_stall() {
    let (tx, mut rx) = channel();
    let weak = tx.downgrade();
    assert!(rx.try_recv().is_err()); // serving
    tokio::time::advance(Duration::from_secs(24 * 3600)).await;
    tx.push(b"a").unwrap();
    assert_eq!(
        weak.watch(Instant::now()),
        Watch::Healthy,
        "the day of idling"
    );
    tokio::time::advance(STALL_LIMIT - Duration::from_millis(1)).await;
    assert_eq!(weak.watch(Instant::now()), Watch::Healthy);
    tokio::time::advance(Duration::from_millis(1)).await;
    assert_eq!(weak.watch(Instant::now()), Watch::Stalled);

    // taken, idle for an hour, a flood: a fresh clock again
    let (tx, mut rx) = channel();
    let weak = tx.downgrade();
    tx.push(b"1").unwrap();
    assert_eq!(rx.try_recv().unwrap(), b"1"); // empties the queue: the clock is None
    tokio::time::advance(Duration::from_secs(3600)).await;
    for i in 0..1_000 {
        tx.push(format!("{i}").as_bytes()).unwrap();
    }
    assert_eq!(weak.watch(Instant::now()), Watch::Healthy);
    tokio::time::advance(STALL_LIMIT - Duration::from_millis(1)).await;
    assert_eq!(weak.watch(Instant::now()), Watch::Healthy);
}

/// The watchdog reads `now` before it takes the lock; a push or take that lands in between stamps the
/// queue with a time AFTER `now`: that must read as healthy (no panic, no underflow into "stalled").
#[tokio::test(start_paused = true)]
async fn qa_a_now_older_than_the_stamp_is_healthy() {
    let (tx, mut rx) = channel();
    let weak = tx.downgrade();
    assert!(rx.try_recv().is_err());
    let before = Instant::now();
    tokio::time::advance(Duration::from_secs(100)).await;
    tx.push(b"x").unwrap();
    assert_eq!(weak.watch(before), Watch::Healthy);
    tokio::time::advance(STALL_LIMIT).await;
    assert_eq!(
        weak.watch(before),
        Watch::Healthy,
        "a stale `now` is never a stall"
    );
    assert_eq!(weak.watch(Instant::now()), Watch::Stalled);
}

/// A stall is "nothing taken", so a coalesced push, which takes nothing, does not move the clock;
/// a take after a merge does.
#[tokio::test(start_paused = true)]
async fn qa_a_merge_neither_restarts_nor_stops_the_stall_clock() {
    let (tx, mut rx) = channel();
    let weak = tx.downgrade();
    assert!(rx.try_recv().is_err());
    for x in 0..300u32 {
        tx.push(format!(r#"{{"type":"mousemove","x":{x},"y":1}}"#).as_bytes())
            .unwrap();
    }
    for _ in 0..29 {
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(
            tx.push(br#"{"type":"mousemove","x":1,"y":1}"#),
            Ok(Accepted::Coalesced)
        );
        assert_eq!(weak.watch(Instant::now()), Watch::Healthy);
    }
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(
        tx.push(br#"{"type":"mousemove","x":2,"y":1}"#),
        Ok(Accepted::Coalesced)
    );
    assert_eq!(
        weak.watch(Instant::now()),
        Watch::Stalled,
        "30 s of merges, nothing taken"
    );
    assert!(rx.try_recv().is_ok());
    assert_eq!(
        weak.watch(Instant::now()),
        Watch::Healthy,
        "a take restarts it"
    );
}

// ----- the merge keeps its place -------------------------------------------------------------------

/// A merged move keeps its position between the buttons and keys around it, however the takes
/// interleave with the pushes (the oracle test checks this at random; this is the shape of a drag).
#[test]
fn qa_a_drag_keeps_its_order_when_the_queue_is_deep() {
    let (tx, mut rx) = channel_with(small(4, 10_000, 10_000_000));
    let mv = |x: u32| format!(r#"{{"type":"mousemove","x":{x},"y":1}}"#).into_bytes();
    let down = br#"{"type":"mousedown","x":5,"y":1,"button":0}"#.to_vec();
    let up = br#"{"type":"mouseup","x":900,"y":1,"button":0}"#.to_vec();
    for x in 0..10 {
        tx.push(&mv(x)).unwrap(); // deep
    }
    tx.push(&down).unwrap();
    for x in 100..200 {
        tx.push(&mv(x)).unwrap();
        // the bridge takes one message now and then, from the head
        if x % 40 == 0 {
            let _ = rx.try_recv().unwrap();
        }
    }
    tx.push(&up).unwrap();
    for x in 300..400 {
        tx.push(&mv(x)).unwrap();
    }
    let got: Vec<Vec<u8>> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
    let pos = |m: &Vec<u8>| got.iter().position(|g| g == m);
    let (d, u) = (pos(&down), pos(&up));
    // the earlier takes may have taken the head moves but never the button messages
    assert!(d.is_some() && u.is_some(), "buttons are never merged away");
    assert!(d < u);
    // the moves between them are the merged ones from 100..200, and the last of them is the last one
    let between = &got[d.unwrap() + 1..u.unwrap()];
    assert!(
        between.last().is_some_and(|m| *m == mv(199)),
        "the last position of the drag"
    );
    let after = &got[u.unwrap() + 1..];
    assert_eq!(after.last().unwrap(), &mv(399));
    assert!(after.iter().all(|m| is_move(m)));
}

// ----- closing -------------------------------------------------------------------------------------

/// After the end (a refusal or the watchdog): the producer is refused, the consumer still gets what
/// was queued (nothing is dropped by the end), then waits (it learns of the end only from the
/// manager's cancel, as designed).
#[tokio::test]
async fn qa_after_the_end_the_producer_is_closed_out_and_the_consumer_keeps_what_was_queued() {
    let (tx, mut rx) = channel();
    tx.push(b"one").unwrap();
    tx.push(b"two").unwrap();
    let weak = tx.downgrade();
    assert!(weak.end());
    assert_eq!(tx.push(b"three"), Err(Refusal::Closed));
    assert_eq!(rx.recv().await.unwrap(), b"one");
    assert_eq!(rx.recv().await.unwrap(), b"two");
    // empty and ended, a sender still alive: the consumer waits (it is the manager's cancel that
    // ends the bridge); a timeout on the real clock stands for "it does not return None"
    let waited = tokio::time::timeout(Duration::from_millis(50), rx.recv()).await;
    assert!(waited.is_err(), "recv returned {waited:?}");
    drop(tx);
    assert_eq!(rx.recv().await, None, "the senders are gone: now it ends");
}

/// Dropping the sender with messages queued does not lose them.
#[tokio::test]
async fn qa_dropping_the_last_sender_keeps_the_queued_messages_for_the_consumer() {
    let (tx, mut rx) = channel();
    for i in 0..10 {
        tx.push(format!("{i}").as_bytes()).unwrap();
    }
    drop(tx);
    for i in 0..10 {
        assert_eq!(rx.recv().await.unwrap(), format!("{i}").as_bytes());
    }
    assert_eq!(rx.recv().await, None);
}

/// Dropping the receiver with items waiting frees the shared state when the last handle goes, and
/// nothing is left that keeps the queue alive (a weak handle cannot upgrade).
#[test]
fn qa_dropping_everything_with_items_waiting_frees_the_queue() {
    let (tx, rx) = channel();
    for _ in 0..1_000 {
        tx.push(&[0x02u8; 500]).unwrap();
    }
    let weak = tx.downgrade();
    let clone = tx.clone();
    drop(rx);
    assert_eq!(clone.push(b"x"), Err(Refusal::Closed));
    assert!(weak.upgrade().is_some(), "a sender is still there");
    drop(tx);
    drop(clone);
    assert!(weak.upgrade().is_none());
    assert_eq!(weak.watch(Instant::now()), Watch::Gone);
    assert!(!weak.end());
}

/// `upgrade` on a handle whose senders are gone never revives the queue, and its count of senders
/// balances (a leaked count would keep the receiver from ever seeing the end).
#[test]
fn qa_upgrade_and_clone_balance_the_sender_count() {
    let (tx, mut rx) = channel();
    let weak = tx.downgrade();
    for _ in 0..100 {
        let up = weak.upgrade().unwrap();
        let c = up.clone();
        drop(up);
        drop(c);
    }
    drop(tx);
    assert_eq!(
        rx.try_recv(),
        Err(TryRecvError::Disconnected),
        "the count is balanced"
    );
    assert!(weak.upgrade().is_none());
}

// ----- finding repro: the stall decision is not re-checked when it is acted on ------------------------

/// FINDING F2 (E-STALL-2 QA, low), FIXED in E-VIEW-5: the watchdog asked `watch` (lock released), then
/// called `end()` (a second lock). `end()` did not look at the clock again, so a bridge that took a
/// message between the two calls was ended all the same. The window is a preemption of the watchdog
/// task, and the harm was one healthy session ended with `input_stalled`; the decision is now made
/// under one lock, `end_if_stalled(now)`, which the watchdog calls. This is the QA's repro at the API
/// level, the way the watchdog calls it; the call that was `end()` is `end_if_stalled` (701.1: the
/// finding was about the ending the watchdog performs, which is now that call; `end()` stays as the
/// unconditional ending the ending-once tests use).
#[tokio::test(start_paused = true)]
async fn qa_finding_end_does_not_recheck_the_stall() {
    let (tx, mut rx) = channel();
    let weak = tx.downgrade();
    assert!(rx.try_recv().is_err());
    tx.push(b"a").unwrap();
    tx.push(b"b").unwrap();
    tokio::time::advance(STALL_LIMIT).await;
    assert_eq!(weak.watch(Instant::now()), Watch::Stalled);
    // the bridge recovers right now: it takes a message (the clock restarts, the queue is healthy)
    assert_eq!(rx.try_recv().unwrap(), b"a");
    assert_eq!(weak.watch(Instant::now()), Watch::Healthy);
    // the watchdog acts on its stale decision
    assert!(
        !weak.end_if_stalled(Instant::now()),
        "a queue whose bridge just took a message was ended for a stall it no longer has"
    );
    assert_eq!(
        weak.watch(Instant::now()),
        Watch::Healthy,
        "the refused ending left the queue alone"
    );
    // and a stall that IS there is still ended, once
    tokio::time::advance(STALL_LIMIT).await;
    assert_eq!(weak.watch(Instant::now()), Watch::Stalled);
    assert!(weak.end_if_stalled(Instant::now()));
    assert!(
        !weak.end_if_stalled(Instant::now()),
        "the cause is reported once"
    );
    assert_eq!(tx.push(b"c"), Err(Refusal::Closed));
}

// ----- probes (ignored: they print) -----------------------------------------------------------------

fn rss_kib() -> usize {
    std::fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|s| s.split_whitespace().nth(1)?.parse::<usize>().ok())
        .map(|pages| pages * 4)
        .unwrap_or(0)
}

/// What a queue that is never drained holds for one message shape, in a process of its own
/// (`QA_SHAPE=mouse|key|audio|tiny|big cargo test ... qa_probe_the_memory_of_a_held_queue --
/// --ignored --nocapture`): the held messages, the bytes the queue counts, the resident growth per
/// held message, and the capacity of the deque.
#[test]
#[ignore = "probe: prints the resident memory per held message; one shape per process (QA_SHAPE)"]
fn qa_probe_the_memory_of_a_held_queue() {
    let shape = std::env::var("QA_SHAPE").unwrap_or_else(|_| "key".to_owned());
    let message: Vec<u8> = match shape.as_str() {
        "mouse" => br#"{"type":"mousemove","x":321,"y":7}"#.to_vec(),
        "key" => br#"{"type":"keydown","key":"a","code":"KeyA"}"#.to_vec(),
        "audio" => {
            let mut a = vec![0x02u8];
            a.resize(961, 7);
            a
        }
        "tiny" => vec![0x02u8],
        "big" => {
            let mut a = vec![0x02u8];
            a.resize(MESSAGE_LIMIT, 7);
            a
        }
        other => panic!("unknown shape {other}"),
    };
    let (tx, rx) = channel();
    // warm the allocator with a throwaway queue so the figure is the queue's, not the first-use
    {
        let (t, _r) = channel();
        for _ in 0..1000 {
            let _ = t.push(&message); // refused when the shape fills the budget: fine
        }
    }
    let before = rss_kib();
    let mut held = 0usize;
    // a mouse move merges for ever (it is never refused): 300 000 of them stand for "a flood"
    let mut sent = 0usize;
    while tx.push(&message).is_ok() {
        sent += 1;
        if sent > 300_000 {
            break;
        }
    }
    held += tx.len();
    let after = rss_kib();
    let capacity = tx.0.lock().items.capacity();
    println!(
        "QA-MEM {shape}: {} B/message, held {held} ({} KiB counted), rss +{} KiB = {:.1} B/held message, deque capacity {capacity} x {} B",
        message.len(),
        tx.bytes() / 1024,
        after.saturating_sub(before),
        (after.saturating_sub(before) * 1024) as f64 / held.max(1) as f64,
        std::mem::size_of::<Item>(),
    );
    // after the receiver is dropped the items are freed (the deque's buffer goes with the state)
    drop(rx);
    println!(
        "QA-MEM {shape}: after the receiver dropped: len {}",
        tx.len()
    );
}

/// The cost of a push while the queue is deep, by message shape: the push parses the message as JSON
/// under the queue's lock (`is_mouse_move`), so a large JSON move costs a parse of its whole size.
#[test]
#[ignore = "probe: prints the cost of a push per shape while the queue is deep"]
fn qa_probe_the_cost_of_a_push_while_deep() {
    fn run(name: &str, message: &[u8], n: usize) {
        let (tx, rx) = channel();
        for i in 0..COALESCE_DEPTH + 10 {
            tx.push(format!(r#"{{"type":"keydown","key":"a","code":"K{i}"}}"#).as_bytes())
                .unwrap();
        }
        let started = std::time::Instant::now();
        for _ in 0..n {
            let _ = tx.push(message);
        }
        let per = started.elapsed().as_nanos() as f64 / n as f64;
        println!(
            "QA-COST {name}: {} B, {:.0} ns per push while deep",
            message.len(),
            per
        );
        drop(rx);
    }
    run("move", br#"{"type":"mousemove","x":321,"y":7}"#, 20_000);
    run(
        "key",
        br#"{"type":"keydown","key":"a","code":"KeyA"}"#,
        20_000,
    );
    let mut audio = vec![0x02u8];
    audio.resize(961, 7);
    run("audio 961 B", &audio, 20_000);
    let pad = "A".repeat(MESSAGE_LIMIT - 60);
    let big_move = format!(r#"{{"type":"mousemove","x":1,"y":2,"pad":"{pad}"}}"#);
    assert!(big_move.len() <= MESSAGE_LIMIT);
    run("a 64 KiB JSON move", big_move.as_bytes(), 2_000);
    let deep_json = format!("{}{}", "[".repeat(100), "]".repeat(100));
    run("100-deep JSON array", deep_json.as_bytes(), 20_000);
}
