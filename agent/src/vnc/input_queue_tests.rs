//! VEZHA-26 E-STALL-2: the input queue of a bridge, on its own (no socket, no session).
//!
//! Every limit is tested at its boundary, and every time that matters runs on tokio's PAUSED clock
//! (`start_paused`): the stall is measured with `advance`, never with a wait. A test that pushes and
//! takes on one runtime reads one clock, so the boundaries are exact. The tests of the same limits
//! through the manager and against a real parked socket are in `rdp_estall2_tests.rs`.
//!
//! What these tests are the killers of (planted mutations, TESTING.md `## VEZHA-26 E-STALL-2`):
//! no stall limit, a limit on the message count only (no byte count), a full queue that DROPS
//! instead of refusing, coalescing that merges keys.

use super::*;
use std::time::Duration;

fn mouse_move(x: u32) -> Vec<u8> {
    format!(r#"{{"type":"mousemove","x":{x},"y":7}}"#).into_bytes()
}

fn key(down: bool, code: &str) -> Vec<u8> {
    let ty = if down { "keydown" } else { "keyup" };
    format!(r#"{{"type":"{ty}","key":"a","code":"{code}"}}"#).into_bytes()
}

fn audio(len: usize) -> Vec<u8> {
    let mut chunk = vec![0x02u8];
    chunk.resize(len, 9);
    chunk
}

/// Everything waiting, in order.
fn drain(rx: &mut InputRx) -> Vec<Vec<u8>> {
    std::iter::from_fn(|| rx.try_recv().ok()).collect()
}

/// A queue that has a bridge on it (the bridge has asked for input once, on an empty queue: so
/// every stamp of the queue comes from a push).
fn serving() -> (InputTx, InputRx) {
    let (tx, mut rx) = channel();
    assert!(rx.try_recv().is_err());
    (tx, rx)
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

// ----- the constants ----------------------------------------------------------------------------

#[test]
fn the_limits_are_the_decided_ones() {
    assert_eq!(STALL_LIMIT, Duration::from_secs(30));
    assert_eq!(BACKLOG_MESSAGES, 65_536);
    assert_eq!(BACKLOG_BYTES, 8 * 1024 * 1024);
    assert_eq!(MESSAGE_LIMIT, 64 * 1024);
    let production = Limits::production();
    assert_eq!(production.stall, STALL_LIMIT);
    assert_eq!(production.messages, BACKLOG_MESSAGES);
    assert_eq!(production.bytes, BACKLOG_BYTES);
    assert_eq!(production.message, MESSAGE_LIMIT);
    assert_eq!(production.coalesce_from, Some(COALESCE_DEPTH));
    assert_eq!(Limits::exact().coalesce_from, None);
    assert_eq!(Limits::exact().stall, Duration::MAX);
    assert_eq!(Limits::exact().messages, BACKLOG_MESSAGES);
    assert_eq!(Limits::exact().bytes, BACKLOG_BYTES);
    assert_eq!(Limits::exact().message, MESSAGE_LIMIT);
    // the watchdog looks well inside the limit
    assert!(WATCH_EVERY * 10 <= STALL_LIMIT);
}

// ----- the stall, on the paused clock ------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn a_queue_that_is_waited_on_for_the_stall_limit_is_stalled_and_not_before() {
    let (tx, _rx) = serving();
    let weak = tx.downgrade();
    assert_eq!(weak.watch(Instant::now()), Watch::Healthy, "empty");
    tx.push(b"x").unwrap();
    assert_eq!(weak.watch(Instant::now()), Watch::Healthy);
    tokio::time::advance(STALL_LIMIT - ms(1)).await;
    assert_eq!(weak.watch(Instant::now()), Watch::Healthy, "1 ms short");
    tokio::time::advance(ms(1)).await;
    assert_eq!(
        weak.watch(Instant::now()),
        Watch::Stalled,
        "exactly the limit"
    );
    tokio::time::advance(Duration::from_secs(3600)).await;
    assert_eq!(weak.watch(Instant::now()), Watch::Stalled);
}

#[tokio::test(start_paused = true)]
async fn an_empty_queue_never_stalls_however_long_it_waits() {
    let (tx, _rx) = serving();
    let weak = tx.downgrade();
    tokio::time::advance(Duration::from_secs(24 * 3600)).await;
    assert_eq!(weak.watch(Instant::now()), Watch::Healthy);
}

/// The clock counts from the OLDEST wait: more input pushed behind the first message does not
/// restart it (a viewer that keeps sending must not keep a stalled bridge alive).
#[tokio::test(start_paused = true)]
async fn pushing_more_does_not_restart_the_stall_clock() {
    let (tx, _rx) = serving();
    let weak = tx.downgrade();
    tx.push(b"a").unwrap();
    for _ in 0..29 {
        tokio::time::advance(Duration::from_secs(1)).await;
        tx.push(b"b").unwrap();
        assert_eq!(weak.watch(Instant::now()), Watch::Healthy);
    }
    tokio::time::advance(Duration::from_secs(1)).await;
    tx.push(b"c").unwrap();
    assert_eq!(
        weak.watch(Instant::now()),
        Watch::Stalled,
        "30 s after the first"
    );
}

/// Every message the bridge takes restarts the clock, so a slow bridge is not a stalled one.
#[tokio::test(start_paused = true)]
async fn a_message_taken_restarts_the_stall_clock() {
    let (tx, mut rx) = serving();
    let weak = tx.downgrade();
    for _ in 0..4 {
        tx.push(b"m").unwrap();
    }
    for _ in 0..3 {
        tokio::time::advance(STALL_LIMIT - ms(1)).await;
        assert_eq!(weak.watch(Instant::now()), Watch::Healthy);
        assert_eq!(rx.try_recv().unwrap(), b"m");
        // something is still waiting and its wait starts now
        assert_eq!(weak.watch(Instant::now()), Watch::Healthy);
    }
    // the last one is taken: nothing waits any more
    tokio::time::advance(STALL_LIMIT * 2).await;
    assert_eq!(
        weak.watch(Instant::now()),
        Watch::Stalled,
        "the last message waited"
    );
    assert_eq!(rx.try_recv().unwrap(), b"m");
    tokio::time::advance(STALL_LIMIT * 2).await;
    assert_eq!(weak.watch(Instant::now()), Watch::Healthy, "empty again");
}

/// A bridge that has not asked for input yet (it is still connecting; its own limits end it) is
/// not stalled by input that waits for it; the clock starts when it first asks.
#[tokio::test(start_paused = true)]
async fn the_stall_clock_starts_when_the_bridge_first_asks_for_input() {
    let (tx, mut rx) = channel();
    let weak = tx.downgrade();
    tx.push(b"early").unwrap();
    tokio::time::advance(Duration::from_secs(3600)).await;
    assert_eq!(weak.watch(Instant::now()), Watch::Healthy, "not asked yet");
    // the first ask takes the first message; the second one waits from now
    tx.push(b"second").unwrap();
    assert_eq!(rx.try_recv().unwrap(), b"early");
    tokio::time::advance(STALL_LIMIT - ms(1)).await;
    assert_eq!(weak.watch(Instant::now()), Watch::Healthy);
    tokio::time::advance(ms(1)).await;
    assert_eq!(weak.watch(Instant::now()), Watch::Stalled);
}

#[tokio::test(start_paused = true)]
async fn a_first_ask_on_a_queue_that_filled_while_connecting_starts_its_clock_then() {
    let (tx, mut rx) = channel();
    let weak = tx.downgrade();
    tx.push(b"1").unwrap();
    tx.push(b"2").unwrap();
    tokio::time::advance(Duration::from_secs(600)).await;
    assert_eq!(rx.try_recv().unwrap(), b"1");
    tokio::time::advance(STALL_LIMIT - ms(1)).await;
    assert_eq!(weak.watch(Instant::now()), Watch::Healthy);
    tokio::time::advance(ms(1)).await;
    assert_eq!(weak.watch(Instant::now()), Watch::Stalled);
}

#[tokio::test(start_paused = true)]
async fn a_queue_that_ended_or_lost_its_bridge_is_gone_for_the_watchdog() {
    let (tx, rx) = serving();
    let weak = tx.downgrade();
    tx.push(b"x").unwrap();
    tokio::time::advance(STALL_LIMIT).await;
    assert_eq!(weak.watch(Instant::now()), Watch::Stalled);
    // the first caller ends it, the second finds it ended: one report per cause
    assert!(weak.end());
    assert!(!weak.end());
    assert_eq!(weak.watch(Instant::now()), Watch::Gone);
    assert_eq!(tx.push(b"y"), Err(Refusal::Closed));
    drop(rx);

    let (tx, rx) = serving();
    let weak = tx.downgrade();
    drop(rx);
    assert_eq!(
        weak.watch(Instant::now()),
        Watch::Gone,
        "the bridge dropped its end"
    );
    assert!(!weak.end());

    let (tx, _rx) = serving();
    let weak = tx.downgrade();
    drop(tx);
    assert_eq!(weak.watch(Instant::now()), Watch::Gone, "no sender left");
}

// ----- the backstop: bytes AND messages -----------------------------------------------------------

#[test]
fn the_bytes_waiting_are_counted_not_only_the_messages() {
    let (tx, mut rx) = channel();
    // 128 messages of exactly 64 KiB are exactly 8 MiB: far fewer messages than the count backstop
    let chunk = audio(MESSAGE_LIMIT);
    assert_eq!(chunk.len(), 64 * 1024);
    for i in 0..128 {
        assert_eq!(tx.push(&chunk), Ok(Accepted::Queued), "message {i}");
    }
    assert_eq!(tx.bytes(), BACKLOG_BYTES);
    assert_eq!(tx.len(), 128);
    // the next byte over the budget is refused, with 129 messages waiting of a budget of 65 536
    assert_eq!(tx.push(b"x"), Err(Refusal::Backlog));
    // and the queue kept all it had, in order: a full queue refuses, it does not drop
    assert_eq!(drain(&mut rx).len(), 128);
}

#[test]
fn the_bytes_budget_frees_as_messages_are_taken() {
    let (tx, mut rx) = channel();
    let chunk = audio(MESSAGE_LIMIT);
    for _ in 0..128 {
        tx.push(&chunk).unwrap();
    }
    assert_eq!(rx.try_recv().unwrap().len(), MESSAGE_LIMIT);
    assert_eq!(tx.bytes(), BACKLOG_BYTES - MESSAGE_LIMIT);
    assert_eq!(
        tx.push(&chunk),
        Ok(Accepted::Queued),
        "the freed budget is usable"
    );
    assert_eq!(tx.push(b"x"), Err(Refusal::Backlog));
}

#[test]
fn more_than_the_message_backstop_is_refused() {
    let (tx, mut rx) = channel();
    for i in 0..BACKLOG_MESSAGES {
        // one byte each (not mouse moves: nothing is merged), 64 KiB of bytes in all
        assert_eq!(tx.push(&[0x02]), Ok(Accepted::Queued), "message {i}");
    }
    assert_eq!(tx.len(), BACKLOG_MESSAGES);
    assert_eq!(tx.push(&[0x02]), Err(Refusal::Backlog));
    assert_eq!(
        drain(&mut rx).len(),
        BACKLOG_MESSAGES,
        "nothing was dropped"
    );
}

#[test]
fn a_refusal_ends_the_queue_for_good_and_is_reported_once() {
    let (tx, mut rx) = channel();
    tx.push(b"kept").unwrap();
    let big = vec![0x02u8; MESSAGE_LIMIT + 1];
    assert_eq!(tx.push(&big), Err(Refusal::TooLarge));
    // the same cause again, and every other push, is `Closed`: the manager ends the session once
    assert_eq!(tx.push(&big), Err(Refusal::Closed));
    assert_eq!(tx.push(b"later"), Err(Refusal::Closed));
    assert_eq!(rx.try_recv().unwrap(), b"kept");
    assert!(rx.try_recv().is_err());
}

#[test]
fn a_message_over_the_cap_is_refused_before_it_is_queued() {
    let (tx, mut rx) = channel();
    assert_eq!(
        tx.push(&audio(MESSAGE_LIMIT)),
        Ok(Accepted::Queued),
        "exactly the cap"
    );
    assert_eq!(tx.push(&audio(MESSAGE_LIMIT + 1)), Err(Refusal::TooLarge));
    assert_eq!(tx.len(), 1);
    assert_eq!(
        tx.bytes(),
        MESSAGE_LIMIT,
        "the refused message is not counted"
    );
    assert_eq!(drain(&mut rx).len(), 1);
}

#[test]
fn a_full_queue_does_not_drop_a_queued_key_up_to_make_room() {
    let (tx, mut rx) = channel();
    tx.push(&key(true, "KeyA")).unwrap();
    tx.push(&key(false, "KeyA")).unwrap();
    let chunk = audio(MESSAGE_LIMIT);
    let mut refused = None;
    for _ in 0..200 {
        match tx.push(&chunk) {
            Ok(_) => {}
            Err(e) => {
                refused = Some(e);
                break;
            }
        }
    }
    assert_eq!(refused, Some(Refusal::Backlog));
    let all = drain(&mut rx);
    assert_eq!(all[0], key(true, "KeyA"));
    assert_eq!(
        all[1],
        key(false, "KeyA"),
        "the key-up is still the second message"
    );
}

// ----- coalescing ---------------------------------------------------------------------------------

/// Push `n` mouse moves with distinct positions; returns how many were queued, how many merged.
fn push_moves(tx: &InputTx, from: u32, n: u32) -> (usize, usize) {
    let (mut queued, mut merged) = (0, 0);
    for x in from..from + n {
        match tx.push(&mouse_move(x)).unwrap() {
            Accepted::Queued => queued += 1,
            Accepted::Coalesced => merged += 1,
        }
    }
    (queued, merged)
}

#[test]
fn mouse_moves_are_not_merged_while_the_queue_is_shallow() {
    let (tx, mut rx) = channel();
    // the queue reaches the depth with the moves it takes in: the first COALESCE_DEPTH + 1 are
    // all queued (the last one is queued at depth COALESCE_DEPTH and is the first mergeable)
    let (queued, merged) = push_moves(&tx, 0, COALESCE_DEPTH as u32 + 1);
    assert_eq!((queued, merged), (COALESCE_DEPTH + 1, 0));
    let got = drain(&mut rx);
    assert_eq!(got.len(), COALESCE_DEPTH + 1);
    for (i, m) in got.iter().enumerate() {
        assert_eq!(*m, mouse_move(i as u32));
    }
}

#[test]
fn a_deep_queue_keeps_only_the_last_of_consecutive_mouse_moves() {
    let (tx, mut rx) = channel();
    let flood = 20_000u32;
    let (queued, merged) = push_moves(&tx, 0, flood);
    // depth stops growing a few hundred in; every other move replaced the one before it
    assert_eq!(queued, COALESCE_DEPTH + 1);
    assert_eq!(merged, flood as usize - queued);
    assert_eq!(tx.len(), COALESCE_DEPTH + 1);
    let got = drain(&mut rx);
    // the order is kept and the LAST position wins
    assert_eq!(got.last().unwrap(), &mouse_move(flood - 1));
    let xs: Vec<u32> = got
        .iter()
        .map(|m| {
            let v: serde_json::Value = serde_json::from_slice(m).unwrap();
            v["x"].as_u64().unwrap() as u32
        })
        .collect();
    assert!(
        xs.windows(2).all(|w| w[0] < w[1]),
        "the order of the moves is kept"
    );
    assert_eq!(xs[0], 0, "the head of the queue is untouched");
}

/// The byte counter follows a merge (the new move is longer than the one it replaces: `9` to `10`,
/// `99` to `100`), so the budget is never over- or under-counted.
#[test]
fn merging_keeps_the_byte_count_exact() {
    let (tx, mut rx) = channel();
    push_moves(&tx, 0, 1000);
    let counted = tx.bytes();
    let held: usize = drain(&mut rx).iter().map(Vec::len).sum();
    assert_eq!(counted, held);
    assert_eq!(tx.bytes(), 0, "everything was taken");
}

/// A key is never merged, even between mouse moves of a deep queue, and neither are the moves on
/// the two sides of a key.
#[test]
fn keys_are_never_merged_and_a_key_splits_a_run_of_moves() {
    let (tx, mut rx) = channel();
    push_moves(&tx, 0, COALESCE_DEPTH as u32 + 50); // deep, ends in a merged move
    let before = tx.len();
    // keydown, a run of moves, keyup, a run of moves
    assert_eq!(tx.push(&key(true, "KeyA")), Ok(Accepted::Queued));
    let (q1, m1) = push_moves(&tx, 5_000, 100);
    assert_eq!(tx.push(&key(false, "KeyA")), Ok(Accepted::Queued));
    let (q2, m2) = push_moves(&tx, 6_000, 100);
    // the first move after a key is queued (the last thing in the queue was a key), the rest merge
    assert_eq!((q1, m1), (1, 99));
    assert_eq!((q2, m2), (1, 99));
    assert_eq!(tx.len(), before + 2 + 2);
    let got = drain(&mut rx);
    let tail: Vec<&Vec<u8>> = got[got.len() - 4..].iter().collect();
    assert_eq!(*tail[0], key(true, "KeyA"));
    assert_eq!(*tail[1], mouse_move(5_099), "the last of the first run");
    assert_eq!(*tail[2], key(false, "KeyA"));
    assert_eq!(*tail[3], mouse_move(6_099), "the last of the second run");
}

/// Held keys of a deep queue are all delivered: down, up, down, up ... with no move between.
#[test]
fn a_deep_queue_delivers_every_key_event_of_a_burst() {
    let (tx, mut rx) = channel();
    push_moves(&tx, 0, 2_000); // deep
    for i in 0..1_000 {
        let code = ["KeyA", "KeyB", "ShiftLeft"][i % 3];
        tx.push(&key(true, code)).unwrap();
        tx.push(&key(false, code)).unwrap();
    }
    let got = drain(&mut rx);
    let keys: Vec<&Vec<u8>> = got
        .iter()
        .filter(|m| !m.starts_with(b"{\"type\":\"mousemove\""))
        .collect();
    assert_eq!(keys.len(), 2_000, "not one key event was merged away");
    for (i, m) in keys.iter().enumerate() {
        let code = ["KeyA", "KeyB", "ShiftLeft"][(i / 2) % 3];
        assert_eq!(**m, key(i % 2 == 0, code));
    }
}

#[test]
fn audio_chunks_wheel_and_buttons_are_never_merged() {
    let (tx, mut rx) = channel();
    push_moves(&tx, 0, 1_000); // deep
    let wheel = br#"{"type":"wheel","x":3,"y":4,"dx":0,"dy":100}"#.to_vec();
    let down = br#"{"type":"mousedown","x":3,"y":4,"button":0}"#.to_vec();
    let up = br#"{"type":"mouseup","x":3,"y":4,"button":0}"#.to_vec();
    for m in [&wheel, &wheel, &down, &up, &down, &up] {
        assert_eq!(tx.push(m), Ok(Accepted::Queued));
    }
    for _ in 0..50 {
        assert_eq!(tx.push(&audio(961)), Ok(Accepted::Queued), "an audio chunk");
    }
    let got = drain(&mut rx);
    let n = got.len();
    assert_eq!(
        &got[n - 56..n - 50],
        &[wheel.clone(), wheel, down.clone(), up.clone(), down, up]
    );
    assert!(got[n - 50..].iter().all(|m| m.len() == 961));
}

#[test]
fn a_message_that_only_looks_like_a_move_is_not_merged() {
    let (tx, mut rx) = channel();
    push_moves(&tx, 0, 1_000); // deep, a move last
                               // not JSON, wrong type, a key whose text mentions mousemove: all queued as they are
    let odd: [&[u8]; 3] = [
        b"mousemove",
        br#"{"type":"keydown","key":"mousemove","code":"KeyM"}"#,
        br#"{"type":"mousemoved","x":1,"y":2}"#,
    ];
    for m in odd {
        assert_eq!(tx.push(m), Ok(Accepted::Queued));
        assert_eq!(tx.push(m), Ok(Accepted::Queued), "twice in a row");
    }
    let got = drain(&mut rx);
    assert_eq!(got.len(), COALESCE_DEPTH + 1 + 6);
}

#[test]
fn the_exact_limits_never_merge() {
    let (tx, mut rx) = channel_with(Limits::exact());
    let (queued, merged) = push_moves(&tx, 0, 5_000);
    assert_eq!((queued, merged), (5_000, 0));
    assert_eq!(drain(&mut rx).len(), 5_000);
}

// ----- the channel itself -------------------------------------------------------------------------

#[tokio::test]
async fn recv_delivers_in_order_then_the_end_when_the_senders_are_gone() {
    let (tx, mut rx) = channel();
    let tx2 = tx.clone();
    tx.push(b"1").unwrap();
    tx2.push(b"2").unwrap();
    drop(tx);
    assert_eq!(rx.recv().await.unwrap(), b"1");
    drop(tx2);
    assert_eq!(rx.recv().await.unwrap(), b"2");
    assert_eq!(rx.recv().await, None);
}

#[tokio::test]
async fn recv_wakes_for_a_push_and_for_the_last_sender_going() {
    let (tx, mut rx) = channel();
    let waiting = tokio::spawn(async move {
        let first = rx.recv().await;
        let second = rx.recv().await;
        (first, second)
    });
    tokio::task::yield_now().await;
    tx.push(b"now").unwrap();
    tokio::task::yield_now().await;
    drop(tx);
    let (first, second) = waiting.await.unwrap();
    assert_eq!(first.unwrap(), b"now");
    assert_eq!(second, None);
}

/// `recv` sits in a `select!` of the session loop: a branch that loses must not lose a message.
#[tokio::test]
async fn recv_is_cancel_safe() {
    let (tx, mut rx) = channel();
    for round in 0..50u32 {
        {
            let waiting = rx.recv();
            tokio::pin!(waiting);
            assert!(
                futures::poll!(waiting.as_mut()).is_pending(),
                "empty: it waits"
            );
            tx.push(&mouse_move(round)).unwrap();
            // dropped here, woken but never polled again (what a `select!` that lost does)
        }
        assert_eq!(rx.recv().await.unwrap(), mouse_move(round), "round {round}");
    }
}

#[test]
fn the_receiver_dropping_frees_the_queue_and_closes_it() {
    let (tx, rx) = channel();
    tx.push(&audio(1000)).unwrap();
    assert_eq!(tx.bytes(), 1000);
    drop(rx);
    assert_eq!(tx.len(), 0);
    assert_eq!(tx.bytes(), 0);
    assert_eq!(tx.push(b"x"), Err(Refusal::Closed));
}

#[test]
fn a_weak_handle_identifies_its_own_channel_and_does_not_keep_it_open() {
    let (tx, rx) = channel();
    let (other, _other_rx) = channel();
    let weak = tx.downgrade();
    assert!(weak.points_to(&tx));
    assert!(!weak.points_to(&other));
    let upgraded = weak.upgrade().expect("a sender exists");
    assert!(upgraded.same_channel(&tx));
    assert!(!upgraded.same_channel(&other));
    drop(upgraded);
    // the weak handle did not count as a sender: the stream ends with the real ones
    let mut rx = rx;
    drop(tx);
    assert!(weak.upgrade().is_none());
    assert_eq!(rx.try_recv(), Err(TryRecvError::Disconnected));
}

// VEZHA-26 E-STALL-2 QA: the oracle, the producers and the probes (a child, so it reuses the helpers above).
#[path = "input_queue_qa_tests.rs"]
mod qa;
