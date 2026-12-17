//! VEZHA-26 E-VIEW-5: the findings of the E-STALL-2 QA that are in `rdp.rs` and the queue it feeds.
//!
//! * F5: the microphone packet size is announced by the RDP SERVER and the viewer sends one message
//!   of `1 + packet_size` bytes per packet; the viewer accepts a size up to 65 536, which is over the
//!   queue's single-message limit and used to end a healthy session with `input_too_large` on the
//!   first microphone chunk. The announcement to the viewer is capped; the server still gets packets
//!   of the size it asked for. Played here with a server that announces 64 KiB and 1 MiB (and
//!   more, and less), through the real `MicIn::open`, the production queue limits, the real
//!   `InputState::handle` and `MicState`.
//! * F4: a mouse move is classified before the queue's lock is taken (a text pin on the order in
//!   `enqueue`, and the behaviour the order must not change).
//! * F2 at the manager: the watchdog decides with `end_if_stalled`.
//!
//! No clock decides anything; the stall tests run on a paused one.

use super::input_queue::{Accepted, Refusal};
use super::*;

fn status_of(frame: &[u8]) -> serde_json::Value {
    assert_eq!(frame[0], TAG_STATUS, "a status frame");
    serde_json::from_slice(&frame[1..]).expect("status json")
}

/// The sizes of the packets that reached the server's sink.
type SentPackets = Arc<Mutex<Vec<usize>>>;

/// Open the microphone the way the RDP server does, with `server_packet_size`, and return what the
/// viewer is told (`packet_size` of `mic_open`) and the packets that reach the server's sink.
fn open_mic(server_packet_size: usize) -> (usize, Arc<Mutex<MicState>>, SentPackets) {
    let (tx, mut rx) = mpsc::channel(8);
    let out = Out::new(tx, "s".to_owned(), CancellationToken::new());
    let state = Arc::new(Mutex::new(MicState::default()));
    let mut mic = MicIn {
        formats: pcm_formats(),
        state: state.clone(),
        out,
    };
    let fmt = pcm_formats()[0].clone();
    let sent = Arc::new(Mutex::new(Vec::<usize>::new()));
    let s = sent.clone();
    assert_eq!(
        mic.open(
            &fmt,
            &fmt,
            server_packet_size,
            Box::new(move |p| s.lock().unwrap().push(p.len())),
        ),
        0
    );
    let frame = match rx.try_recv().expect("mic_open").payload {
        Some(agent_to_server::Payload::VncData(d)) => d.data,
        other => panic!("unexpected payload: {other:?}"),
    };
    let status = status_of(&frame);
    assert_eq!(status["type"], "mic_open");
    let announced = status["packet_size"].as_u64().expect("packet_size") as usize;
    (announced, state, sent)
}

/// The viewer's side of F5, as `onMicSamples` does it: one message `[TAG_AUDIO] + PCM` of exactly
/// the announced size, pushed into the production queue, taken out by the bridge, parsed by
/// `InputState::handle` and fed to `MicState`.
fn viewer_sends_chunks(
    announced: usize,
    chunks: usize,
    state: &Arc<Mutex<MicState>>,
) -> Vec<Result<Accepted, Refusal>> {
    let (tx, mut rx) = input_queue::channel();
    let mut input = InputState {
        db: Database::new(),
        width: 1920,
        height: 1080,
    };
    let mut results = Vec::new();
    for _ in 0..chunks {
        let mut message = vec![0u8; 1 + announced];
        message[0] = TAG_AUDIO;
        results.push(tx.push(&message));
        while let Ok(taken) = rx.try_recv() {
            if let InputAction::Mic(pcm) = input.handle(&taken) {
                state.lock().unwrap().push(&pcm);
            }
        }
    }
    results
}

/// F5: whatever size the server announces (64 KiB, 1 MiB, the whole range up to a few MiB), the size
/// the VIEWER is told fits the queue's single-message limit together with its tag, is whole stereo
/// samples, and no message of that size is refused: the session is not ended by its own microphone.
#[test]
fn a_server_that_announces_a_big_mic_packet_does_not_end_the_session() {
    for server in [
        65_535usize,
        65_536,
        65_537,
        100_000,
        1_048_576,
        4 * 1_048_576,
    ] {
        let (announced, state, _sent) = open_mic(server);
        assert!(
            announced >= 64,
            "{server}: the viewer rejects under 64 bytes"
        );
        assert!(
            announced < input_queue::MESSAGE_LIMIT,
            "{server}: the viewer would send {} bytes per message, over the limit",
            1 + announced
        );
        assert_eq!(announced % 4, 0, "{server}: whole stereo samples");
        let results = viewer_sends_chunks(announced, 3, &state);
        assert!(
            results.iter().all(|r| *r == Ok(Accepted::Queued)),
            "{server}: a microphone chunk was refused: {results:?}"
        );
    }
}

/// The failure that F5 describes, as it was: the viewer sends `1 + packet_size` bytes of a server
/// that announced 64 KiB, and the queue refuses it for good (this is the contrast the capped
/// announcement avoids; it also pins the limit the cap is derived from).
#[test]
fn an_uncapped_64_kib_chunk_would_have_been_refused_by_the_queue() {
    let (tx, _rx) = input_queue::channel();
    let mut message = vec![0u8; 1 + 65_536];
    message[0] = TAG_AUDIO;
    assert_eq!(tx.push(&message), Err(Refusal::TooLarge));
}

/// The server still gets ITS packet size: the capped chunks are re-chunked by `MicState` into packets
/// of exactly what the server asked for (64 KiB, 1 MiB), none lost, none larger.
#[test]
fn the_server_still_gets_packets_of_the_size_it_asked_for() {
    for server in [65_536usize, 1_048_576] {
        let (announced, state, sent) = open_mic(server);
        assert!(announced < server, "{server}: the announcement was capped");
        // enough viewer chunks for exactly two server packets (and a remainder)
        let chunks = (2 * server) / announced + 1;
        let results = viewer_sends_chunks(announced, chunks, &state);
        assert!(results.iter().all(|r| r.is_ok()), "{results:?}");
        let sent = sent.lock().unwrap().clone();
        assert_eq!(sent, vec![server, server], "{server}: {sent:?}");
    }
}

/// Sizes that already fit are announced as they are (the golden fixture's 3200, the largest that
/// fits, and the boundary just over it).
#[test]
fn a_size_that_fits_is_announced_unchanged() {
    for server in [64usize, 3200, 4096, MIC_CHUNK_MAX] {
        let (announced, _state, _sent) = open_mic(server);
        assert_eq!(announced, server);
    }
    let (announced, _state, _sent) = open_mic(MIC_CHUNK_MAX + 1);
    assert_eq!(announced, MIC_CHUNK_MAX);
}

/// The cap is derived from the queue's limit and is the largest whole-sample chunk under it.
#[test]
fn the_cap_is_the_largest_whole_sample_chunk_that_fits_with_its_tag() {
    // (through `black_box`: the cap is a constant, and a plain assertion on constants is a lint)
    let cap = std::hint::black_box(MIC_CHUNK_MAX);
    let limit = std::hint::black_box(input_queue::MESSAGE_LIMIT);
    assert!(cap < limit, "the tag and the chunk fit the limit");
    assert!(cap + 4 >= limit, "a whole sample more would not");
    assert_eq!(cap % 4, 0);
}

// ----- F4: the classification happens before the lock ------------------------------------------------

/// `enqueue` classifies the message BEFORE it takes the queue's lock (the bridge takes messages out
/// under the same lock; a 64 KiB JSON message costs hundreds of microseconds to parse). Pinned on the
/// text: the call comes before the lock in the body of `enqueue`, and no `is_mouse_move` call is left
/// after it.
#[test]
fn a_message_is_classified_before_the_queue_lock_is_taken() {
    // (a checkout with `core.autocrlf=true` holds CRLF: the end marker below is a line break, so the text is read as LF)
    let text = include_str!("input_queue.rs").replace("\r\n", "\n");
    let body_start = text.find("fn enqueue(").expect("enqueue");
    let body = &text[body_start..];
    let body = &body[..body.find("\n    }\n").expect("end of enqueue")];
    let classify = body.find("is_mouse_move(").expect("enqueue classifies");
    let lock = body.find("self.0.lock()").expect("enqueue locks");
    assert!(
        classify < lock,
        "the message is classified after the queue lock is taken"
    );
    // and a message over the cap is never parsed (it is refused under the lock, not classified)
    let size_check = body
        .find("data.len() <= limits.message")
        .expect("the size is looked at");
    assert!(
        size_check < classify,
        "a message over the cap is parsed before it is refused"
    );
    assert_eq!(
        body.matches("is_mouse_move(").count(),
        1,
        "a second classification (under the lock?)"
    );
}

/// What the order must not change: while the queue is deep a move replaces the move before it, a
/// move behind a key does not, and a message over the cap is refused without being parsed (it is not
/// JSON, so a parse would fail quietly; the refusal is what is asserted).
#[test]
fn classifying_early_changes_nothing_about_what_is_merged() {
    let (tx, _rx) = input_queue::channel();
    for i in 0..input_queue::COALESCE_DEPTH {
        tx.push(format!(r#"{{"type":"keydown","key":"a","code":"K{i}"}}"#).as_bytes())
            .unwrap();
    }
    let mv = |x: u32| format!(r#"{{"type":"mousemove","x":{x},"y":1}}"#);
    assert_eq!(tx.push(mv(1).as_bytes()), Ok(Accepted::Queued)); // behind a key
    assert_eq!(tx.push(mv(2).as_bytes()), Ok(Accepted::Coalesced)); // behind a move
    assert_eq!(tx.len(), input_queue::COALESCE_DEPTH + 1);
    let huge = vec![b'{'; input_queue::MESSAGE_LIMIT + 1];
    assert_eq!(tx.push(&huge), Err(Refusal::TooLarge));
}

// ----- F2 at the manager: the watchdog uses the one-lock decision ----------------------------------------

#[test]
fn the_watchdog_ends_a_queue_only_through_the_one_lock_decision() {
    // (read as LF: the end marker below is a line break, and a Windows checkout may hold CRLF)
    let text = include_str!("mod.rs").replace("\r\n", "\n");
    let start = text.find("async fn watch_input_stall(").expect("watchdog");
    let body = &text[start..];
    let body = &body[..body.find("\n}\n").expect("end of the watchdog")];
    assert!(
        body.contains("bridge.end_if_stalled(Instant::now())"),
        "the watchdog does not decide with `end_if_stalled`"
    );
    assert!(
        !body.contains("bridge.end()"),
        "the watchdog ends the queue with the unconditional `end()` again"
    );
}

/// PROBE (F4, by hand: `--ignored --nocapture`): how long the BRIDGE waits for the queue's lock while
/// the viewer pushes 64 KiB JSON mouse moves into a deep queue. The bridge's `try_recv` is timed in
/// one thread, the producer pushes in another; the consumer puts every message back (as a key
/// event) so the queue stays deep. With the parse under the lock the worst wait is about one parse
/// (hundreds of microseconds in debug); classified before the lock it is the length of a few
/// instructions. Printed, not asserted: a threshold on a clock is not a test.
#[test]
#[ignore = "probe: prints the bridge's wait for the queue lock while a deep queue is pushed 64 KiB moves"]
fn probe_the_wait_of_the_bridge_while_a_deep_queue_is_pushed_big_moves() {
    let (tx, mut rx) = input_queue::channel();
    for i in 0..input_queue::COALESCE_DEPTH + 10 {
        tx.push(format!(r#"{{"type":"keydown","key":"a","code":"K{i}"}}"#).as_bytes())
            .unwrap();
    }
    let pad = "A".repeat(input_queue::MESSAGE_LIMIT - 60);
    let big_move = format!(r#"{{"type":"mousemove","x":1,"y":2,"pad":"{pad}"}}"#);
    assert!(big_move.len() <= input_queue::MESSAGE_LIMIT);
    let running = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let producer = {
        let (tx, running) = (tx.clone(), running.clone());
        std::thread::spawn(move || {
            let mut pushed = 0u32;
            while running.load(std::sync::atomic::Ordering::Relaxed) {
                let _ = tx.push(big_move.as_bytes());
                pushed += 1;
            }
            pushed
        })
    };
    let key = br#"{"type":"keydown","key":"b","code":"KeyB"}"#;
    let mut waits = Vec::with_capacity(20_000);
    for _ in 0..20_000 {
        let started = std::time::Instant::now();
        let taken = rx.try_recv();
        waits.push(started.elapsed().as_nanos() as u64);
        if taken.is_ok() {
            let _ = tx.push(key);
        }
    }
    running.store(false, std::sync::atomic::Ordering::Relaxed);
    let pushed = producer.join().unwrap();
    waits.sort_unstable();
    println!(
        "EV5-PROBE bridge wait for the queue lock over {} takes ({pushed} big pushes meanwhile): median {} ns, p99 {} ns, p99.9 {} ns, max {} ns",
        waits.len(),
        waits[waits.len() / 2],
        waits[waits.len() * 99 / 100],
        waits[waits.len() * 999 / 1000],
        waits[waits.len() - 1]
    );
}
