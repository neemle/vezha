//! VEZHA-26 E-VIEW-6 (E5-3): the microphone buffer does not follow the server's packet size.
//!
//! The RDP server announces the packet size (rdpeai), and `MicState` used to hold up to 16 of them
//! (and to hold everything when the server announced `u32::MAX`). Now the backlog is sized by the
//! packet size CAPPED to `MIC_BACKLOG_PACKET_CAP` (so it is at most `MIC_BACKLOG_MAX`, 1 MiB), the
//! packets already handed to the bridge loop are counted and limited too, and audio that does not fit
//! is dropped, counted and logged. The server still receives packets of the size it announced.
//!
//! No clock decides anything: every figure is arithmetic on the bytes pushed.

use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

/// A `MicState` whose sink records the sizes of the packets it gets and counts each one as the
/// uplink closure of `connect` does (one queued message per packet, until the loop takes it).
fn mic_with_uplink(packet_size: usize) -> (MicState, Arc<Mutex<Vec<usize>>>) {
    let queued = Arc::new(AtomicUsize::new(0));
    let sent = Arc::new(Mutex::new(Vec::<usize>::new()));
    let (q, s) = (queued.clone(), sent.clone());
    let st = MicState {
        sink: Some(Box::new(move |p| {
            q.fetch_add(1, Ordering::AcqRel);
            s.lock().unwrap().push(p.len());
        })),
        packet_size,
        queued,
        ..Default::default()
    };
    (st, sent)
}

/// The constants: the buffering packet cap is at most 64 KiB, the whole backlog 16 of them.
#[test]
fn the_backlog_constants_are_what_the_finding_asks_for() {
    // (through `black_box`: a plain assertion on constants is a lint)
    let b = std::hint::black_box::<usize>;
    assert!(b(MIC_BACKLOG_PACKET_CAP) <= 64 * 1024);
    assert_eq!(b(MIC_BACKLOG_MAX), 16 * MIC_BACKLOG_PACKET_CAP);
    assert!(b(MIC_BACKLOG_MAX) <= 1 << 20);
    // the chunk the viewer is told never exceeds the packet size the backlog is sized by
    assert!(b(MIC_CHUNK_MAX) <= MIC_BACKLOG_PACKET_CAP);
    // the dev's pin of E-VIEW-5: a server packet of 1 MiB is still delivered, so it is deliverable
    assert!(b(MIC_PACKET_DELIVER_MAX) >= 1 << 20);
    assert_eq!(b(MIC_HOLD_MAX), MIC_PACKET_DELIVER_MAX + MIC_CHUNK_MAX);
}

/// The most `pending` may hold, for every packet size a server can announce: 16 packets of the
/// server's own size below the cap, 16 of the cap above it (1 MiB), and for a packet over the cap that
/// is still deliverable the packet and the chunk that completes it. Never more than `MIC_HOLD_MAX`.
#[test]
fn the_backlog_limit_follows_the_server_only_up_to_the_cap() {
    for (server, limit) in [
        (1usize, 16usize),
        (8, 128),
        (3200, 16 * 3200),
        (
            MIC_BACKLOG_PACKET_CAP - 1,
            16 * (MIC_BACKLOG_PACKET_CAP - 1),
        ),
        (MIC_BACKLOG_PACKET_CAP, MIC_BACKLOG_MAX),
        // over the cap, deliverable: the backlog, or the packet with one more chunk if that is more
        (MIC_BACKLOG_PACKET_CAP + 1, MIC_BACKLOG_MAX),
        (100 * 1024, MIC_BACKLOG_MAX),
        (
            MIC_PACKET_DELIVER_MAX - MIC_CHUNK_MAX,
            MIC_PACKET_DELIVER_MAX,
        ),
        (MIC_PACKET_DELIVER_MAX, MIC_HOLD_MAX),
        // not deliverable: the plain backlog, whatever is announced
        (MIC_PACKET_DELIVER_MAX + 1, MIC_BACKLOG_MAX),
        (8 << 20, MIC_BACKLOG_MAX),
        (u32::MAX as usize, MIC_BACKLOG_MAX),
        (usize::MAX / 32, MIC_BACKLOG_MAX),
    ] {
        let st = MicState {
            packet_size: server,
            ..Default::default()
        };
        assert_eq!(st.backlog_limit(), limit, "server packet {server}");
        assert!(st.backlog_limit() <= MIC_HOLD_MAX);
    }
}

/// The server gets the packet size it asked for, also over the buffering cap (the cap is on how much
/// the agent HOLDS, not on what it hands over): a 100 KiB, a 512 KiB and a 1 MiB packet arrive whole.
#[test]
fn a_server_packet_over_the_cap_is_still_delivered_whole() {
    for server in [
        MIC_BACKLOG_PACKET_CAP + 4,
        100 * 1024,
        512 * 1024,
        MIC_PACKET_DELIVER_MAX,
    ] {
        let (mut st, sent) = mic_with_uplink(server);
        let chunk = vec![0u8; MIC_CHUNK_MAX];
        let mut pushed = 0usize;
        let mut highest = 0usize;
        while pushed < 3 * server {
            st.push(&chunk);
            pushed += chunk.len();
            highest = highest.max(st.pending.len());
            // the bridge loop keeps up: the uplink queue never fills in this test
            st.queued.store(0, Ordering::Release);
        }
        let sent = sent.lock().unwrap().clone();
        assert!(
            sent.len() >= 2 && sent.iter().all(|&n| n == server),
            "server packet {server}: the server was given {sent:?}"
        );
        assert!(highest <= MIC_HOLD_MAX, "server {server}: held {highest}");
        assert_eq!(
            st.drops,
            MicDrops::default(),
            "nothing is dropped for {server}"
        );
    }
}

/// A server packet that is over what the agent assembles (up to `u32::MAX`) is never completed:
/// nothing is delivered, what is held stays under `MIC_BACKLOG_MAX` however much the viewer sends,
/// and every clearing is a counted drop.
#[test]
fn a_packet_the_backlog_cannot_hold_never_grows_it() {
    for server in [MIC_PACKET_DELIVER_MAX + 4, 8 << 20, u32::MAX as usize] {
        let (mut st, sent) = mic_with_uplink(server);
        let chunk = vec![0u8; MIC_CHUNK_MAX];
        let mut highest = 0usize;
        for _ in 0..1000 {
            st.push(&chunk);
            highest = highest.max(st.pending.len());
        }
        assert!(
            highest <= MIC_BACKLOG_MAX,
            "server {server}: held {highest}"
        );
        assert!(sent.lock().unwrap().is_empty(), "server {server}");
        // 1000 chunks, 16 held then the 17th clears them with itself: 58 clearings of 17
        assert_eq!(st.drops.events, 58, "server {server}");
        assert_eq!(st.drops.bytes, 58 * 17 * chunk.len() as u64);
    }
}

/// A single push never grows the buffer past the limit, not even for an instant: the check is made
/// before the data is appended (a 64 KiB message into a full backlog does not allocate to 1 MiB + 64 KiB).
#[test]
fn a_message_that_does_not_fit_is_not_appended_first() {
    let (mut st, _sent) = mic_with_uplink(u32::MAX as usize);
    st.pending = vec![0u8; MIC_BACKLOG_MAX - 10];
    let capacity = st.pending.capacity();
    st.push(&[0u8; 11]);
    assert!(st.pending.is_empty(), "the backlog is dropped whole");
    // `clear` keeps the allocation: it would have grown (to twice, past the limit) had the message been
    // appended before the check
    assert_eq!(
        st.pending.capacity(),
        capacity,
        "the message was appended first"
    );
    assert!(st.pending.capacity() <= MIC_BACKLOG_MAX);
    assert_eq!(st.drops.events, 1);
    assert_eq!(st.drops.bytes, MIC_BACKLOG_MAX as u64 + 1);
    // and when it fits exactly it is kept
    st.pending = vec![0u8; MIC_BACKLOG_MAX - 10];
    st.push(&[0u8; 10]);
    assert_eq!(st.pending.len(), MIC_BACKLOG_MAX);
    assert_eq!(st.drops.events, 1, "no new drop");
}

/// The viewer sends faster than the loop takes the packets (the uplink queue does not shrink): only
/// as many packets as 1 MiB holds are handed over, the rest are dropped one by one and counted, and
/// when the loop takes some the flow resumes.
#[test]
fn a_viewer_faster_than_the_bridge_loop_is_bounded_and_counted() {
    let (mut st, sent) = mic_with_uplink(3200);
    let limit = st.uplink_limit();
    assert_eq!(limit, MIC_BACKLOG_MAX / 3200);
    let chunk = vec![0u8; 3200];
    for _ in 0..1000 {
        st.push(&chunk);
    }
    assert_eq!(sent.lock().unwrap().len(), limit, "handed over");
    assert_eq!(st.queued.load(Ordering::Acquire), limit);
    assert_eq!(
        st.drops.events,
        (1000 - limit) as u64,
        "dropped, one event each"
    );
    assert_eq!(st.drops.bytes, (1000 - limit) as u64 * 3200);
    assert!(st.pending.is_empty());
    // the loop takes 10: the next 10 packets go through, the 11th is dropped again
    for _ in 0..10 {
        st.uplink_taken();
    }
    let before = st.drops.events;
    for _ in 0..11 {
        st.push(&chunk);
    }
    assert_eq!(sent.lock().unwrap().len(), limit + 10);
    assert_eq!(st.drops.events, before + 1);
}

/// The total the agent holds for a viewer that outruns everything is bounded: the backlog plus the
/// uplink queue are each at most `MIC_BACKLOG_MAX` (plus the one packet in the hand), for every packet
/// size from 1 byte to the cap.
#[test]
fn the_total_held_is_bounded_for_every_packet_size() {
    for packet in [4usize, 64, 3200, 4096, 48_000, MIC_BACKLOG_PACKET_CAP] {
        let (mut st, sent) = mic_with_uplink(packet);
        let chunk = vec![0u8; packet.min(MIC_CHUNK_MAX)];
        // as many messages as it takes to push 8 MiB
        for _ in 0..(8 << 20) / chunk.len() {
            st.push(&chunk);
        }
        let queued_bytes: usize = sent.lock().unwrap().iter().sum();
        assert!(st.pending.len() <= MIC_BACKLOG_MAX, "packet {packet}");
        assert!(
            queued_bytes <= MIC_BACKLOG_MAX + packet,
            "packet {packet}: {queued_bytes} bytes in the uplink queue"
        );
        assert!(st.drops.events > 0, "packet {packet}: nothing was dropped");
    }
}

/// `uplink_taken` never goes below zero (a take without a queued message, after a close).
#[test]
fn taking_from_an_empty_uplink_queue_stays_at_zero() {
    let st = MicState::default();
    st.uplink_taken();
    st.uplink_taken();
    assert_eq!(st.queued.load(Ordering::Acquire), 0);
}

/// The logging of drops is rate limited by powers of two: a viewer that floods does not flood the log.
#[test]
fn drops_are_logged_on_powers_of_two_only() {
    let mut drops = MicDrops::default();
    let mut logged = Vec::new();
    for _ in 1..=40 {
        if drops.count(10) {
            logged.push(drops.events);
        }
    }
    assert_eq!(logged, vec![1, 2, 4, 8, 16, 32]);
    assert_eq!(drops.bytes, 400);
}

#[derive(Clone, Default)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A drop is not silent: the first one logs a warning that carries the reason and the counts, and the
/// next one that is not a power of two logs nothing.
#[test]
fn a_drop_is_logged_with_its_reason_and_counts() {
    // the repo's one global subscriber first (F-QA10-7): no call site is cached as disabled for the capture below
    crate::config::install_global_log_capture();
    let buf = LogBuf::default();
    let writer = buf.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let text = || String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();

    // the backlog reason
    let (mut st, _sent) = mic_with_uplink(8);
    st.push(&[0u8; 8 * 16 + 1]);
    let after_first = text();
    assert!(after_first.contains("WARN"), "{after_first}");
    assert!(after_first.contains("reason=\"backlog\""), "{after_first}");
    assert!(after_first.contains("dropped_events=1"), "{after_first}");
    assert!(after_first.contains("dropped_bytes=129"), "{after_first}");
    // the third drop is not a power of two: no new line (the second is)
    st.push(&[0u8; 8 * 16 + 1]);
    let after_second = text();
    assert_eq!(after_second.lines().count(), 2, "{after_second}");
    st.push(&[0u8; 8 * 16 + 1]);
    assert_eq!(text().lines().count(), 2, "the third drop was logged");

    // the uplink reason
    let (mut st, _sent) = mic_with_uplink(MIC_BACKLOG_MAX);
    // limit is one packet: the second packet is refused
    st.push(&vec![0u8; MIC_BACKLOG_MAX]);
    st.push(&vec![0u8; MIC_BACKLOG_MAX]);
    assert!(text().contains("reason=\"uplink\""), "{}", text());
}

/// The wiring in `connect` and the loop (text pins: they are inside an async function that needs a
/// real connection): the uplink closure counts the message it queues, and the loop takes one off the
/// count when it receives it. Without both the count would never move and the limit would either
/// never apply or drop everything.
#[test]
fn the_uplink_counts_what_it_queues_and_the_loop_takes_it_off() {
    let src = include_str!("rdp.rs");
    let connect = src.find("async fn connect(").expect("connect");
    let connect_end = src[connect..]
        .find("let addr =")
        .expect("end of the uplink");
    let connect_body = &src[connect..connect + connect_end];
    assert!(
        connect_body.contains("queued.fetch_add(1,")
            && connect_body.contains("cmd_tx.send(Cmd::Dvc(messages))"),
        "the uplink closure does not count the messages it queues"
    );
    let recv = src
        .find("Some(Cmd::Dvc(messages)) =>")
        .expect("the Dvc arm");
    let arm_end = src[recv..]
        .find("None => Vec::new()")
        .expect("end of the arm");
    let arm = &src[recv..recv + arm_end];
    assert!(
        arm.contains("uplink_taken()"),
        "the loop does not take the message off the count: {arm}"
    );
}
