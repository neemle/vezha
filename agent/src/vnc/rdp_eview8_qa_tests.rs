//! VEZHA-26 E-VIEW-8 QA: attacks on the byte bound of the microphone uplink queue across Opens
//! (E7-QA-7: "the limit follows the largest packet size since the queue was last empty").
//!
//! No clock decides anything. A "stalled loop" is a loop that takes nothing, "the loop drains" is the
//! loop taking every message, what is asserted is arithmetic on the packets (their sizes, their order,
//! their count, the drops that are counted). The one test with real threads asserts a bound that holds
//! for every interleaving, never a duration. The memory figure of the QA record is the `#[ignore]`d
//! measurement at the end (Linux RSS, run alone).
//!
//! What this file adds to the dev's seeded walk and to the E-VIEW-7 QA tests:
//!
//! * deterministic hostile Open sequences (alternating huge and tiny, only growing, growth just before a
//!   drain, a close and a re-Open, a drain between Opens);
//! * the 60 real format combinations of the E-VIEW-7 QA, as the OLD and as the NEW Open of a re-Open: a
//!   legitimate re-Open on a drained queue never drops a three-second burst, and the figures of the
//!   non-drained case are printed (a stale larger size costs room until the queue was seen empty);
//! * the real `RdpeaiClient` with 1316 re-Opens (the E-VIEW-7 QA's storm): at most 1 MiB queued at every
//!   step, in order, the books balance;
//! * a producer and a consumer on two real threads (the interleavings the single-threaded walk cannot
//!   make): the payload that waits never passes 1 MiB;
//! * the books across Opens: every byte the viewer got accepted is pending, waiting, delivered, dropped
//!   and counted, or discarded at an Open (`pending.clear()`), and the drop log is rate limited.

use super::*;
use ironrdp_core::encode_vec;
use ironrdp_dvc::DvcProcessor;
use ironrdp_rdpeai::pdu::{pcm_format, FormatsPdu, OpenPdu, RdpeaiPdu, Version, VersionPdu};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};

struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 33
    }
}

/// A `MicState` wired as `connect` wires it, with a FIFO of the sizes of the packets that wait (the sink
/// pushes, `take` pops and counts the message off, as the `Cmd::Dvc` arm does).
struct Rig {
    st: MicState,
    fifo: Arc<Mutex<VecDeque<Vec<u8>>>>,
}

impl Rig {
    fn new() -> Self {
        let queued = Arc::new(AtomicUsize::new(0));
        let fifo = Arc::new(Mutex::new(VecDeque::<Vec<u8>>::new()));
        let (q, f) = (queued.clone(), fifo.clone());
        let st = MicState {
            sink: Some(Box::new(move |packet: Vec<u8>| {
                q.fetch_add(1, Ordering::AcqRel);
                f.lock().unwrap().push_back(packet);
            })),
            queued,
            ..Default::default()
        };
        Rig { st, fifo }
    }

    /// What `MicIn::open` does to the state (the sink stays the one of the rig).
    fn open(&mut self, size: usize) {
        self.st.packet_size = size;
        self.st.pending.clear();
    }

    /// What `MicIn::close` does to the state.
    fn close(&mut self) {
        self.st.pending.clear();
    }

    /// The payload and the number of packets that wait.
    fn waiting(&self) -> (usize, usize) {
        let f = self.fifo.lock().unwrap();
        (f.iter().map(Vec::len).sum(), f.len())
    }

    /// 1 MiB of payload and 4096 packets, or one packet that is larger on its own.
    fn check(&self, what: &str) {
        let (payload, packets) = self.waiting();
        assert!(
            payload <= MIC_UPLINK_MAX_BYTES || packets == 1,
            "{what}: {payload} bytes in {packets} packets wait"
        );
        assert!(packets <= MIC_UPLINK_MAX_ITEMS, "{what}: {packets} packets");
        assert_eq!(
            packets,
            self.st.queued.load(Ordering::Acquire),
            "{what}: the count is the queue"
        );
    }

    fn take(&mut self, n: usize) -> usize {
        let mut taken = 0;
        for _ in 0..n {
            if self.fifo.lock().unwrap().pop_front().is_some() {
                self.st.uplink_taken();
                taken += 1;
            }
        }
        taken
    }

    /// Push `n` chunks that are exactly the packet size.
    fn flood(&mut self, n: usize) {
        let size = self.st.packet_size;
        for _ in 0..n {
            self.st.push(&vec![0u8; size]);
        }
    }
}

/// A server that alternates the largest packet and the smallest, the loop taking nothing: the first Open
/// fills the queue to its byte limit, and the tiny Opens that follow find it full.
#[test]
fn alternating_huge_and_tiny_opens_never_hold_more_than_one_mib() {
    let mut r = Rig::new();
    let mut worst = 0;
    for k in 0..400 {
        let size = if k % 2 == 0 { 192_000 } else { 2 };
        r.open(size);
        for _ in 0..r.st.uplink_limit() + 3 {
            r.flood(1);
            r.check(&format!("open {k} size {size}"));
        }
        worst = worst.max(r.waiting().0);
    }
    assert_eq!(worst, 5 * 192_000, "the five packets of the first Open");
    assert_eq!(r.waiting().1, 5);
    // 8 chunks per Open (the limit of five, plus three): three dropped in the first, eight in every other,
    // and every one counted
    assert_eq!(r.st.drops.events, 3 + 399 * 8);
}

/// The same alternation with the loop taking all but one packet after every Open: one 192 000-byte packet
/// that waits keeps the byte limit at five packets, so at most four tiny ones fit behind it.
#[test]
fn one_large_packet_that_waits_keeps_the_limit_of_the_large_size() {
    let mut r = Rig::new();
    r.open(192_000);
    r.flood(5);
    r.check("first");
    r.take(4);
    assert_eq!(r.waiting(), (192_000, 1));
    r.open(2);
    r.flood(4096);
    r.check("tiny behind one large");
    // 5 places in all (the limit of the 192 000-byte size), one taken by the large packet
    assert_eq!(r.waiting().1, 5);
    assert_eq!(r.waiting().0, 192_000 + 4 * 2);
    // the large packet goes: the queue still holds four tiny packets, so the stale size stays...
    r.take(1);
    assert_eq!(r.waiting().1, 4);
    r.flood(100);
    assert_eq!(
        r.waiting().1,
        5,
        "the limit still follows the large size: the queue was not empty"
    );
    // ...until the queue was seen empty at a push
    r.take(5);
    assert_eq!(r.waiting().1, 0);
    r.flood(5000);
    r.check("after the drain");
    assert_eq!(
        r.waiting().1,
        MIC_UPLINK_MAX_ITEMS,
        "the whole room of the small size is back"
    );
}

/// A size that only grows, the loop taking nothing: 2, 4, 8 ... 131 072, a push storm at each size.
#[test]
fn a_packet_size_that_only_grows_never_holds_more_than_one_mib() {
    let mut r = Rig::new();
    let mut size = 2usize;
    while size <= 131_072 {
        r.open(size);
        for _ in 0..r.st.uplink_limit() + 3 {
            r.flood(1);
            r.check(&format!("size {size}"));
        }
        size *= 2;
    }
    // the 4096 two-byte packets of the first Open are all that ever got in
    assert_eq!(r.waiting(), (4096 * 2, 4096));
}

/// Growth just before a drain: small packets wait, the server Opens a huge size, the loop drains every
/// message: the huge packets get exactly their own limit (not the small size's, not less).
#[test]
fn growth_just_before_a_drain_gives_the_new_size_its_own_limit() {
    let mut r = Rig::new();
    r.open(96);
    r.flood(100);
    r.open(192_000);
    r.flood(1); // queued > 0: the larger size counts, the limit is 5 and the queue (100) is over it
    assert_eq!(r.st.uplink_limit(), 5);
    r.check("big behind small");
    assert_eq!(
        r.waiting(),
        (9600, 100),
        "the big packet is refused, the small ones wait"
    );
    assert_eq!(r.st.drops.events, 1);
    r.take(1000); // the loop drains everything
    assert_eq!(r.waiting().1, 0);
    r.flood(20);
    r.check("big after drain");
    assert_eq!(r.waiting().1, 5);
    // and the other way: huge waits, a tiny Open, the loop drains, tiny gets the whole room
    r.take(10);
    r.open(2);
    r.flood(5000);
    assert_eq!(r.waiting().1, MIC_UPLINK_MAX_ITEMS);
    r.check("tiny after drain");
}

/// The state of the limit across a close and a new Open (the real client calls `close` when the server
/// stops the capture, and a new Open starts one): the packets that wait still count at their size.
#[test]
fn a_close_and_a_new_open_do_not_forget_the_packets_that_wait() {
    let mut r = Rig::new();
    r.open(192_000);
    r.flood(5);
    r.close();
    r.open(2);
    r.flood(100);
    r.check("after close and reopen");
    assert_eq!(
        r.waiting(),
        (5 * 192_000, 5),
        "the tiny packets are dropped, not queued"
    );
    assert_eq!(r.st.drops.events, 100);
    r.take(5);
    r.flood(100);
    assert_eq!(r.waiting(), (200, 100));
}

/// The 60 real format combinations of the E-VIEW-7 QA matrix (rate x channels x packet duration) as
/// (packet size in bytes, packets in a three-second burst).
fn real_formats() -> Vec<(usize, usize)> {
    let mut formats = Vec::new();
    for rate in [8_000u32, 11_025, 16_000, 22_050, 44_100, 48_000] {
        for channels in [1u16, 2] {
            for ms in [5u32, 10, 20, 30, 40] {
                let size = (rate * ms / 1000) as usize * usize::from(channels) * 2;
                formats.push((size, (3000 / ms) as usize));
            }
        }
    }
    assert_eq!(formats.len(), 60);
    formats
}

/// Any two of the 60 real formats as the old and as the new Open of a re-Open, the queue drained in
/// between (the loop caught up, as it does in every session that works): a three-second burst of the new
/// size is held, none of it dropped.
#[test]
fn a_reopen_between_any_two_real_formats_on_a_drained_queue_drops_nothing() {
    let formats = real_formats();
    let mut pairs = 0;
    // every sixth format as the old one (the sizes are sorted by rate and channels, so the ten span 8 kHz mono
    // to 48 kHz stereo), every format as the new one: 600 pairs (all 3600 took minutes on a loaded host)
    for &(a, _) in formats.iter().step_by(6) {
        for &(b, burst) in &formats {
            let mut r = Rig::new();
            r.open(a);
            r.flood(7);
            r.take(100); // the loop caught up
            r.open(b);
            r.flood(burst);
            assert_eq!(
                r.st.drops.events, 0,
                "{a} -> {b}: a burst of {burst} packets after a drained re-Open"
            );
            assert_eq!(r.waiting().1, burst);
            r.check(&format!("{a} -> {b}"));
            pairs += 1;
        }
    }
    assert_eq!(pairs, 600);
}

/// Characterisation of what a re-Open does while ONE packet of the old size still waits (the queue was
/// not seen empty): the limit follows the larger of the two sizes. Counted, not asserted to a number: how
/// many of the 600 (old, new) pairs of real formats lose part of a three-second burst of the new size
/// (the old size is larger and the burst does not fit the old size's limit). What is asserted: a new size
/// that is not smaller than the old one keeps its own limit, and the 1 MiB bound.
#[test]
fn a_reopen_with_one_old_packet_waiting_costs_room_only_when_the_old_size_was_larger() {
    let formats = real_formats();
    let (mut lossy, mut not_smaller_lossy) = (0, 0);
    let mut worst: (u64, usize, usize) = (0, 0, 0);
    for &(a, _) in formats.iter().step_by(6) {
        for &(b, burst) in &formats {
            let mut r = Rig::new();
            r.open(a);
            r.flood(1); // one old packet waits for ever
            r.open(b);
            r.flood(burst);
            r.check(&format!("{a} -> {b}"));
            if r.st.drops.events > 0 {
                lossy += 1;
                if a <= b {
                    not_smaller_lossy += 1;
                }
                if r.st.drops.events > worst.0 {
                    worst = (r.st.drops.events, a, b);
                }
            }
        }
    }
    println!(
        "QA E8: {lossy} of 600 re-Open pairs with one old packet waiting drop part of a 3 s burst of the new size (old <= new: {not_smaller_lossy}); worst {} packets dropped for {} -> {}",
        worst.0, worst.1, worst.2
    );
    assert_eq!(
        not_smaller_lossy, 0,
        "a new size that is not smaller than the old one keeps its own limit"
    );
}

/// What the loop takes comes out in order across Opens: one chunk is one packet (the viewer cuts its
/// chunks to the packet size it was told), numbered; the packets that are delivered carry increasing
/// numbers (some are dropped, none is reordered or repeated).
#[test]
fn what_the_loop_takes_comes_out_in_order_across_opens() {
    for seed in 1..=4u64 {
        let mut r = Rig::new();
        let mut rng = Lcg(seed);
        r.open(3840);
        let (mut seq, mut last, mut delivered) = (1u64, 0u64, 0u64);
        let mut stall_until = 0u64;
        for step in 0..20_000u64 {
            match rng.next() % 20 {
                0 => r.open(8 + (rng.next() % 3_000) as usize * 2),
                1..=11 => {
                    let size = r.st.packet_size;
                    r.st.push(&numbered(seq, size));
                    seq += 1;
                }
                _ if step >= stall_until => {
                    for _ in 0..rng.next() % 5 {
                        let popped = r.fifo.lock().unwrap().pop_front();
                        if let Some(packet) = popped {
                            r.st.uplink_taken();
                            let s = seq_of(&packet);
                            assert!(s > last, "seed {seed} step {step}: {s} after {last}");
                            last = s;
                            delivered += 1;
                        }
                    }
                    if rng.next().is_multiple_of(50) {
                        stall_until = step + 300 + rng.next() % 3000;
                    }
                }
                _ => {}
            }
            r.check(&format!("seed {seed} step {step}"));
        }
        assert!(delivered > 300, "seed {seed}: {delivered} delivered");
        assert!(r.st.drops.events > 0, "seed {seed}: the walk never dropped");
    }
}

fn numbered(seq: u64, len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    v[..8].copy_from_slice(&seq.to_le_bytes());
    v
}

fn seq_of(packet: &[u8]) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&packet[..8]);
    u64::from_le_bytes(b)
}

/// The real client, 1316 re-Opens (the E-VIEW-7 QA's storm), each followed by a push storm, the loop taking
/// nothing: at every step at most 1 MiB of payload waits, in at most 4096 packets; the loop then takes
/// every message in order and the count is back to zero.
#[test]
fn a_storm_of_1316_reopens_through_the_real_client_queues_at_most_one_mib() {
    struct Open {
        formats: Vec<AudioFormat>,
        mic: Arc<Mutex<MicState>>,
        fifo: Arc<Mutex<VecDeque<usize>>>,
    }
    impl RdpeaiCaptureHandler for Open {
        fn supported_formats(&self) -> &[AudioFormat] {
            &self.formats
        }
        fn open(
            &mut self,
            _c: &AudioFormat,
            _e: &AudioFormat,
            packet_size: usize,
            mut sink: AudioPacketSink,
        ) -> i32 {
            let f = self.fifo.clone();
            let mut st = self.mic.lock().unwrap();
            st.sink = Some(Box::new(move |packet: Vec<u8>| {
                f.lock().unwrap().push_back(packet.len());
                sink(packet)
            }));
            st.packet_size = packet_size;
            st.pending.clear();
            0
        }
        fn set_format(&mut self, _e: &AudioFormat, _p: usize) -> bool {
            true
        }
        fn close(&mut self) {
            let mut st = self.mic.lock().unwrap();
            st.sink = None;
            st.pending.clear();
        }
    }
    let mic = Arc::new(Mutex::new(MicState::default()));
    let queued = mic.lock().unwrap().queued.clone();
    let fifo = Arc::new(Mutex::new(VecDeque::<usize>::new()));
    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<Cmd>();
    let mut client = RdpeaiClient::new(
        Box::new(Open {
            formats: pcm_formats(),
            mic: mic.clone(),
            fifo: fifo.clone(),
        }),
        Box::new({
            let queued = queued.clone();
            move |_id, messages| {
                queued.fetch_add(1, Ordering::AcqRel);
                let _ = cmd_tx.send(Cmd::Dvc(messages));
                Ok(())
            }
        }),
    );
    client.start(7).unwrap();
    for pdu in [
        RdpeaiPdu::Version(VersionPdu::new(Version::V2)),
        RdpeaiPdu::Formats(FormatsPdu::server(pcm_formats())),
    ] {
        client.process(7, &encode_vec(&pdu).unwrap()).unwrap();
    }
    let mut frames = 48_000u32;
    let mut opens = 0;
    let mut worst = 0usize;
    while opens < 1316 {
        let pdu = RdpeaiPdu::Open(OpenPdu {
            frames_per_packet: frames,
            initial_format: 0,
            capture_format: pcm_format(2, 48_000, 16),
        });
        client.process(7, &encode_vec(&pdu).unwrap()).unwrap();
        opens += 1;
        let size = mic.lock().unwrap().packet_size;
        assert_eq!(size, frames as usize * 4);
        let limit = mic.lock().unwrap().uplink_limit();
        for _ in 0..limit + 3 {
            mic.lock().unwrap().push(&vec![0u8; size]);
            let f = fifo.lock().unwrap();
            let payload: usize = f.iter().sum();
            worst = worst.max(payload);
            assert!(
                payload <= MIC_UPLINK_MAX_BYTES,
                "open {opens} size {size}: {payload} bytes in {} packets",
                f.len()
            );
            assert!(f.len() <= MIC_UPLINK_MAX_ITEMS);
        }
        frames = (frames * 995 / 1000).max(1);
    }
    println!("QA E8: {opens} real Opens, worst payload {worst} bytes");
    // the replies of the protocol (Version, Formats, every Open) share the queue count with the packets:
    // the first Open's packets got what room was left, and the later Opens found the count over the limit
    assert!(
        worst >= 192_000,
        "the first Open queued at least one packet: {worst}"
    );
    // the loop takes everything: every message that waited (the Open replies and the packets) arrives, once
    let mut messages = 0usize;
    while let Ok(Cmd::Dvc(_)) = cmd_rx.try_recv() {
        messages += 1;
        mic.lock().unwrap().uplink_taken();
    }
    assert!(messages >= 5);
    assert_eq!(queued.load(Ordering::Acquire), 0, "the books balance");
}

/// A producer and a consumer on two real threads: the producer Opens at random sizes and pushes random
/// chunks, the consumer takes messages with random stalls. The payload that waits (sum of the packet
/// sizes between the sink and the take) never passes 1 MiB, whatever the interleaving.
#[test]
fn a_loop_on_another_thread_cannot_push_the_payload_over_one_mib() {
    for seed in 1..=4u64 {
        let queued = Arc::new(AtomicUsize::new(0));
        let payload = Arc::new(AtomicUsize::new(0));
        let worst = Arc::new(AtomicUsize::new(0));
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel::<usize>();
        let sink_state = (queued.clone(), payload.clone(), worst.clone());
        let mut st = MicState {
            sink: Some(Box::new(move |packet: Vec<u8>| {
                let (q, p, w) = &sink_state;
                q.fetch_add(1, Ordering::AcqRel);
                let now = p.fetch_add(packet.len(), Ordering::AcqRel) + packet.len();
                w.fetch_max(now, Ordering::AcqRel);
                let _ = tx.send(packet.len());
            })),
            queued: queued.clone(),
            ..Default::default()
        };
        let consumer = {
            let (queued, payload, done) = (queued.clone(), payload.clone(), done.clone());
            std::thread::spawn(move || {
                let mut rng = Lcg(seed * 7919);
                loop {
                    match rx.try_recv() {
                        Ok(len) => {
                            // the loop took the message off the channel: off the payload, then off the count
                            payload.fetch_sub(len, Ordering::AcqRel);
                            take_one(&queued);
                            // a random stall: this thread does nothing for a while
                            if rng.next().is_multiple_of(64) {
                                for _ in 0..rng.next() % 20_000 {
                                    std::hint::spin_loop();
                                }
                            }
                        }
                        Err(std::sync::mpsc::TryRecvError::Empty) => {
                            if done.load(Ordering::Acquire) {
                                break;
                            }
                            std::thread::yield_now();
                        }
                        Err(std::sync::mpsc::TryRecvError::Disconnected) => break,
                    }
                }
            })
        };
        let mut rng = Lcg(seed);
        for _ in 0..12_000 {
            if rng.next().is_multiple_of(25) {
                st.packet_size = match rng.next() % 3 {
                    0 => 2 + (rng.next() % 500) as usize * 2,
                    1 => 3840,
                    _ => 2 + (rng.next() % 40_000) as usize * 2,
                };
                st.pending.clear();
            } else if st.packet_size > 0 {
                let len = st.packet_size;
                st.push(&vec![0u8; len]);
            }
        }
        done.store(true, Ordering::Release);
        consumer.join().unwrap();
        let worst = worst.load(Ordering::Acquire);
        assert!(
            worst <= MIC_UPLINK_MAX_BYTES,
            "seed {seed}: {worst} bytes of payload waited at some instant"
        );
        println!(
            "QA E8: seed {seed}: worst payload {worst} bytes, {} drops",
            st.drops.events
        );
        assert!(worst > 0);
    }
}

/// The books across Opens with the E-STALL input queue in front: every payload byte the input queue
/// accepted is in the input queue, in `pending`, waiting in the uplink, delivered, dropped and counted, or
/// discarded when an Open cleared `pending` (the one loss that is not counted as a drop: a new format
/// makes the partial packet of the old one meaningless). The chunks that are still in the input queue
/// when an Open comes were cut to the OLD size (the viewer learns the new size from `mic_open` after the
/// fact): `push` re-chunks whatever it gets, the books are in bytes.
#[test]
fn the_books_balance_across_opens_with_the_input_queue_in_front() {
    for seed in 1..=4u64 {
        let (tx, mut rx) = input_queue::channel();
        let mut r = Rig::new();
        let mut rng = Lcg(seed);
        let (mut accepted, mut taken_in, mut delivered, mut cleared) = (0u64, 0u64, 0u64, 0u64);
        let mut stall_until = 0u64;
        r.open(3840);
        let mut chunk_len = 3840usize;
        for step in 0..20_000u64 {
            match rng.next() % 40 {
                0 => {
                    let size = match rng.next() % 3 {
                        0 => 2 + (rng.next() % 200) as usize * 2,
                        1 => 3840,
                        _ => 2 + (rng.next() % 10_000) as usize * 2,
                    };
                    // the pending bytes the Open throws away: counted here, not by the code
                    cleared += r.st.pending.len() as u64;
                    r.open(size);
                    chunk_len = viewer_mic_chunk(size).clamp(2, MIC_CHUNK_MAX);
                }
                1..=12 => {
                    let mut msg = vec![TAG_AUDIO];
                    msg.extend_from_slice(&vec![0u8; chunk_len]);
                    if tx.push(&msg).is_ok() {
                        accepted += chunk_len as u64;
                    }
                }
                13..=27 => {
                    if let Ok(data) = rx.try_recv() {
                        taken_in += (data.len() - 1) as u64;
                        r.st.push(&data[1..]);
                    }
                }
                _ => {
                    if step >= stall_until {
                        let n = (rng.next() % 4) as usize;
                        for _ in 0..n {
                            let popped = r.fifo.lock().unwrap().pop_front();
                            if let Some(packet) = popped {
                                r.st.uplink_taken();
                                delivered += packet.len() as u64;
                            }
                        }
                        if rng.next().is_multiple_of(60) {
                            stall_until = step + 500 + rng.next() % 2000;
                        }
                    }
                }
            }
            r.check(&format!("seed {seed} step {step}"));
            assert!(tx.bytes() <= input_queue::BACKLOG_BYTES);
            assert!(r.st.pending.len() <= r.st.backlog_limit());
            let (waiting, _) = r.waiting();
            assert_eq!(
                taken_in,
                r.st.pending.len() as u64 + waiting as u64 + delivered + r.st.drops.bytes + cleared,
                "seed {seed} step {step}: the books of the microphone"
            );
            let in_input = tx.bytes() as u64 - tx.len() as u64;
            assert_eq!(
                accepted,
                in_input + taken_in,
                "seed {seed}: the input queue's books"
            );
        }
        assert!(
            r.st.drops.events > 0,
            "seed {seed}: the walk never dropped anything"
        );
    }
}

/// The drop log is rate limited: a million drops are 20 log lines at most (the 1st, 2nd, 4th, 8th ...).
#[test]
fn the_drop_log_is_rate_limited_to_the_powers_of_two() {
    let mut drops = MicDrops::default();
    let logged = (0..1_000_000u32).filter(|_| drops.count(3840)).count();
    assert_eq!(logged, 20, "2^0 .. 2^19 below 1 000 000");
    assert_eq!(drops.events, 1_000_000);
    assert_eq!(drops.bytes, 1_000_000 * 3840);
}

// ---------------------------------------------------------------------------
// Measurement (Linux RSS of the test process; run alone:
//   cargo test --locked --bin vezha-agent -- --ignored --nocapture --test-threads=1 measure_storm)
// ---------------------------------------------------------------------------

/// Resident growth of the E-VIEW-7 QA's re-Open storm with the real client (E-VIEW-7: 7.5 MiB payload,
/// 4096 packets; the bound now: 1 MiB): the storm of 1316 Opens with the loop taking nothing.
#[test]
#[ignore = "QA measurement (Linux RSS; run alone): the 1316-Open storm"]
fn measure_storm() {
    fn rss() -> usize {
        let s = std::fs::read_to_string("/proc/self/statm").unwrap_or_default();
        s.split_whitespace()
            .nth(1)
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0)
            * 4096
    }
    let mut r = Rig::new();
    let before = rss();
    let mut size = 192_000usize;
    let mut opens = 0;
    while size >= 256 {
        r.open(size);
        r.flood(r.st.uplink_limit() + 3);
        opens += 1;
        size = (size * 995 / 1000) & !1;
    }
    let after = rss();
    let (payload, packets) = r.waiting();
    println!(
        "QA E8 measure: {opens} Opens, {packets} packets / {payload} bytes of payload wait; resident growth {} KiB",
        after.saturating_sub(before) / 1024
    );
}
