//! VEZHA-26 E-VIEW-6 QA: attacks on the microphone bound (E5-3, E6-2).
//!
//! No clock decides anything. What is attacked: the boundaries of both limits (off by one), the bytes
//! (every byte the viewer sent is delivered, dropped and counted, or still held: nothing vanishes and
//! nothing is counted twice), a legitimate 3 s burst, the packet sizes a server can REALLY announce
//! (through the real `RdpeaiClient`, not a hand-built `MicState`), the log of a million drops, and the
//! item count of the uplink queue.

use super::*;
use ironrdp_core::encode_vec;
use ironrdp_dvc::DvcProcessor;
use ironrdp_rdpeai::pdu::{pcm_format, FormatsPdu, OpenPdu, RdpeaiPdu, Version, VersionPdu};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// What the sink of a rig saw: bytes and packets, counted as the uplink closure of `connect` counts.
struct Rig {
    st: MicState,
    delivered: Arc<AtomicU64>,
    packets: Arc<AtomicUsize>,
}

fn rig(packet_size: usize) -> Rig {
    let queued = Arc::new(AtomicUsize::new(0));
    let delivered = Arc::new(AtomicU64::new(0));
    let packets = Arc::new(AtomicUsize::new(0));
    let (q, d, p) = (queued.clone(), delivered.clone(), packets.clone());
    let st = MicState {
        sink: Some(Box::new(move |packet| {
            assert_eq!(
                packet.len(),
                packet_size,
                "the server gets its own packet size"
            );
            q.fetch_add(1, Ordering::AcqRel);
            d.fetch_add(packet.len() as u64, Ordering::AcqRel);
            p.fetch_add(1, Ordering::AcqRel);
        })),
        packet_size,
        queued,
        ..Default::default()
    };
    Rig {
        st,
        delivered,
        packets,
    }
}

impl Rig {
    fn delivered(&self) -> u64 {
        self.delivered.load(Ordering::Acquire)
    }
    fn queued(&self) -> usize {
        self.st.queued.load(Ordering::Acquire)
    }
}

/// The packet sizes a server CAN announce through the real client (see
/// `the_real_client_never_opens_a_packet_over_192000_bytes`): 2 (mono, one frame) to 192 000.
const REACHABLE: [usize; 13] = [
    2,
    4,
    96,
    960,
    1920,
    3840,
    7680,
    19_200,
    64 * 1024 - 4,
    64 * 1024,
    100_000,
    131_070,
    192_000,
];

/// The sizes the dev's tests and the finding use that the real client REFUSES (defence in depth).
const UNREACHABLE: [usize; 5] = [
    1,
    MIC_PACKET_DELIVER_MAX,
    MIC_PACKET_DELIVER_MAX + 1,
    8 << 20,
    u32::MAX as usize,
];

/// A small deterministic generator (no `rand`, no clock).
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

/// CONSERVATION. After every push, for every packet size (reachable and not): the bytes the viewer
/// sent are exactly the bytes delivered + the bytes counted as dropped + the bytes still held; what is
/// held never passes the backlog limit; the uplink queue never passes its limit. A drop that is not
/// counted, a byte counted twice, or a limit that leaks fails here.
#[test]
fn every_byte_is_delivered_dropped_and_counted_or_held() {
    for packet in REACHABLE.iter().chain(UNREACHABLE.iter()).copied() {
        let mut r = rig(packet);
        let mut rng = Lcg(0x5eed ^ packet as u64);
        let mut pushed: u64 = 0;
        let mut highest_held = 0usize;
        for step in 0..3000 {
            // mostly chunks of the size the viewer is told, sometimes anything up to the message limit
            let len = match rng.next() % 4 {
                0 => 1 + (rng.next() as usize % MIC_CHUNK_MAX),
                1 => packet.min(MIC_CHUNK_MAX),
                2 => 1 + (rng.next() as usize % packet.min(MIC_CHUNK_MAX)),
                _ => MIC_CHUNK_MAX,
            };
            let msg = vec![0u8; len];
            r.st.push(&msg);
            pushed += len as u64;
            // the bridge loop takes 0 to 3 queued messages now and then
            for _ in 0..(rng.next() % 4) {
                if step % 7 != 0 && r.queued() > 0 {
                    r.st.uplink_taken();
                }
            }
            assert_eq!(
                pushed,
                r.delivered() + r.st.drops.bytes + r.st.pending.len() as u64,
                "packet {packet}, step {step}: bytes do not add up"
            );
            assert!(
                r.st.pending.len() <= r.st.backlog_limit() && r.st.backlog_limit() <= MIC_HOLD_MAX,
                "packet {packet}: held {} over the limit {}",
                r.st.pending.len(),
                r.st.backlog_limit()
            );
            assert!(
                r.queued() <= r.st.uplink_limit(),
                "packet {packet}: {} queued, limit {}",
                r.queued(),
                r.st.uplink_limit()
            );
            highest_held = highest_held.max(r.st.pending.len());
        }
        assert!(highest_held <= MIC_HOLD_MAX, "packet {packet}");
    }
}

/// A legitimate burst: the viewer sends 3 s of 48 kHz stereo (576 000 bytes) at once, in messages of
/// the chunk size it was told (`viewer_mic_chunk`), and the bridge loop takes NOTHING meanwhile (the
/// worst case). For every packet size a server can announce, no byte is dropped: 1 MiB of uplink queue
/// is 5.4 s of that audio.
///
/// E-VIEW-7 (F4, 701.1): the uplink queue is now also limited to `MIC_UPLINK_MAX_ITEMS` (4096) packets,
/// so for the three sizes under 141 bytes (2, 4 and 96: under 0.8 ms of audio per packet, which no real
/// service asks for) 3 s are more than 4096 packets and the rest of the burst is dropped, counted: those
/// are asserted as bounded below, and every other size still loses nothing (a 141-byte packet holds
/// the whole burst in 4086 packets, 3840 bytes, the usual packet, in 150).
#[test]
fn a_three_second_burst_is_never_dropped_for_a_reachable_packet_size() {
    const THREE_SECONDS: usize = 3 * 48_000 * 4;
    for packet in REACHABLE {
        let mut r = rig(packet);
        let chunk = viewer_mic_chunk(packet);
        let mut sent = 0usize;
        while sent < THREE_SECONDS {
            let n = chunk.min(THREE_SECONDS - sent);
            r.st.push(&vec![0u8; n]);
            sent += n;
        }
        if THREE_SECONDS.div_ceil(packet) > MIC_UPLINK_MAX_ITEMS {
            // the item limit decides: 4096 packets queued, the rest dropped and counted, nothing lost
            // from the books
            assert_eq!(r.queued(), MIC_UPLINK_MAX_ITEMS, "packet {packet}");
            assert_eq!(
                r.delivered() + r.st.drops.bytes + r.st.pending.len() as u64,
                THREE_SECONDS as u64,
                "packet {packet}: the bytes do not add up"
            );
            assert!(r.st.drops.events > 0, "packet {packet}");
            continue;
        }
        assert_eq!(
            r.st.drops,
            MicDrops::default(),
            "packet {packet}: a 3 s burst lost audio ({:?})",
            r.st.drops
        );
        assert_eq!(
            r.delivered() + r.st.pending.len() as u64,
            THREE_SECONDS as u64,
            "packet {packet}"
        );
    }
}

/// What a stalled loop lets through: after the uplink fills, the NEXT packets are dropped and the held
/// audio is within one packet of 1 MiB, for every reachable packet size; and one more byte of room is
/// not wasted (the queue is used up to its limit).
#[test]
fn a_stalled_loop_holds_the_limit_and_not_less() {
    for packet in REACHABLE {
        let mut r = rig(packet);
        let chunk = vec![0u8; viewer_mic_chunk(packet)];
        // 4 MiB of audio, nothing taken by the loop
        for _ in 0..(4 << 20) / chunk.len() + 1 {
            r.st.push(&chunk);
        }
        let held = r.delivered();
        assert!(held <= MIC_BACKLOG_MAX as u64, "packet {packet}: {held}");
        // E-VIEW-7 (F4, 701.1): the queue is used up to the limit that binds: 1 MiB of payload, or
        // 4096 packets when the packets are small enough for that to come first
        if r.st.uplink_limit() < MIC_UPLINK_MAX_ITEMS {
            assert!(
                held + packet as u64 > MIC_BACKLOG_MAX as u64,
                "packet {packet}: only {held} of {MIC_BACKLOG_MAX} used"
            );
        } else {
            assert_eq!(
                held,
                (MIC_UPLINK_MAX_ITEMS * packet) as u64,
                "packet {packet}"
            );
        }
        assert_eq!(r.queued(), r.st.uplink_limit(), "packet {packet}");
        assert!(r.st.drops.events > 0, "packet {packet}");
    }
}

/// The boundary of the uplink limit, both sides: with `limit - 1` queued one more packet is handed
/// over; with `limit` queued the next one is dropped (and counted with its own length).
#[test]
fn the_uplink_limit_is_exact() {
    let mut r = rig(3840);
    let limit = r.st.uplink_limit();
    r.st.queued.store(limit - 1, Ordering::Release);
    r.st.push(&[0u8; 3840]);
    assert_eq!(r.packets.load(Ordering::Acquire), 1, "limit-1: handed over");
    assert_eq!(r.queued(), limit);
    r.st.push(&[0u8; 3840]);
    assert_eq!(r.packets.load(Ordering::Acquire), 1, "limit: dropped");
    assert_eq!(r.st.drops.events, 1);
    assert_eq!(r.st.drops.bytes, 3840);
    // taking one makes room for exactly one
    r.st.uplink_taken();
    r.st.push(&[0u8; 3840]);
    assert_eq!(r.packets.load(Ordering::Acquire), 2);
    r.st.push(&[0u8; 3840]);
    assert_eq!(r.st.drops.events, 2);
}

/// The boundary of the backlog limit, both sides, with and without bytes already held: exactly the
/// limit is kept (and delivered as packets), one byte more drops the held bytes WITH the message.
#[test]
fn the_backlog_limit_is_exact() {
    let mut r = rig(100);
    assert_eq!(r.st.backlog_limit(), 1600);
    r.st.push(&vec![0u8; 1600]);
    assert_eq!(r.st.drops, MicDrops::default(), "exactly the limit is kept");
    assert_eq!(r.packets.load(Ordering::Acquire), 16);
    r.st.push(&vec![0u8; 1601]);
    assert_eq!(r.st.drops.events, 1, "one byte over drops the message");
    assert_eq!(r.st.drops.bytes, 1601);
    // with 99 bytes held (just under a packet): 1501 more is exactly the limit, 1502 is over
    let mut r = rig(100);
    r.st.push(&[0u8; 99]);
    r.st.push(&vec![0u8; 1501]);
    assert_eq!(r.st.drops, MicDrops::default());
    let mut r = rig(100);
    r.st.push(&[0u8; 99]);
    r.st.push(&vec![0u8; 1502]);
    assert_eq!(r.st.drops.events, 1);
    assert_eq!(
        r.st.drops.bytes,
        99 + 1502,
        "the held bytes are lost with it, and counted"
    );
    assert!(r.st.pending.is_empty());
}

/// The one thing the dev's note said that was NOT true of memory for a small server packet: the uplink
/// limit was `1 MiB / packet` ITEMS, so for the smallest packet a server can announce (2 bytes) it was
/// half a million queued messages, each a `Vec<SvcMessage>` with two encoded PDUs, not 1 MiB. The BYTE
/// claim of the finding (payload at most 1 MiB) held; the item count is what costs. E-VIEW-7 (F4, 701.1):
/// this test pinned 524 288 as the characterisation and now pins the fix: 4096 items for the smallest
/// packet, and the bytes of every reachable size still at most 1 MiB. The measured cost is
/// `measure_..._tiny_packets` below.
#[test]
fn the_uplink_item_count_is_bounded_for_the_smallest_reachable_packet() {
    let st = MicState {
        packet_size: 2,
        ..Default::default()
    };
    assert_eq!(st.uplink_limit(), MIC_UPLINK_MAX_ITEMS);
    assert_eq!(st.uplink_limit(), 4096);
    for packet in REACHABLE {
        let st = MicState {
            packet_size: packet,
            ..Default::default()
        };
        assert!(
            st.uplink_limit() * packet <= MIC_BACKLOG_MAX,
            "bytes: {packet}"
        );
        assert!(st.uplink_limit() <= MIC_UPLINK_MAX_ITEMS, "items: {packet}");
    }
}

/// The real client: which packet sizes can a server make the agent assemble? The Open PDU goes through
/// `RdpeaiClient` (decode, `data_packet_size`, `handler.open`), not through `MicIn::open` by hand.
/// The finding's `u32::MAX` is refused by the library already; what reaches the handler is 2 to 192 000.
#[test]
fn the_real_client_never_opens_a_packet_over_192000_bytes() {
    struct Probe {
        formats: Vec<AudioFormat>,
        opened: Arc<Mutex<Vec<usize>>>,
    }
    impl RdpeaiCaptureHandler for Probe {
        fn supported_formats(&self) -> &[AudioFormat] {
            &self.formats
        }
        fn open(
            &mut self,
            _capture: &AudioFormat,
            _encode: &AudioFormat,
            packet_size: usize,
            _sink: AudioPacketSink,
        ) -> i32 {
            self.opened.lock().unwrap().push(packet_size);
            0
        }
        fn set_format(&mut self, _encode: &AudioFormat, _packet: usize) -> bool {
            true
        }
        fn close(&mut self) {}
    }
    let opened = Arc::new(Mutex::new(Vec::new()));
    let mut client = RdpeaiClient::new(
        Box::new(Probe {
            formats: pcm_formats(),
            opened: opened.clone(),
        }),
        Box::new(|_, _| Ok(())),
    );
    let feed = |client: &mut RdpeaiClient, pdu: RdpeaiPdu| {
        let bytes = encode_vec(&pdu).expect("encode");
        client.process(7, &bytes).expect("process");
    };
    client.start(7).unwrap();
    feed(
        &mut client,
        RdpeaiPdu::Version(VersionPdu::new(Version::V2)),
    );
    feed(
        &mut client,
        RdpeaiPdu::Formats(FormatsPdu::server(pcm_formats())),
    );
    // (frames per packet, channels of the capture format the server names) -> expected packet size
    let cases: [(u32, u16, Option<usize>); 12] = [
        (0, 2, None),
        (1, 1, Some(2)),
        (1, 2, Some(4)),
        (960, 2, Some(3840)),
        (48_000, 2, Some(192_000)),
        (48_000, 1, Some(96_000)),
        (48_001, 2, None),
        (u32::MAX, 2, None),
        (u32::MAX, u16::MAX, None),
        (1, u16::MAX, Some(131_070)),
        (2, u16::MAX, None),
        (65_535, 1, None),
    ];
    for (frames, channels, expect) in cases {
        let before = opened.lock().unwrap().len();
        feed(
            &mut client,
            RdpeaiPdu::Open(OpenPdu {
                frames_per_packet: frames,
                initial_format: 0,
                capture_format: pcm_format(channels, 48_000, 16),
            }),
        );
        let got = opened.lock().unwrap().get(before).copied();
        assert_eq!(
            got, expect,
            "frames {frames}, channels {channels}: the handler was given {got:?}"
        );
    }
    assert!(opened
        .lock()
        .unwrap()
        .iter()
        .all(|&p| (2..=192_000).contains(&p)));
}

/// The log of a flood, counted without a tracing subscriber (a second test that installs a scoped
/// subscriber on the same callsite races the dev's log test through tracing's callsite-interest cache:
/// measured, 1 failure in 25 parallel runs, in the test that was added, never in the dev's): the number
/// of drops that ARE logged (`MicDrops::count` returns true) for a million drops is 20 (the 1st, 2nd,
/// 4th ... 2^19th), and a flood by real pushes against a stalled loop is counted exactly.
#[test]
fn a_million_drops_make_a_short_log() {
    let mut drops = MicDrops::default();
    let logged = (0..1_000_000).filter(|_| drops.count(3840)).count();
    assert_eq!(logged, 20);
    assert_eq!(drops.events, 1_000_000);
    assert_eq!(drops.bytes, 1_000_000 * 3840);
    // by pushes, against a stalled uplink
    let mut r = rig(3840);
    let limit = r.st.uplink_limit();
    let chunk = [0u8; 3840];
    let total = 20_000usize;
    for _ in 0..total {
        r.st.push(&chunk);
    }
    assert_eq!(r.st.drops.events, (total - limit) as u64);
    assert_eq!(r.st.drops.bytes, ((total - limit) * 3840) as u64);
}

/// The two limits cannot starve each other: `push` never blocks and never waits for the loop, so a
/// loop that stops taking (a stall) only makes the uplink limit drop packets; the moment it takes one
/// the next packet goes through; a viewer thread and a loop thread together never break the
/// invariants (checked at every step by the viewer, under the same lock the production code uses).
#[test]
fn a_viewer_thread_and_a_loop_thread_keep_both_limits() {
    let r = rig(3840);
    let st = Arc::new(Mutex::new(r.st));
    let queued = st.lock().unwrap().queued.clone();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let taker = {
        let (st, stop) = (st.clone(), stop.clone());
        std::thread::spawn(move || {
            let mut took = 0u64;
            while !stop.load(Ordering::Acquire) {
                if let Ok(s) = st.lock() {
                    if s.queued.load(Ordering::Acquire) > 0 {
                        s.uplink_taken();
                        took += 1;
                    }
                }
                std::thread::yield_now();
            }
            took
        })
    };
    let chunk = [0u8; 3840];
    for _ in 0..200_000 {
        let mut s = st.lock().unwrap();
        s.push(&chunk);
        let limit = s.uplink_limit();
        assert!(s.queued.load(Ordering::Acquire) <= limit);
        assert!(s.pending.len() <= s.backlog_limit());
    }
    stop.store(true, Ordering::Release);
    // how often the loop thread got a turn is the scheduler's business: nothing is asserted on it
    let _took = taker.join().unwrap();
    let s = st.lock().unwrap();
    let delivered = r.delivered.load(Ordering::Acquire);
    assert_eq!(
        200_000u64 * 3840,
        delivered + s.drops.bytes + s.pending.len() as u64,
        "the bytes add up under two threads"
    );
    assert!(queued.load(Ordering::Acquire) <= s.uplink_limit());
}

/// MEASUREMENT (Linux, `--ignored --nocapture`): what a stalled loop costs in memory when the server
/// announces the smallest packet (2 bytes): the real client's sink, a real unbounded channel as in
/// `connect`, 600 000 two-byte messages from the viewer. Prints the resident size per queued packet.
/// Not deterministic in a shared process (RSS), so it stays `#[ignore]`d; the count it checks is pinned
/// without RSS by `the_uplink_item_count_is_bounded_for_the_smallest_reachable_packet` and
/// `vnc::rdp::eview7_tests`.
#[test]
#[ignore = "QA measurement: memory held by the uplink queue for a 2-byte server packet (Linux RSS; run alone with --test-threads=1)"]
fn measure_the_memory_of_a_full_uplink_queue_for_tiny_packets() {
    fn rss() -> usize {
        let s = std::fs::read_to_string("/proc/self/statm").unwrap_or_default();
        s.split_whitespace()
            .nth(1)
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0)
            * 4096
    }
    struct Open {
        formats: Vec<AudioFormat>,
        mic: Arc<Mutex<MicState>>,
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
            sink: AudioPacketSink,
        ) -> i32 {
            let mut st = self.mic.lock().unwrap();
            st.sink = Some(sink);
            st.packet_size = packet_size;
            0
        }
        fn set_format(&mut self, _e: &AudioFormat, _p: usize) -> bool {
            true
        }
        fn close(&mut self) {}
    }
    let mic = Arc::new(Mutex::new(MicState::default()));
    let queued = mic.lock().unwrap().queued.clone();
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel::<Cmd>();
    let mut client = RdpeaiClient::new(
        Box::new(Open {
            formats: pcm_formats(),
            mic: mic.clone(),
        }),
        Box::new(move |_id, messages| {
            queued.fetch_add(1, Ordering::AcqRel);
            let _ = cmd_tx.send(Cmd::Dvc(messages));
            Ok(())
        }),
    );
    client.start(7).unwrap();
    for pdu in [
        RdpeaiPdu::Version(VersionPdu::new(Version::V2)),
        RdpeaiPdu::Formats(FormatsPdu::server(pcm_formats())),
        RdpeaiPdu::Open(OpenPdu {
            frames_per_packet: 1,
            initial_format: 0,
            capture_format: pcm_format(1, 48_000, 16),
        }),
    ] {
        client.process(7, &encode_vec(&pdu).unwrap()).unwrap();
    }
    assert_eq!(mic.lock().unwrap().packet_size, 2);
    let before = rss();
    for _ in 0..600_000 {
        mic.lock().unwrap().push(&[0u8; 2]);
    }
    let after = rss();
    let grown = after.saturating_sub(before);
    let held = mic.lock().unwrap().queued.load(Ordering::Acquire);
    println!(
        "QA E6-2: {held} queued packets of 2 bytes = {} KiB payload; resident growth {} KiB = {} bytes per packet",
        held * 2 / 1024,
        grown / 1024,
        grown / held.max(1)
    );
    drop(cmd_rx);
    // E-VIEW-7 (F4): 524 288 packets (170 820 KiB resident) before the item limit, 4096 after. The
    // resident growth is only compared with a ceiling 100 times the measured value (run it ALONE, with
    // `--test-threads=1`: other tests in the process allocate too), the count is exact.
    assert_eq!(held, MIC_UPLINK_MAX_ITEMS);
    assert!(
        grown < 16 << 20,
        "{grown} bytes resident for {held} packets"
    );
}
