//! VEZHA-26 E-VIEW-7 (F4 of the E-VIEW-6 QA): the microphone uplink queue is bounded by PAYLOAD
//! (1 MiB, `MIC_UPLINK_MAX_BYTES`) AND by COUNT (4096 packets, `MIC_UPLINK_MAX_ITEMS`).
//!
//! The byte limit alone was a limit of `1 MiB / packet size` queued messages: 524 288 of them for the
//! smallest packet a server can announce (2 bytes), each a `Vec<SvcMessage>` behind an unbounded channel,
//! measured at 333 bytes resident: about 167 MiB. No clock decides anything here: every figure is
//! arithmetic on the packets pushed, and the memory is the count times the measured cost per message
//! (`measure_the_memory_of_a_full_uplink_queue_for_tiny_packets`, the QA's, is the resident measurement).

use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Every packet size a server can announce through the real client (2 to 192 000), and the ones the
/// library refuses (defence in depth), as in the QA's tables.
const SIZES: [usize; 12] = [
    2,
    4,
    96,
    255,
    256,
    960,
    3840,
    19_200,
    64 * 1024,
    131_070,
    192_000,
    1 << 20,
];

/// A `MicState` whose sink counts each packet as the uplink closure of `connect` does.
fn mic(packet_size: usize) -> MicState {
    let queued = Arc::new(AtomicUsize::new(0));
    let q = queued.clone();
    MicState {
        sink: Some(Box::new(move |_packet| {
            q.fetch_add(1, Ordering::AcqRel);
        })),
        packet_size,
        queued,
        ..Default::default()
    }
}

/// The constants the finding asks for: at most 1 MiB of payload and at most 4096 items.
#[test]
fn the_uplink_limits_are_one_mib_and_4096_items() {
    let b = std::hint::black_box::<usize>;
    assert_eq!(b(MIC_UPLINK_MAX_BYTES), 1 << 20);
    assert_eq!(b(MIC_UPLINK_MAX_ITEMS), 4096);
}

/// The smallest packet a server can announce used to be allowed 524 288 queued messages. Now 4096.
#[test]
fn the_uplink_item_count_is_bounded_for_the_smallest_packet() {
    let st = MicState {
        packet_size: 2,
        ..Default::default()
    };
    assert_eq!(st.uplink_limit(), MIC_UPLINK_MAX_ITEMS);
    assert_eq!(st.uplink_limit_by_bytes(), 524_288, "the byte limit alone");
}

/// BOTH limits, for every size: the packets that wait are at most `MIC_UPLINK_MAX_ITEMS`, and their
/// payload is at most `MIC_UPLINK_MAX_BYTES` (one packet always fits, however large).
#[test]
fn the_uplink_holds_at_most_4096_packets_and_1_mib_for_every_packet_size() {
    for packet in SIZES {
        let st = MicState {
            packet_size: packet,
            ..Default::default()
        };
        let limit = st.uplink_limit();
        assert!(limit >= 1, "packet {packet}");
        assert!(
            limit <= MIC_UPLINK_MAX_ITEMS,
            "packet {packet}: {limit} items"
        );
        assert!(
            limit * packet <= MIC_UPLINK_MAX_BYTES || limit == 1,
            "packet {packet}: {} bytes of payload",
            limit * packet
        );
    }
}

/// The byte limit is what binds for a packet of 256 bytes or more; the item limit under it. The two
/// meet at 256 (1 MiB / 4096), where the item limit is the byte limit exactly.
#[test]
fn the_two_limits_meet_at_256_bytes() {
    let limit = |packet| {
        MicState {
            packet_size: packet,
            ..Default::default()
        }
        .uplink_limit()
    };
    assert_eq!(
        limit(255),
        MIC_UPLINK_MAX_ITEMS,
        "255: the item limit binds"
    );
    assert_eq!(limit(256), 4096, "256: both are 4096");
    assert_eq!(limit(257), 4080, "257: the byte limit binds");
    assert_eq!(limit(3840), 273);
    assert_eq!(limit(192_000), 5);
}

/// What a stalled loop does to a viewer that floods 2-byte packets: 4096 are queued, the rest is
/// dropped, counted exactly, and logged a few times only.
#[test]
fn a_flood_of_two_byte_packets_queues_4096_and_drops_the_rest_counted() {
    let mut st = mic(2);
    let total = 20_000usize;
    for _ in 0..total {
        st.push(&[0u8; 2]);
    }
    assert_eq!(st.queued.load(Ordering::Acquire), MIC_UPLINK_MAX_ITEMS);
    assert_eq!(st.drops.events, (total - MIC_UPLINK_MAX_ITEMS) as u64);
    assert_eq!(st.drops.bytes, 2 * (total - MIC_UPLINK_MAX_ITEMS) as u64);
    // the log: the 1st, 2nd, 4th ... drop (log2 of the count), never one line per packet
    let mut counter = MicDrops::default();
    let logged = (0..st.drops.events).filter(|_| counter.count(2)).count();
    assert!(logged <= 14, "{logged} lines for {} drops", st.drops.events);
}

/// The boundary of the item limit, both sides, for a packet small enough for it to bind.
#[test]
fn the_item_limit_is_exact() {
    let mut st = mic(96);
    assert_eq!(st.uplink_limit(), 4096);
    st.queued.store(4095, Ordering::Release);
    st.push(&[0u8; 96]);
    assert_eq!(
        st.queued.load(Ordering::Acquire),
        4096,
        "4095 queued: handed over"
    );
    assert_eq!(st.drops.events, 0);
    st.push(&[0u8; 96]);
    assert_eq!(
        st.queued.load(Ordering::Acquire),
        4096,
        "4096 queued: dropped"
    );
    assert_eq!(st.drops.events, 1);
    assert_eq!(st.drops.bytes, 96);
    st.uplink_taken();
    st.push(&[0u8; 96]);
    assert_eq!(
        st.queued.load(Ordering::Acquire),
        4096,
        "one taken, one fits"
    );
    assert_eq!(st.drops.events, 1);
}

/// The boundary of the byte limit, both sides, for a packet large enough for IT to bind (192 000 bytes:
/// 5 packets are 960 000 bytes, a 6th would be 1 152 000 over 1 MiB).
#[test]
fn the_byte_limit_is_exact() {
    let mut st = mic(192_000);
    assert_eq!(st.uplink_limit(), 5);
    for n in 1..=5 {
        st.push(&vec![0u8; 192_000]);
        assert_eq!(st.queued.load(Ordering::Acquire), n);
    }
    assert!(std::hint::black_box(5 * 192_000) <= MIC_UPLINK_MAX_BYTES);
    st.push(&vec![0u8; 192_000]);
    assert_eq!(
        st.queued.load(Ordering::Acquire),
        5,
        "a 6th would be over 1 MiB"
    );
    assert_eq!(st.drops.events, 1);
    assert_eq!(st.drops.bytes, 192_000);
}

/// A legitimate burst still works: 3 s of 48 kHz stereo (576 000 bytes) pushed at once against a loop
/// that takes nothing is not dropped at any packet size a Remote Desktop service asks for (the usual
/// 3840 bytes is 20 ms), nor at any size from 141 bytes up (where 4096 packets are 3 s). Under that the
/// item limit drops the rest of a burst: a packet of 96 bytes is 0.5 ms of audio and no real service asks
/// for it.
#[test]
fn a_three_second_burst_is_not_dropped_whenever_it_fits_the_item_limit() {
    const THREE_SECONDS: usize = 3 * 48_000 * 4;
    for packet in SIZES {
        let mut st = mic(packet);
        let chunk = viewer_mic_chunk(packet);
        let mut sent = 0usize;
        while sent < THREE_SECONDS {
            let n = chunk.min(THREE_SECONDS - sent);
            st.push(&vec![0u8; n]);
            sent += n;
        }
        if THREE_SECONDS.div_ceil(packet) <= MIC_UPLINK_MAX_ITEMS {
            assert_eq!(st.drops, MicDrops::default(), "packet {packet}: lost audio");
        }
        if (3840..=192_000).contains(&packet) {
            assert_eq!(
                st.drops,
                MicDrops::default(),
                "packet {packet}: a real size"
            );
        }
        assert!(st.queued.load(Ordering::Acquire) <= MIC_UPLINK_MAX_ITEMS);
    }
    // the boundary of the claim in the doc: 4096 packets of 141 bytes hold 3 s (576 000 / 141 = 4085)
    let packets = |packet: usize| std::hint::black_box(THREE_SECONDS).div_ceil(packet);
    assert!(packets(141) <= MIC_UPLINK_MAX_ITEMS);
    assert!(packets(140) > MIC_UPLINK_MAX_ITEMS);
}

/// The limit `push` applies is the smaller of the byte limit and the item limit, for every size.
#[test]
fn the_uplink_limit_is_the_smaller_of_the_two() {
    for packet in SIZES {
        let st = MicState {
            packet_size: packet,
            ..Default::default()
        };
        assert_eq!(
            st.uplink_limit(),
            st.uplink_limit_by_bytes().min(MIC_UPLINK_MAX_ITEMS),
            "packet {packet}"
        );
    }
}
