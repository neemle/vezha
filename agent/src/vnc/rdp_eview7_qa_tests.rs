//! VEZHA-26 E-VIEW-7 QA: attacks on the uplink bound of the microphone (F4: at most 1 MiB of payload AND
//! at most 4096 packets).
//!
//! No clock decides anything: a "stall" is a loop that takes nothing for N pushes, a "recovery" is the
//! loop taking again, and what is asserted is arithmetic on the packets (their order, their count, the
//! drops that are counted). The memory figures of the QA record are the `#[ignore]`d measurements at
//! the end (Linux RSS, run ONE AT A TIME with `--test-threads=1`).
//!
//! What the QA found that the dev's tests do not say:
//!
//! * the packet size is constant for ONE Open of the server, but the server may Open again (a second
//!   Open stops the capture and starts a new one with another size; the real client does it, see
//!   `a_second_open_changes_the_packet_size_and_keeps_the_queue_count`) and the queue count survives it,
//!   so "1 MiB of payload" was true for a packet size that stays; across Opens the payload was bounded by
//!   a harmonic sum, about 7.8 MiB. FIXED in E-VIEW-8 (E7-QA-7): the limit follows the largest size since
//!   the queue was empty, and the two tests that asserted the hole now assert the bound
//!   (`the_payload_across_reopens_stays_within_one_mib`);
//! * the stages together (the E-STALL input queue, the backlog, the uplink): `the_stages_bound_each_other`.

use super::*;
use ironrdp_core::encode_vec;
use ironrdp_dvc::DvcProcessor;
use ironrdp_rdpeai::pdu::{pcm_format, FormatsPdu, OpenPdu, RdpeaiPdu, Version, VersionPdu};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// A `MicState` wired as `connect` wires it: the sink counts into `queued` and sends the packet down a
/// real unbounded channel; the receiver plays the bridge loop.
fn wired(packet_size: usize) -> (MicState, mpsc::UnboundedReceiver<Vec<u8>>) {
    let queued = Arc::new(AtomicUsize::new(0));
    let q = queued.clone();
    let (tx, rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let st = MicState {
        sink: Some(Box::new(move |packet| {
            q.fetch_add(1, Ordering::AcqRel);
            let _ = tx.send(packet);
        })),
        packet_size,
        queued,
        ..Default::default()
    };
    (st, rx)
}

/// The loop takes one message, as the `Cmd::Dvc` arm does: off the channel, off the count.
fn take(st: &MicState, rx: &mut mpsc::UnboundedReceiver<Vec<u8>>) -> Option<Vec<u8>> {
    let packet = rx.try_recv().ok()?;
    st.uplink_taken();
    Some(packet)
}

/// A chunk of `len` bytes that carries its sequence number (little endian, as many bytes as fit).
fn numbered(seq: u64, len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    let n = len.min(8);
    v[..n].copy_from_slice(&seq.to_le_bytes()[..n]);
    v
}

fn seq_of(packet: &[u8]) -> u64 {
    let mut b = [0u8; 8];
    let n = packet.len().min(8);
    b[..n].copy_from_slice(&packet[..n]);
    u64::from_le_bytes(b)
}

/// A viewer that is faster than the loop for 10 s: 500 chunks of 20 ms of 48 kHz stereo (3840 bytes) with
/// nothing taken. 273 packets fit (the byte limit), the other 227 are dropped, counted; the packets that
/// wait are the OLDEST ones, in order; when the loop recovers it takes them in that order, the books
/// balance, and the next chunks are accepted again.
#[test]
fn a_ten_second_stall_then_recovery_keeps_order_and_counts() {
    let (mut st, mut rx) = wired(3840);
    let limit = st.uplink_limit();
    assert_eq!(limit, 273);
    let chunks = 500u64; // 10 s / 20 ms
    for seq in 0..chunks {
        st.push(&numbered(seq, 3840));
    }
    assert_eq!(st.queued.load(Ordering::Acquire), limit);
    assert_eq!(st.drops.events, chunks - limit as u64);
    assert_eq!(st.drops.bytes, (chunks - limit as u64) * 3840);
    assert!(st.pending.is_empty());
    // recovery: everything that waits comes out in order, and only that
    let mut got = Vec::new();
    while let Some(p) = take(&st, &mut rx) {
        got.push(seq_of(&p));
    }
    assert_eq!(
        got,
        (0..limit as u64).collect::<Vec<_>>(),
        "the oldest wait, in order"
    );
    assert_eq!(st.queued.load(Ordering::Acquire), 0);
    // the viewer goes on: accepted, in order, no new drop
    let events = st.drops.events;
    for seq in chunks..chunks + 5 {
        st.push(&numbered(seq, 3840));
    }
    assert_eq!(st.drops.events, events);
    let mut got = Vec::new();
    while let Some(p) = take(&st, &mut rx) {
        got.push(seq_of(&p));
    }
    assert_eq!(got, (chunks..chunks + 5).collect::<Vec<_>>());
}

/// The same stall where the ITEM limit binds (96-byte packets: 4096 of them, 384 KiB): 20 000 chunks, the
/// first 4096 wait in order, 15 904 dropped and counted; taking `k` frees exactly `k` places, at the
/// boundaries too.
#[test]
fn the_item_limit_stall_frees_exactly_the_places_that_were_taken() {
    let (mut st, mut rx) = wired(96);
    assert_eq!(st.uplink_limit(), 4096);
    for seq in 0..20_000u64 {
        st.push(&numbered(seq, 96));
    }
    assert_eq!(st.queued.load(Ordering::Acquire), 4096);
    assert_eq!(st.drops.events, 20_000 - 4096);
    assert_eq!(st.drops.bytes, (20_000 - 4096) * 96);
    for k in [1usize, 2, 4095, 4096] {
        // take k (the first k of what waits), then push k + 1: exactly k go in, the +1 is dropped
        let before = st.drops.events;
        let first = seq_of(&take(&st, &mut rx).unwrap());
        for _ in 1..k {
            take(&st, &mut rx).unwrap();
        }
        for seq in 0..=k as u64 {
            st.push(&numbered(1_000_000 + seq, 96));
        }
        assert_eq!(
            st.queued.load(Ordering::Acquire),
            4096,
            "k={k} (first taken {first})"
        );
        assert_eq!(st.drops.events, before + 1, "k={k}: only the +1 is dropped");
    }
}

/// Both limits, at their boundary, for the sizes where each one binds: the packet that makes `limit + 1`
/// is dropped, the one before it is not; the byte limit never lets more than 1 MiB in (one packet always).
#[test]
fn both_limits_are_exact_at_the_boundary() {
    for size in [2usize, 96, 255, 256, 257, 960, 3840, 19_200, 192_000] {
        let (mut st, _rx) = wired(size);
        let limit = st.uplink_limit();
        let by_bytes = (MIC_UPLINK_MAX_BYTES / size).max(1);
        assert_eq!(limit, by_bytes.min(MIC_UPLINK_MAX_ITEMS), "size {size}");
        for _ in 0..limit {
            st.push(&vec![0u8; size]);
        }
        assert_eq!(st.drops.events, 0, "size {size}: {limit} fit");
        assert_eq!(st.queued.load(Ordering::Acquire), limit);
        st.push(&vec![0u8; size]);
        assert_eq!(
            st.drops.events,
            1,
            "size {size}: the {}th is dropped",
            limit + 1
        );
        assert!(
            limit * size <= MIC_UPLINK_MAX_BYTES || limit == 1,
            "size {size}: {} bytes",
            limit * size
        );
    }
}

/// A legitimate audio burst for the formats and packet durations a Remote Desktop service can ask for
/// (rates 8000 .. 48 000 Hz, mono and stereo, packets of 5 to 40 ms; `FramesPerPacket` and the channel
/// count of the Open PDU decide the size, `nChannels * 2 * FramesPerPacket`): 3 s of audio in one go
/// (the viewer's tab was throttled and sends what it kept) while the loop takes nothing. None of them is
/// dropped, and the stated bound holds: the queue holds at most 1 MiB of payload and 4096 packets.
#[test]
fn a_three_second_burst_for_every_real_format_is_held_not_dropped() {
    let mut worst_bytes = 0usize;
    let mut worst_count = 0usize;
    for rate in [8_000u32, 11_025, 16_000, 22_050, 44_100, 48_000] {
        for channels in [1u16, 2] {
            for ms in [5u32, 10, 20, 30, 40] {
                let frames = rate * ms / 1000;
                let size = frames as usize * usize::from(channels) * 2;
                assert!((2..=192_000).contains(&size));
                let (mut st, _rx) = wired(size);
                // 3 s of packets; the viewer sends the chunk size it was told (`viewer_mic_chunk`)
                let packets = (3000 / ms) as usize;
                let chunk = viewer_mic_chunk(size);
                assert_eq!(chunk, size);
                for _ in 0..packets {
                    st.push(&vec![0u8; chunk]);
                }
                assert_eq!(
                    st.drops.events, 0,
                    "{rate} Hz, {channels} ch, {ms} ms (packet {size}): {packets} packets, limit {}",
                    st.uplink_limit()
                );
                let held = st.queued.load(Ordering::Acquire);
                assert_eq!(held, packets);
                worst_bytes = worst_bytes.max(held * size);
                worst_count = worst_count.max(held);
                assert!(held <= MIC_UPLINK_MAX_ITEMS && held * size <= MIC_UPLINK_MAX_BYTES);
            }
        }
    }
    // the largest burst of the table is 3 s of 48 kHz stereo (576 000 bytes, 55 % of the byte limit) and
    // 600 packets (15 % of the item limit): a legitimate burst fits with room
    assert_eq!(worst_bytes, 3 * 48_000 * 4);
    assert!(worst_bytes < MIC_UPLINK_MAX_BYTES, "{worst_bytes}");
    assert!(worst_count < MIC_UPLINK_MAX_ITEMS / 4, "{worst_count}");
}

/// What the real client does with a SECOND Open: stops the capture (the first sink goes dead: its epoch
/// moved) and opens another with the new size. `MicState::queued` is not touched by that, so the count
/// of messages that wait survives, and (E-VIEW-8) so does the limit of the larger packets that wait: it is
/// computed from the largest size since the queue was empty, not from the new size alone. The packet size
/// is constant for one Open (a FormatChange does not change it), not for the session.
#[test]
fn a_second_open_changes_the_packet_size_and_keeps_the_queue_count() {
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
            // as `MicIn::open` does
            let mut st = self.mic.lock().unwrap();
            st.sink = Some(sink);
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
    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<Cmd>();
    let mut client = RdpeaiClient::new(
        Box::new(Open {
            formats: pcm_formats(),
            mic: mic.clone(),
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
    let feed = |client: &mut RdpeaiClient, pdu: RdpeaiPdu| {
        client.process(7, &encode_vec(&pdu).unwrap()).unwrap();
    };
    let open = |client: &mut RdpeaiClient, frames: u32, channels: u16| {
        feed(
            client,
            RdpeaiPdu::Open(OpenPdu {
                frames_per_packet: frames,
                initial_format: 0,
                capture_format: pcm_format(channels, 48_000, 16),
            }),
        );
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
    // the queue count before any packet: the Open replies are messages of the same uplink
    let base = queued.load(Ordering::Acquire);
    open(&mut client, 960, 2);
    assert_eq!(mic.lock().unwrap().packet_size, 3840);
    // a FormatChange switches the encoding only: the packet size stays
    feed(
        &mut client,
        RdpeaiPdu::FormatChange(ironrdp_rdpeai::pdu::FormatChangePdu::new(1)),
    );
    assert_eq!(
        mic.lock().unwrap().packet_size,
        3840,
        "constant for one Open"
    );
    // fill the queue for 3840-byte packets (the loop takes nothing)
    let limit_a = mic.lock().unwrap().uplink_limit();
    assert_eq!(limit_a, 273);
    let counted = |q: &AtomicUsize| q.load(Ordering::Acquire);
    let room = limit_a - counted(&queued).min(limit_a);
    for _ in 0..room + 10 {
        mic.lock().unwrap().push(&vec![0u8; 3840]);
    }
    assert_eq!(
        counted(&queued),
        limit_a,
        "full (the Open replies are in the count too: base {base})"
    );
    assert!(mic.lock().unwrap().drops.events >= 10);
    // the server opens AGAIN with 2-byte packets: the count survives, and so does the limit of the larger
    // packets that still wait (E-VIEW-8, E7-QA-7: it used to follow the new size, 4096 packets)
    open(&mut client, 1, 1);
    let after_open = {
        let st = mic.lock().unwrap();
        assert_eq!(st.packet_size, 2);
        assert_eq!(
            st.uplink_limit(),
            limit_a,
            "the limit still counts the 3840-byte packets that wait"
        );
        assert!(counted(&queued) >= limit_a, "the count survives a re-Open");
        counted(&queued)
    };
    // so the payload that waits stays the 273 old packets: the 2-byte ones are dropped (and counted)
    let dropped_before = mic.lock().unwrap().drops.events;
    for _ in 0..10_000 {
        mic.lock().unwrap().push(&[0u8; 2]);
    }
    assert_eq!(
        counted(&queued),
        after_open,
        "nothing more is queued behind the old packets"
    );
    assert_eq!(
        mic.lock().unwrap().drops.events,
        dropped_before + 10_000,
        "every 2-byte packet is dropped and counted"
    );
    let mut packets = 0usize;
    while let Ok(Cmd::Dvc(_msgs)) = cmd_rx.try_recv() {
        packets += 1;
        mic.lock().unwrap().uplink_taken();
    }
    assert_eq!(
        packets, after_open,
        "every message that waited is delivered"
    );
    assert_eq!(counted(&queued), 0);
    // the loop has caught up: the small packets get their own room (4096 of them) again
    for _ in 0..10_000 {
        mic.lock().unwrap().push(&[0u8; 2]);
    }
    assert_eq!(counted(&queued), MIC_UPLINK_MAX_ITEMS);
}

/// A hostile server that Opens again and again with ever smaller packets, each time trying to fill the room
/// the new size gives while the loop takes nothing. E-VIEW-7 followed the CURRENT size only, so the payload
/// that waited was `sum over the opens of (limit(s_k) - limit(s_k-1)) * s_k`, a harmonic sum of about
/// 7.8 MiB in 4096 packets (this test asserted that the 1 MiB was "per packet size, not per session").
/// E-VIEW-8 (E7-QA-7) follows the LARGEST size announced since the queue was last empty: the walk below
/// queues the five packets of the first Open and every later Open finds the queue full, so the payload
/// stays at its 960 000 bytes; once the loop has taken them the small packets get their room (4096 of them).
#[test]
fn the_payload_across_reopens_stays_within_one_mib() {
    let delivered = Arc::new(AtomicU64::new(0));
    let queued = Arc::new(AtomicUsize::new(0));
    let (d, q) = (delivered.clone(), queued.clone());
    let mut st = MicState {
        sink: Some(Box::new(move |packet| {
            q.fetch_add(1, Ordering::AcqRel);
            d.fetch_add(packet.len() as u64, Ordering::AcqRel);
        })),
        queued: queued.clone(),
        ..Default::default()
    };
    let mut opens = 0usize;
    // the largest reachable packet first, then ever smaller ones (the QA's walk had 1316 Opens: here 0.5 %
    // smaller each time, about 1320)
    let mut size = 192_000usize;
    let mut worst = 0usize;
    while size >= 256 {
        st.packet_size = size;
        st.pending.clear();
        opens += 1;
        // the loop takes nothing: every packet that fits is queued, the rest is dropped and counted
        for _ in 0..st.uplink_limit() + 3 {
            st.push(&vec![0u8; size]);
        }
        let payload = delivered.load(Ordering::Acquire) as usize;
        worst = worst.max(payload);
        assert!(
            payload <= MIC_UPLINK_MAX_BYTES,
            "open {opens} (packet size {size}): {payload} bytes of payload wait"
        );
        size = (size * 995 / 1000) & !1;
        if opens > 200_000 {
            panic!("the walk does not end");
        }
    }
    assert!(opens > 1000, "{opens} opens: the walk is too short");
    println!("QA E8: {opens} opens, worst payload {worst} bytes");
    assert_eq!(
        queued.load(Ordering::Acquire),
        MIC_UPLINK_MAX_BYTES / 192_000,
        "the five packets of the first Open"
    );
    assert_eq!(worst, 5 * 192_000);
    // the loop catches up: the queue is empty, the next Open's packets get the whole room again
    queued.store(0, Ordering::Release);
    delivered.store(0, Ordering::Release);
    st.packet_size = 256;
    for _ in 0..MIC_UPLINK_MAX_ITEMS + 10 {
        st.push(&[0u8; 256]);
    }
    assert_eq!(queued.load(Ordering::Acquire), MIC_UPLINK_MAX_ITEMS);
    assert_eq!(
        delivered.load(Ordering::Acquire) as usize,
        MIC_UPLINK_MAX_BYTES
    );
}

/// A seeded walk over Opens (random packet size), pushes (random chunks) and takes (a stalled loop for long
/// stretches), with the sink and the loop as one FIFO of payload sizes: at EVERY step the payload that waits
/// is at most 1 MiB and the packets that wait at most 4096, and what the loop takes comes out in order.
#[test]
fn the_payload_that_waits_is_within_one_mib_at_every_step_of_a_random_walk() {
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
    let mut best = 0usize;
    for seed in 1..=6u64 {
        let mut rng = Lcg(seed);
        let queued = Arc::new(AtomicUsize::new(0));
        let fifo = Arc::new(Mutex::new(std::collections::VecDeque::<usize>::new()));
        let (q, f) = (queued.clone(), fifo.clone());
        let mut st = MicState {
            sink: Some(Box::new(move |packet| {
                q.fetch_add(1, Ordering::AcqRel);
                f.lock().unwrap().push_back(packet.len());
            })),
            queued: queued.clone(),
            ..Default::default()
        };
        let mut stall = 0u32;
        let mut worst_payload = 0usize;
        for _step in 0..60_000 {
            match rng.next() % 10 {
                0 => {
                    // an Open: a new packet size, small or large
                    st.packet_size = match rng.next() % 4 {
                        0 => 2 + (rng.next() % 255) as usize * 2,
                        1 => 256 + (rng.next() % 4000) as usize,
                        2 => 3840,
                        _ => 2 + (rng.next() % 96_000) as usize * 2,
                    };
                    st.pending.clear();
                }
                1 => {
                    // the loop: stalls for a while, then takes a few
                    if stall > 0 {
                        stall -= 1;
                    } else {
                        for _ in 0..rng.next() % 40 {
                            if fifo.lock().unwrap().pop_front().is_some() {
                                st.uplink_taken();
                            }
                        }
                        if rng.next().is_multiple_of(5) {
                            stall = (rng.next() % 3000) as u32;
                        }
                    }
                }
                _ => {
                    let len = 1 + (rng.next() % 20_000) as usize;
                    if st.packet_size > 0 {
                        st.push(&vec![0u8; len.min(st.packet_size * 3)]);
                    }
                }
            }
            let waiting: usize = fifo.lock().unwrap().iter().sum();
            let packets = fifo.lock().unwrap().len();
            worst_payload = worst_payload.max(waiting);
            assert!(
                waiting <= MIC_UPLINK_MAX_BYTES,
                "seed {seed}: {waiting} bytes of payload wait ({packets} packets)"
            );
            assert!(packets <= MIC_UPLINK_MAX_ITEMS, "seed {seed}: {packets}");
        }
        best = best.max(worst_payload);
    }
    // the walk is not vacuous: some seed filled the queue to more than half of the limit (seeded: the same
    // 574 513 bytes every time)
    assert!(
        best > MIC_UPLINK_MAX_BYTES / 2,
        "no seed filled the queue ({best} bytes at most)"
    );
}

/// The stages bound each other. The viewer's chunks go into the E-STALL input queue (8 MiB, 65 536
/// messages), the loop takes them into `MicState::push` (`pending` at most 16 packets, the uplink at most
/// 4096 packets / 1 MiB), the uplink drains into the loop's channel. A seeded interleaving of the three
/// actors (viewer pushes, loop takes input, loop takes uplink; the uplink is stalled for long stretches)
/// checks at every step: the input queue is within its bounds, the uplink within its limit, `pending`
/// within its backlog limit, and every byte the viewer got accepted is somewhere: in the input queue,
/// in `pending`, delivered, or dropped and counted.
#[test]
fn the_stages_bound_each_other() {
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
    for (seed, size) in [(1u64, 3840usize), (2, 96), (3, 2), (4, 960), (5, 192_000)] {
        let (tx, mut rx) = input_queue::channel();
        let (mut st, mut uplink) = wired(size);
        let delivered = Arc::new(AtomicU64::new(0));
        let mut rng = Lcg(seed);
        let mut accepted_audio = 0u64; // payload bytes (without the tag) that the input queue accepted
        let mut seq = 0u64;
        let mut taken_audio = 0u64; // payload bytes the loop took off the input queue
        let mut refused = false;
        let mut stall_until = 0u64;
        let chunk_len = viewer_mic_chunk(size).clamp(2, 3840);
        for step in 0..60_000u64 {
            match rng.next() % 10 {
                // the viewer sends a chunk
                0..=3 => {
                    let mut msg = vec![TAG_AUDIO];
                    msg.extend_from_slice(&numbered(seq, chunk_len));
                    seq += 1;
                    match tx.push(&msg) {
                        Ok(_) => accepted_audio += chunk_len as u64,
                        Err(_) => {
                            refused = true;
                            break;
                        }
                    }
                }
                // the loop takes one message off the input queue and pushes it into the microphone
                4..=8 => {
                    if let Ok(data) = rx.try_recv() {
                        assert_eq!(data[0], TAG_AUDIO);
                        taken_audio += (data.len() - 1) as u64;
                        st.push(&data[1..]);
                    }
                }
                // the loop takes an uplink message, but not during a stall
                _ => {
                    if step >= stall_until {
                        if take(&st, &mut uplink).is_some() {
                            delivered.fetch_add(size as u64, Ordering::AcqRel);
                        }
                        if rng.next().is_multiple_of(50) {
                            stall_until = step + 2000 + rng.next() % 3000;
                        }
                    }
                }
            }
            assert!(tx.len() <= input_queue::BACKLOG_MESSAGES);
            assert!(tx.bytes() <= input_queue::BACKLOG_BYTES);
            assert!(st.queued.load(Ordering::Acquire) <= st.uplink_limit());
            assert!(st.pending.len() <= st.backlog_limit());
            assert!(st.pending.len() <= MIC_HOLD_MAX);
            // conservation of the bytes the input queue accepted: still queued there (without tags),
            // taken by the loop (the payload went to `push`): pending + queued-or-taken uplink + dropped
            let in_input = tx.bytes() as u64 - tx.len() as u64; // one tag byte per message
            assert_eq!(
                accepted_audio,
                in_input + taken_audio,
                "the input queue's books"
            );
            let waiting = st.queued.load(Ordering::Acquire) as u64 * size as u64;
            let taken_off_uplink = delivered.load(Ordering::Acquire);
            assert_eq!(
                taken_audio,
                st.pending.len() as u64 + waiting + taken_off_uplink + st.drops.bytes,
                "step {step}, packet {size}: the microphone's books"
            );
        }
        assert!(
            !refused,
            "the input queue never filled in this interleaving (seed {seed})"
        );
    }
}

/// With the loop NOT taking at all (the E-STALL case) the input queue is what ends the session: the
/// viewer's chunks are accepted up to the input queue's bounds, then refused (the queue ends), and
/// nothing reaches the microphone state meanwhile. The microphone's own bound is never the limit here.
#[test]
fn a_loop_that_takes_nothing_is_stopped_by_the_input_queue_not_by_the_microphone() {
    let (tx, mut rx) = input_queue::channel();
    let (st, _uplink) = wired(3840);
    let mut accepted = 0usize;
    let mut chunk = vec![TAG_AUDIO];
    chunk.extend_from_slice(&[0u8; 3840]);
    let refusal = loop {
        match tx.push(&chunk) {
            Ok(_) => accepted += 1,
            Err(r) => break r,
        }
        assert!(
            accepted <= input_queue::BACKLOG_MESSAGES,
            "the message bound"
        );
    };
    assert!(matches!(refusal, input_queue::Refusal::Backlog));
    // 8 MiB / 3841 bytes per message
    assert_eq!(accepted, input_queue::BACKLOG_BYTES / chunk.len());
    assert!(tx.bytes() <= input_queue::BACKLOG_BYTES);
    assert_eq!(st.queued.load(Ordering::Acquire), 0);
    // the bytes the viewer got in are exactly what the bridge would find when it takes again
    let mut n = 0;
    while rx.try_recv().is_ok() {
        n += 1;
    }
    assert_eq!(n, accepted);
}

// ---------------------------------------------------------------------------
// Measurements (Linux RSS of the test process; run ONE at a time, alone:
//   cargo test --locked --bin vezha-agent -- --ignored --nocapture --test-threads=1 measure_uplink_<n>)
// ---------------------------------------------------------------------------

/// Resident growth of a queue that is filled to its limit and then flooded, with the REAL `RdpeaiClient`
/// as the sink (it encodes `DataIncoming` + `Data` for each packet) and a real unbounded channel, as in
/// `connect`. `size` is the packet size (frames per packet 1, channels size / 2, or 960 frames for
/// 3840). Prints the held packets, their payload and the resident growth per packet.
fn measure_uplink(size: usize, floods: usize) {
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
    // size = frames * channels * 2: one channel, `size / 2` frames (at most 48 000) or two channels
    let (frames, channels) = if size / 2 <= 48_000 {
        ((size / 2) as u32, 1u16)
    } else {
        ((size / 4) as u32, 2u16)
    };
    for pdu in [
        RdpeaiPdu::Version(VersionPdu::new(Version::V2)),
        RdpeaiPdu::Formats(FormatsPdu::server(pcm_formats())),
        RdpeaiPdu::Open(OpenPdu {
            frames_per_packet: frames,
            initial_format: 0,
            capture_format: pcm_format(channels, 48_000, 16),
        }),
    ] {
        client.process(7, &encode_vec(&pdu).unwrap()).unwrap();
    }
    assert_eq!(mic.lock().unwrap().packet_size, size);
    let chunk = vec![0u8; size];
    let before = rss();
    let pushes = floods.max(mic.lock().unwrap().uplink_limit() * 3);
    for _ in 0..pushes {
        mic.lock().unwrap().push(&chunk);
    }
    let after = rss();
    let st = mic.lock().unwrap();
    let held = st.queued.load(Ordering::Acquire);
    let grown = after.saturating_sub(before);
    println!(
        "QA E7 measure: packet {size} B: {pushes} pushed, {held} queued (limit {}), {} KiB payload, {} dropped; resident growth {} KiB = {} bytes per queued packet",
        st.uplink_limit(),
        held * size / 1024,
        st.drops.events,
        grown / 1024,
        grown / held.max(1)
    );
    drop(st);
    drop(cmd_rx);
}

#[test]
#[ignore = "QA measurement (Linux RSS; run alone): 2-byte packets"]
fn measure_uplink_2() {
    measure_uplink(2, 600_000);
}

#[test]
#[ignore = "QA measurement (Linux RSS; run alone): 96-byte packets"]
fn measure_uplink_96() {
    measure_uplink(96, 600_000);
}

#[test]
#[ignore = "QA measurement (Linux RSS; run alone): 256-byte packets (both limits meet)"]
fn measure_uplink_256() {
    measure_uplink(256, 600_000);
}

#[test]
#[ignore = "QA measurement (Linux RSS; run alone): 960-byte packets"]
fn measure_uplink_960() {
    measure_uplink(960, 600_000);
}

#[test]
#[ignore = "QA measurement (Linux RSS; run alone): 3840-byte packets (20 ms of 48 kHz stereo)"]
fn measure_uplink_3840() {
    measure_uplink(3840, 600_000);
}

#[test]
#[ignore = "QA measurement (Linux RSS; run alone): 192000-byte packets (the largest reachable)"]
fn measure_uplink_192000() {
    measure_uplink(192_000, 100_000);
}

/// The log of a ten-second stall, counted with a scoped subscriber. `#[ignore]`d because a scoped
/// subscriber on this callsite races the dev's log test through tracing's callsite-interest cache (the
/// E-VIEW-6 QA measured it): run alone. 500 chunks of 3840 bytes against a stalled loop = 227 drops; the
/// warnings are the 1st, 2nd, 4th ... 128th: 8.
#[test]
#[ignore = "QA measurement: install a scoped subscriber on the callsite of the drop log; run alone"]
fn measure_the_log_of_a_ten_second_stall() {
    use std::sync::atomic::AtomicUsize;
    use tracing_subscriber::layer::{Context, SubscriberExt};
    struct Count(Arc<AtomicUsize>);
    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Count {
        fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
            if *event.metadata().level() == tracing::Level::WARN {
                self.0.fetch_add(1, Ordering::AcqRel);
            }
        }
    }
    let warns = Arc::new(AtomicUsize::new(0));
    let subscriber = tracing_subscriber::registry().with(Count(warns.clone()));
    // the repo's one global subscriber first (batch 15 integration: the E-CONT-11 QA scan `econt11qa_every_scoped_capture_calls_the_global_install_and_does_not_just_name_it`
    // found this scoped capture, which the E-VIEW-7 QA added after the E-CONT-11 chain was cut; the scan reads the text between the nearest
    // `fn` line and the capture, so the call stands right in front of it): no call site is cached as disabled for the capture below, and no
    // global of its own takes the place of the capture that `grpc::renewal` reads
    crate::config::install_global_log_capture();
    tracing::subscriber::with_default(subscriber, || {
        let (mut st, _rx) = wired(3840);
        for seq in 0..500u64 {
            st.push(&numbered(seq, 3840));
        }
        assert_eq!(st.drops.events, 227);
    });
    println!(
        "QA E7: 227 drops logged as {} warnings",
        warns.load(Ordering::Acquire)
    );
    assert_eq!(warns.load(Ordering::Acquire), 8);
}
