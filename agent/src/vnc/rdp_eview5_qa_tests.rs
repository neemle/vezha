//! VEZHA-26 E-VIEW-5 QA: attacks on F5 (the microphone chunk the viewer is told). The dev's tests
//! cover the sizes that are over the queue's limit; these cover the sizes a server can say that are
//! not (0, 1, odd, u32::MAX), what the viewer accepts, and what the agent buffers when the server's
//! packet is huge (the cap is in the ANNOUNCEMENT only, so the server's packet size still decides how
//! much `MicState` holds).

use super::input_queue::{Accepted, Refusal};
use super::*;

fn status_of(frame: &[u8]) -> serde_json::Value {
    assert_eq!(frame[0], TAG_STATUS, "a status frame");
    serde_json::from_slice(&frame[1..]).expect("status json")
}

type SentPackets = Arc<Mutex<Vec<usize>>>;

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

/// The viewer's range rule for `mic_open` (`parseMicFormat` of `vnc.component.ts`: packet_size is an
/// integer in 64..=65536; anything else leaves the microphone off).
fn viewer_accepts(packet_size: usize) -> bool {
    (64..=65_536).contains(&packet_size)
}

/// The announcement for every size a server can say: never over the cap, equal to the server's size
/// when it fits, and always inside the viewer's accepted range once it is at least 64 (so a server's
/// big packet no longer switches the microphone off at the viewer).
#[test]
fn the_announcement_for_every_size_a_server_can_say() {
    for server in [
        0usize,
        1,
        3,
        63,
        64,
        65,
        3200,
        4096,
        MIC_CHUNK_MAX - 1,
        MIC_CHUNK_MAX,
        MIC_CHUNK_MAX + 1,
        65_535,
        65_536,
        65_537,
        1 << 20,
        u32::MAX as usize,
    ] {
        let (announced, _state, _sent) = open_mic(server);
        assert_eq!(announced, server.min(MIC_CHUNK_MAX), "server {server}");
        assert!(announced <= MIC_CHUNK_MAX);
        if server >= 64 {
            assert!(
                viewer_accepts(announced),
                "server {server}: the viewer would reject {announced}"
            );
        }
    }
}

/// A server that announces ZERO: the viewer is told 0 (it rejects it and keeps the microphone off,
/// as before the cap), and a viewer that sent audio anyway grows nothing and delivers nothing.
#[test]
fn a_server_that_announces_zero_buffers_and_delivers_nothing() {
    let (announced, state, sent) = open_mic(0);
    assert_eq!(announced, 0);
    assert!(!viewer_accepts(announced));
    for _ in 0..1000 {
        state.lock().unwrap().push(&vec![0u8; 65_532]);
    }
    assert_eq!(state.lock().unwrap().pending.len(), 0);
    assert!(sent.lock().unwrap().is_empty());
}

/// A server packet that is not a whole number of stereo samples is announced as it is when it fits
/// (the viewer cuts its chunks to what it is told; the agent re-chunks to the server's bytes anyway).
#[test]
fn an_odd_server_packet_is_passed_on_and_rechunked_exactly() {
    for server in [65usize, 3203, 4097] {
        let (announced, state, sent) = open_mic(server);
        assert_eq!(announced, server);
        // 5 server packets worth of viewer chunks of the announced size
        let mut total = 0usize;
        while total < 5 * server {
            state.lock().unwrap().push(&vec![1u8; announced]);
            total += announced;
        }
        let sent = sent.lock().unwrap().clone();
        assert!(sent.iter().all(|&n| n == server), "{server}: {sent:?}");
        assert_eq!(sent.len(), total / server);
    }
}

/// Every viewer message of the announced size is accepted by the production queue for the whole
/// range of server sizes, 1000 messages in a row with the bridge taking them (no refusal: the
/// session is never ended by its own microphone).
#[test]
fn a_thousand_microphone_messages_of_the_announced_size_are_never_refused() {
    for server in [
        64usize,
        4096,
        MIC_CHUNK_MAX,
        65_536,
        1 << 20,
        u32::MAX as usize,
    ] {
        let (announced, _state, _sent) = open_mic(server);
        // fail before allocating `announced` bytes: an uncapped announcement of 4 GiB must not run away
        assert!(
            announced <= MIC_CHUNK_MAX,
            "server {server}: announced {announced}"
        );
        let (tx, mut rx) = input_queue::channel();
        let mut message = vec![0u8; 1 + announced];
        message[0] = TAG_AUDIO;
        for _ in 0..1000 {
            let r: Result<Accepted, Refusal> = tx.push(&message);
            assert_eq!(
                r,
                Ok(Accepted::Queued),
                "server {server}, announced {announced}"
            );
            assert!(rx.try_recv().is_ok());
        }
    }
}

/// FINDING (low, by reading and measurement): the cap is in the announcement only, so the amount
/// `MicState` buffers is still bounded by the SERVER's packet size (`pending` is cleared only past
/// `16 x packet_size`). Before F5 a server packet over 64 KiB made the viewer reject the `mic_open`
/// (nothing was ever sent); now the viewer sends, and a server that announces a huge packet (u32::MAX)
/// and never takes one makes the agent hold every byte the viewer sends (192 KB/s of stereo 48 kHz
/// for as long as the session lives). A real Windows RDP server announces a few KiB; the peer is the
/// host's own Remote Desktop service. Red repro: the buffer must stay under a bound that does not
/// depend on the server (here 16 chunks of the announced size). FIXED in E-VIEW-6 (E5-3): the
/// backlog is sized by the server's packet capped to `MIC_BACKLOG_PACKET_CAP`; no longer ignored.
#[test]
fn a_huge_server_packet_does_not_let_the_agent_buffer_without_a_bound() {
    let (announced, state, _sent) = open_mic(u32::MAX as usize);
    assert!(announced <= MIC_CHUNK_MAX, "announced {announced}");
    for _ in 0..200 {
        state.lock().unwrap().push(&vec![0u8; announced]);
    }
    let held = state.lock().unwrap().pending.len();
    assert!(
        held <= 16 * announced,
        "the agent holds {held} bytes ({} MiB) of microphone audio for a packet the server will never complete",
        held >> 20
    );
}

/// The characterisation of the same behaviour, so that the finding stays a number. Before E-VIEW-6
/// 200 chunks of 65 532 bytes (13 MB, 68 s of stereo audio) were all held. Now the backlog is
/// `MIC_BACKLOG_MAX` (1 MiB) at most: a cycle of 17 chunks (16 fill it, the 17th does not fit and
/// the backlog is dropped with it) is one counted drop, so 200 chunks are 11 drops of 17 chunks
/// each, with 13 chunks held at the end, and nothing is ever delivered (the server never gets a
/// packet that it asked 4 GiB of).
#[test]
fn characterise_what_a_huge_server_packet_makes_the_agent_hold() {
    let (announced, state, sent) = open_mic(u32::MAX as usize);
    assert!(announced <= MIC_CHUNK_MAX, "announced {announced}");
    for _ in 0..200 {
        state.lock().unwrap().push(&vec![0u8; announced]);
    }
    let st = state.lock().unwrap();
    assert_eq!(st.pending.len(), 13 * announced);
    assert!(st.pending.len() <= MIC_BACKLOG_MAX);
    assert_eq!(
        st.drops,
        MicDrops {
            events: 11,
            bytes: 11 * 17 * announced as u64
        }
    );
    assert!(sent.lock().unwrap().is_empty());
}
