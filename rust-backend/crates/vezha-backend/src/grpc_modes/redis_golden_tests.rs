//! VEZHA-36 O2b: the GOLDEN of the three Redis call sites of the backend, written on the code BEFORE the call sites moved onto the
//! `CacheStore` port (it was green on that code; the migration commit changes ONLY the seam below and the assertions marked
//! `O2b DIFFERENCE`, each listed in `rust-backend/TESTING.md`, `## VEZHA-36 O2b`).
//!
//! What is frozen, against the scripted RESP server of the backend's tests (`redis_stub.rs`, which now records every command as BYTES):
//!
//! * the telemetry WRITE (`publish_telemetry_to_redis`): exactly one command, `SET vezha:telemetry:{server} <protobuf bytes> EX 30`; a
//!   Redis error is a warning that names the server and nothing else happens; without a cache nothing is sent;
//! * the telemetry READ (`read_telemetry_from_redis`, and the live stream's `build_sse_event` over it): exactly one `GET` of the same key;
//!   a hit decodes, an error, a garbage value and a read that never answers (bounded at `TELEMETRY_REDIS_TIMEOUT`) are "no sample"; and
//!   the MISS, which today reads as an EMPTY sample (F5);
//! * the hello nonce CLAIM (`ReplayGuard`): twenty `(server, nonce, timestamp)` vectors whose key (the first 16 bytes of the SHA-256 of
//!   the nonce, written out by `sha256sum`, not by this code) and `EX` are pinned, exactly one `SET key 1 NX EX n` per claim and no other
//!   command;
//! * the connection (`connect_redis_at`): a server that answers is connected to; an address the client cannot parse is `None`; a server
//!   that REFUSES stalls the start-up for minutes (F1: the client retries inside the call; measured on a real client in `## VEZHA-36 O2
//!   QA and TL review`, 473 s per attempt; here on paused time, so the minutes are virtual).
//!
//! The bounds, the counters, the pause and the open / closed choice of the replay guard are pinned by `nonce_cache_tests` and
//! `nonce_cache_qa_o2_tests`, the bound of the telemetry write by `tunnel_closed_tests/publish_bound.rs`, the live stream by
//! `telemetry_redaction_tests` and the `http_characterization_*` suites: unchanged by O2b but for their seam.

use super::*;
use crate::nonce_cache::{NonceCache, ReplayGuard};
use crate::redis_stub::RedisStub;
use axum::response::IntoResponse;
use std::convert::Infallible;
use std::time::Duration;

// -------------------------------------------------------------------------------------------- the seam

/// What the call sites hold. O2b DIFFERENCE (seam): `Arc<dyn CacheStore>`.
type Cache = Option<redis::aio::ConnectionManager>;

/// A cache over the stub (the connect of the process).
async fn cache_on(stub: &RedisStub) -> Cache {
    crate::connect_redis_at(stub.url()).await
}

/// The deployment with no `REDIS_CONNECTION`. O2b DIFFERENCE (seam): a `DisabledCache`.
fn no_cache() -> Cache {
    None
}

// ------------------------------------------------------------------------------------------ the fixtures

const T0: i64 = 1_800_000_000;

fn server_a() -> Uuid {
    Uuid::parse_str("0f8fad5b-d9cb-469f-a165-70867728950e").unwrap()
}

fn sample(server: Uuid) -> grpc::TelemetrySample {
    grpc::TelemetrySample {
        server_id: server.to_string(),
        seq: 41,
        metrics: vec![
            grpc::MetricPoint {
                metric_key: "cpu.usage_percent".to_string(),
                labels: Default::default(),
                value: 12.5,
            },
            grpc::MetricPoint {
                metric_key: "mem.used_bytes".to_string(),
                labels: Default::default(),
                value: 1_048_576.0,
            },
        ],
        ..Default::default()
    }
}

fn telemetry_key(server: Uuid) -> String {
    format!("vezha:telemetry:{server}")
}

/// The commands the call sites sent, as text for the readable ones.
fn args(command: &[Vec<u8>]) -> Vec<String> {
    command
        .iter()
        .map(|a| String::from_utf8_lossy(a).into_owned())
        .collect()
}

async fn frame(event: axum::response::sse::Event) -> String {
    let response = axum::response::sse::Sse::new(futures_util::stream::iter([Ok::<_, Infallible>(
        event,
    )]))
    .into_response();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("the frame");
    String::from_utf8(bytes.to_vec()).expect("a text frame")
}

const SECTIONS: crate::http::telemetry_live::TelemetrySections =
    crate::http::telemetry_live::TelemetrySections {
        processes: true,
        services: true,
        containers: true,
        web_stats: true,
        stream_web: true,
    };

// -------------------------------------------------------------------------------------- the telemetry write

#[tokio::test]
async fn golden_the_telemetry_write_is_one_set_with_the_key_the_protobuf_bytes_and_ex_30() {
    use prost::Message;
    let stub = RedisStub::start().await;
    let cache = cache_on(&stub).await;
    let hub = AgentHub::new();
    let server = server_a();
    let sample = sample(server);
    publish_telemetry_to_redis(&hub, &cache, server, &sample).await;
    let sent = stub.recorded();
    assert_eq!(sent.len(), 1, "exactly one command: {:?}", sent.iter().map(|c| args(c)).collect::<Vec<_>>());
    let command = &sent[0];
    assert_eq!(command.len(), 5);
    assert_eq!(command[0], b"SET");
    assert_eq!(
        command[1],
        b"vezha:telemetry:0f8fad5b-d9cb-469f-a165-70867728950e"
    );
    assert_eq!(command[2], sample.encode_to_vec(), "the value is the encoded sample, byte for byte");
    assert_eq!(command[3], b"EX");
    assert_eq!(command[4], b"30");
    // a second sample of the same server is a second SET of the same key (an overwrite, a new time to live)
    publish_telemetry_to_redis(&hub, &cache, server, &grpc::TelemetrySample { seq: 42, ..sample }).await;
    assert_eq!(stub.set_count(&telemetry_key(server)), 2);
    assert_eq!(stub.recorded().len(), 2, "nothing but the two SETs");
}

#[tokio::test]
async fn golden_a_redis_error_on_the_write_is_a_warning_that_names_the_server_and_nothing_else() {
    crate::enrolment_otp_tests::capture_warnings();
    let stub = RedisStub::start().await;
    let cache = cache_on(&stub).await;
    stub.error_sets();
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    publish_telemetry_to_redis(&hub, &cache, server, &sample(server)).await;
    assert_eq!(stub.recorded().len(), 1, "the SET was sent once, not retried");
    let lines: Vec<String> = crate::enrolment_otp_tests::capture_warnings()
        .text()
        .lines()
        .filter(|l| l.contains(&server.to_string()))
        .map(|l| l.trim_start().to_string())
        .collect();
    assert_eq!(lines.len(), 1, "one warning names the server: {lines:#?}");
    assert!(
        lines[0].starts_with("WARN vezha_backend::grpc_modes::nats_dispatch: "),
        "{}",
        lines[0]
    );
    assert!(
        lines[0].contains("failed to publish telemetry to Redis"),
        "{}",
        lines[0]
    );
    // a failed SET is not a publish that timed out: nothing dropped, no pause
    assert_eq!(hub.tunnel_relay_stats().redis_publish_dropped, 0);
    publish_telemetry_to_redis(&hub, &cache, server, &sample(server)).await;
    assert_eq!(stub.recorded().len(), 2, "the next sample is tried again");
}

#[tokio::test]
async fn golden_without_a_cache_the_write_sends_nothing_and_says_nothing() {
    crate::enrolment_otp_tests::capture_warnings();
    let cache = no_cache();
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    publish_telemetry_to_redis(&hub, &cache, server, &sample(server)).await;
    let said: Vec<String> = crate::enrolment_otp_tests::capture_warnings()
        .text()
        .lines()
        .filter(|l| l.contains(&server.to_string()))
        .map(str::to_string)
        .collect();
    assert!(said.is_empty(), "{said:?}");
    assert_eq!(hub.tunnel_relay_stats().redis_publish_dropped, 0);
}

// --------------------------------------------------------------------------------------- the telemetry read

#[tokio::test]
async fn golden_the_telemetry_read_is_one_get_of_the_key_and_a_hit_decodes() {
    use prost::Message;
    let stub = RedisStub::start().await;
    let cache = cache_on(&stub).await;
    let server = server_a();
    stub.put_blob(&telemetry_key(server), sample(server).encode_to_vec());
    let got = crate::read_telemetry_from_redis(&cache, server).await;
    assert_eq!(got, Some(sample(server)));
    let sent = stub.recorded();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        args(&sent[0]),
        vec![
            "GET".to_string(),
            "vezha:telemetry:0f8fad5b-d9cb-469f-a165-70867728950e".to_string()
        ]
    );
}

#[tokio::test]
async fn golden_a_miss_reads_today_as_an_empty_sample_f5() {
    let stub = RedisStub::start().await;
    let cache = cache_on(&stub).await;
    // O2b DIFFERENCE (F5, B2): a miss is `None` (the port's answer); the `GET` of a key that is not there used to decode as the
    // EMPTY sample (a nil reply read as a `Vec<u8>` is empty)
    assert_eq!(
        crate::read_telemetry_from_redis(&cache, Uuid::new_v4()).await,
        Some(crate::proto::v1::TelemetrySample::default()),
        "F5: today a miss is the empty sample"
    );
    assert_eq!(stub.recorded().len(), 1);
}

#[tokio::test]
async fn golden_an_error_a_garbage_value_and_a_hang_are_no_sample() {
    // an error answer
    let stub = RedisStub::start().await;
    let cache = cache_on(&stub).await;
    stub.error_gets();
    assert_eq!(crate::read_telemetry_from_redis(&cache, Uuid::new_v4()).await, None);
    // a value that is not a sample
    let stub = RedisStub::start().await;
    let cache = cache_on(&stub).await;
    let server = Uuid::new_v4();
    stub.put_blob(&telemetry_key(server), vec![0xff, 0xff, 0xff, 0xff]);
    assert_eq!(crate::read_telemetry_from_redis(&cache, server).await, None);
    // no cache at all
    assert_eq!(crate::read_telemetry_from_redis(&no_cache(), Uuid::new_v4()).await, None);
}

#[tokio::test(start_paused = true)]
async fn golden_a_read_that_never_answers_is_no_sample_at_the_bound_of_two_seconds() {
    let stub = RedisStub::start().await;
    let cache = cache_on(&stub).await;
    stub.stall_gets();
    let started = tokio::time::Instant::now();
    let got = crate::read_telemetry_from_redis(&cache, Uuid::new_v4()).await;
    assert_eq!(got, None);
    let took = started.elapsed();
    assert!(
        took >= crate::TELEMETRY_REDIS_TIMEOUT && took < crate::TELEMETRY_REDIS_TIMEOUT * 2,
        "{took:?}"
    );
    assert_eq!(crate::TELEMETRY_REDIS_TIMEOUT, Duration::from_secs(2));
}

#[tokio::test]
async fn golden_the_live_stream_reads_redis_only_when_the_hub_has_no_sample() {
    use prost::Message;
    let stub = RedisStub::start().await;
    let cache = cache_on(&stub).await;
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    stub.put_blob(&telemetry_key(server), sample(server).encode_to_vec());
    // the hub has none: the event is built from the Redis sample
    let text = frame(crate::build_sse_event(&hub, &cache, server, SECTIONS, true).await).await;
    assert!(text.starts_with("data: {"), "{text}");
    assert!(text.contains("\"seq\":41") && text.contains("cpu.usage_percent"), "{text}");
    assert_eq!(stub.recorded().len(), 1, "one GET");
}

#[tokio::test]
async fn golden_the_live_stream_for_a_server_with_no_sample_anywhere_today() {
    let stub = RedisStub::start().await;
    let cache = cache_on(&stub).await;
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let text = frame(crate::build_sse_event(&hub, &cache, server, SECTIONS, true).await).await;
    // O2b DIFFERENCE (F5, B2, the user-visible one): the stream sends the `no data` comment (as it does with no Redis at all), where
    // today a Redis that is configured but has no sample sends an EMPTY event (seq 0, no metrics, the timestamp of now)
    assert!(text.starts_with("data: {"), "F5: an empty event today: {text}");
    assert!(text.contains("\"seq\":0") && text.contains("\"metrics\":[]"), "{text}");
    // and with no Redis configured it is the comment, today and after
    let text = frame(crate::build_sse_event(&hub, &no_cache(), server, SECTIONS, true).await).await;
    assert_eq!(text, ": no data\n\n");
}

// ------------------------------------------------------------------------------------------ the nonce claim

/// (server, nonce, hello timestamp relative to T0, the expected `EX`, the expected digest hex: the first 16 bytes of the SHA-256 of
/// the nonce as `printf %s <nonce> | sha256sum | cut -c1-32` prints them).
const VECTORS: [(u128, &str, i64, u64, &str); 20] = [
    (1, "", 0, 150, "e3b0c44298fc1c149afbf4c8996fb924"),
    (2, "a", 0, 150, "ca978112ca1bbdcafac231b39a23dc4d"),
    (3, "abc", 100, 250, "ba7816bf8f01cfea414140de5dae2223"),
    (4, "00000000000000000000000000000001", -100, 50, "e0cca2965509df678c8064f5e0b90760"),
    (5, "00000000000000000000000000000002", -119, 31, "d2b1f1d83f0ad4f52dec8a1e2091f5c9"),
    (6, "ffffffffffffffffffffffffffffffff", 120, 270, "352302489bc2fcf025cf00cda8308033"),
    (7, "nonce with spaces", -120, 30, "8e192ecee88a656353b07586bbea188e"),
    (8, "\u{fc}n\u{ef}c\u{f6}d\u{e9}-nonce", 0, 150, "9b1898eb6443bb9220a4104c1357c1e9"),
    (9, "0123456789abcdef0123456789abcdef", -10_000, 30, "3eb1bd439947eb762998e566ccc2e099"),
    (10, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", 10_000, 270, "22a48051594c1949deed7040850c1f0f"),
    (11, "dGVzdC1ub25jZS1iYXNlNjQ=", 0, 150, "204d58b89d8ae51aeeca1cb5f0fd8262"),
    (12, "a:b:c", 0, 150, "b0ee04f880c4ff4261479e2e7822b741"),
    (13, "vezha:hello-nonce", 0, 150, "778c4da4a58de8b8a233475d086a395e"),
    (14, "12345678-1234-5678-1234-567812345678", 0, 150, "749408f8a9da785412c79bcdefaacb92"),
    (15, "x", 0, 150, "2d711642b726b04401627ca9fbac32f5"),
    (16, "xx", 0, 150, "5dde896887f6754c9b15bfe3a441ae48"),
    (17, "0", 0, 150, "5feceb66ffc86f38d952786c6d696c79"),
    (18, "11111111111111111111111111111111", 0, 150, "8a83665f3798727f14f92ad0e6c99fda"),
    (19, "tab\tnonce", 0, 150, "6c3e569e9aef9dc89c20931bb6d1b517"),
    (20, "the quick brown fox jumps over the lazy dog", 0, 150, "05c6e08f1d9fdafa03147fcb8f82f124"),
];

fn guard_over(cache: Cache) -> ReplayGuard {
    let clock = Arc::new(|| T0);
    ReplayGuard::with_cache(NonceCache::with_clock(10_000, 1_000, clock), cache)
}

#[tokio::test]
async fn golden_the_nonce_claim_is_one_set_nx_ex_with_the_key_of_the_vector_table() {
    for (server, nonce, delta, ex, digest) in VECTORS {
        let stub = RedisStub::start().await;
        let guard = guard_over(cache_on(&stub).await);
        let server = Uuid::from_u128(server);
        assert_eq!(guard.admit(server, nonce, T0 + delta).await, Ok(()), "{nonce:?}");
        let sent = stub.recorded();
        assert_eq!(sent.len(), 1, "{nonce:?}: exactly one command");
        assert_eq!(
            args(&sent[0]),
            vec![
                "SET".to_string(),
                format!("vezha:hello-nonce:{server}:{digest}"),
                "1".to_string(),
                "NX".to_string(),
                "EX".to_string(),
                ex.to_string(),
            ],
            "{nonce:?}"
        );
    }
}

#[tokio::test]
async fn golden_the_same_claim_on_another_replica_is_a_replay_and_a_failed_one_is_open_or_closed() {
    use crate::nonce_cache::Refused;
    // two replicas (two guards, two local caches) share one Redis
    let stub = RedisStub::start().await;
    let a = guard_over(cache_on(&stub).await);
    let b = guard_over(cache_on(&stub).await);
    let server = Uuid::from_u128(7);
    assert_eq!(a.admit_closed(server, "shared", T0).await, Ok(()));
    assert_eq!(b.admit(server, "shared", T0).await, Err(crate::nonce_cache::Replayed));
    assert_eq!(b.redis_counters(), (1, 0));
    assert_eq!(b.admit_closed(server, "shared", T0).await, Err(Refused::Replayed));
    // the layer fails: open admits (counted, paused), closed refuses (counted, asked again)
    stub.error_sets();
    assert_eq!(a.admit(server, "fresh-open", T0).await, Ok(()));
    assert_eq!(a.redis_counters(), (0, 1));
    assert_eq!(
        a.admit_closed(server, "fresh-closed", T0).await,
        Err(Refused::SharedLayerUnavailable)
    );
    assert_eq!(a.redis_fail_closed(), 1);
    // with no cache at all both modes have the local layer alone
    let local = guard_over(no_cache());
    assert_eq!(local.admit(server, "n1", T0).await, Ok(()));
    assert_eq!(local.admit_closed(server, "n2", T0).await, Ok(()));
    assert_eq!(local.admit(server, "n1", T0).await, Err(crate::nonce_cache::Replayed));
    assert_eq!(local.admit_closed(server, "n2", T0).await, Err(Refused::Replayed));
    assert_eq!(local.redis_counters(), (0, 0));
}

// ------------------------------------------------------------------------------------------ the connection

#[tokio::test]
async fn golden_a_server_that_answers_is_connected_to_and_an_unusable_address_is_none() {
    let stub = RedisStub::start().await;
    assert!(crate::connect_redis_at(stub.url()).await.is_some());
    // both address forms of the deployment: `host:port` and a URL
    let hostport = stub.url().trim_start_matches("redis://").to_string();
    assert!(crate::connect_redis_at(hostport).await.is_some());
    // an address the client cannot parse is `None` at once (no retry, no pause)
    let started = tokio::time::Instant::now();
    assert!(crate::connect_redis_at("redis://[::1".to_string()).await.is_none());
    assert!(started.elapsed() < Duration::from_secs(1));
}

/// F1, as it is TODAY: a refused connection stalls the start-up for minutes. On paused time the sleeps of the client's retries
/// are virtual (the refusal itself is real and instant): the call returns `None` after at least the four pauses of the loop and the
/// retries inside each attempt (about 300 s of virtual time per attempt at the least, 473 s measured on the real clock). O2b
/// DIFFERENCE: the process starts within seconds, whatever Redis does.
#[tokio::test(start_paused = true)]
async fn golden_a_refused_connection_stalls_the_start_up_for_minutes_f1() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener); // nothing listens here any more: refused
    let started = tokio::time::Instant::now();
    let got = crate::connect_redis_at(format!("127.0.0.1:{port}")).await;
    assert!(got.is_none());
    assert!(
        started.elapsed() > Duration::from_secs(600),
        "four attempts of five minutes each and more: {:?}",
        started.elapsed()
    );
}
