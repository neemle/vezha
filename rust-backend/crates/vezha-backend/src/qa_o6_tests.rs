//! VEZHA-36 O6 QA (an independent reviewer's tests, added next to the author's; nothing of the author's is changed): the exit paths of a
//! live-telemetry stream (a leaked viewer keeps an on-demand collector running on the agent), and the read through the bytes port on samples
//! of the reviewer's own generator.
//!
//! Plain tier: no database, no sockets (a paused clock, the in-memory directory double, a disabled cache, the real hub for the round trip).

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use async_trait::async_trait;
use bytes::Bytes;
use futures_util::{Stream, StreamExt};
use uuid::Uuid;
use vezha_application::testing::InMemoryAgentDirectory;
use vezha_application::{AgentDirectory, OnDemandFeature, TelemetryViewers};

use crate::proto::v1 as grpc;
use crate::redis_stub::disabled_cache;
use crate::*;

type Events = Pin<Box<dyn Stream<Item = Result<SseEvent, Infallible>> + Send>>;

const SECTIONS: TelemetrySections = TelemetrySections {
    processes: true,
    services: true,
    containers: true,
    web_stats: true,
    stream_web: true,
};

/// What `stream_live_telemetry` does after its checks: join every feature, then build the stream (which owns the guard). Since O6b the
/// handler calls `open_telemetry_stream`, and so does this helper (before it the helper repeated the handler's loop, which is how the
/// guard came to be built after the joins: VEZHA-36 O6b, F-1).
async fn open_stream(
    directory: Arc<dyn AgentDirectory>,
    viewers: Arc<dyn TelemetryViewers>,
    server: Uuid,
    features: Vec<OnDemandFeature>,
) -> Events {
    Box::pin(
        open_telemetry_stream(
            directory,
            viewers,
            disabled_cache(),
            server,
            SECTIONS,
            Arc::new(AtomicBool::new(true)),
            features,
        )
        .await,
    )
}

async fn settle() {
    // (the guard leaves from a task it spawns)
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
}

fn counts(double: &InMemoryAgentDirectory, server: Uuid) -> Vec<u32> {
    OnDemandFeature::ALL
        .iter()
        .map(|f| double.viewers(server, *f))
        .collect()
}

const ALL: [OnDemandFeature; 4] = OnDemandFeature::ALL;

/// A directory whose read panics (a bug in an implementation of the port): the viewers are the inner double's.
struct Bomb(Arc<InMemoryAgentDirectory>);

#[async_trait]
impl AgentDirectory for Bomb {
    async fn connected_count(&self) -> usize {
        self.0.connected_count().await
    }
    async fn latest_telemetry(&self, _server: Uuid) -> Option<Bytes> {
        panic!("the directory blew up");
    }
    fn ip_mismatch_ignored(&self, server: Uuid) -> bool {
        self.0.ip_mismatch_ignored(server)
    }
}

#[async_trait]
impl TelemetryViewers for Bomb {
    async fn viewer_joined(&self, server: Uuid, feature: OnDemandFeature) -> u32 {
        self.0.viewer_joined(server, feature).await
    }
    async fn viewer_left(&self, server: Uuid, feature: OnDemandFeature) {
        self.0.viewer_left(server, feature).await
    }
}

/// Every way a stream can end gives the viewers back, and a live stream KEEPS them (the guard rides in the stream's state).
#[tokio::test(start_paused = true)]
async fn every_exit_of_a_live_stream_releases_its_viewers_and_a_live_one_keeps_them() {
    let server = Uuid::new_v4();
    let double = Arc::new(InMemoryAgentDirectory::new());
    double.connect(server);

    // (a) built and never polled, then dropped (a response nobody read)
    let s = open_stream(double.clone(), double.clone(), server, ALL.to_vec()).await;
    assert_eq!(counts(&double, server), vec![1, 1, 1, 1]);
    settle().await;
    assert_eq!(
        counts(&double, server),
        vec![1, 1, 1, 1],
        "an unpolled stream still holds its viewers"
    );
    drop(s);
    settle().await;
    assert_eq!(counts(&double, server), vec![0; 4], "(a) never polled");

    // (b) polled three times: it holds the viewers across the polls, and gives them back when dropped
    let mut s = open_stream(double.clone(), double.clone(), server, ALL.to_vec()).await;
    for _ in 0..3 {
        assert!(s.next().await.is_some());
        settle().await;
        assert_eq!(
            counts(&double, server),
            vec![1, 1, 1, 1],
            "(b) a live stream holds them"
        );
    }
    drop(s);
    settle().await;
    assert_eq!(counts(&double, server), vec![0; 4], "(b) polled, dropped");

    // (c) the task that polls it is aborted while the stream sleeps between two events (a client that disconnects)
    let s = open_stream(double.clone(), double.clone(), server, ALL.to_vec()).await;
    let task = tokio::spawn(async move {
        let mut s = s;
        while s.next().await.is_some() {}
    });
    settle().await;
    assert_eq!(counts(&double, server), vec![1, 1, 1, 1]);
    task.abort();
    let _ = task.await;
    settle().await;
    assert_eq!(counts(&double, server), vec![0; 4], "(c) aborted");

    // (d) the watchdog ends the stream (`take_until`): the stream is dropped with the body
    let s = open_stream(double.clone(), double.clone(), server, ALL.to_vec()).await;
    let mut ended = s.take_until(std::future::ready(()));
    assert!(ended.next().await.is_none(), "the watchdog ended it");
    drop(ended);
    settle().await;
    assert_eq!(
        counts(&double, server),
        vec![0; 4],
        "(d) ended by the watchdog"
    );

    // (e) the stream PANICS (a bug of a directory): the unwinding drops the stream and the guard
    let bomb = Arc::new(Bomb(double.clone()));
    let s = open_stream(bomb.clone(), bomb.clone(), server, ALL.to_vec()).await;
    let task = tokio::spawn(async move {
        let mut s = s;
        s.next().await;
    });
    let joined = task.await;
    assert!(joined.is_err_and(|e| e.is_panic()), "the read panicked");
    settle().await;
    assert_eq!(counts(&double, server), vec![0; 4], "(e) panicked");

    // (f) two streams of the same server: the end of one gives back ITS viewers only
    let one = open_stream(double.clone(), double.clone(), server, ALL.to_vec()).await;
    let two = open_stream(
        double.clone(),
        double.clone(),
        server,
        vec![OnDemandFeature::Processes, OnDemandFeature::WebStats],
    )
    .await;
    assert_eq!(counts(&double, server), vec![2, 1, 1, 2]);
    drop(one);
    settle().await;
    assert_eq!(
        counts(&double, server),
        vec![1, 0, 0, 1],
        "(f) the other stream's viewers stay"
    );
    drop(two);
    settle().await;
    assert_eq!(counts(&double, server), vec![0; 4], "(f) both gone");

    // (g) another server's viewers are not touched by the end of this one's stream
    let other = Uuid::new_v4();
    double
        .viewer_joined(other, OnDemandFeature::Containers)
        .await;
    let s = open_stream(
        double.clone(),
        double.clone(),
        server,
        vec![OnDemandFeature::Containers],
    )
    .await;
    drop(s);
    settle().await;
    assert_eq!(double.viewers(other, OnDemandFeature::Containers), 1);
    assert_eq!(double.viewers(server, OnDemandFeature::Containers), 0);
}

async fn text_of(event: SseEvent) -> String {
    use axum::response::IntoResponse;
    let response =
        Sse::new(futures_util::stream::iter([Ok::<_, Infallible>(event)])).into_response();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("the frame");
    String::from_utf8(bytes.to_vec()).expect("a text frame")
}

/// The stream asks the directory at EVERY event (a stream that read the sample once would show the first one for ever), and an agent that
/// goes away turns the next event into the "no data" comment.
#[tokio::test(start_paused = true)]
async fn the_stream_reads_the_directory_at_every_event() {
    use prost::Message;
    let server = Uuid::new_v4();
    let double = Arc::new(InMemoryAgentDirectory::new());
    double.connect(server);
    let mut s = open_stream(double.clone(), double.clone(), server, Vec::new()).await;
    let report = |seq: u64| {
        let mut sample = crate::fake_agent::sample_telemetry(server);
        sample.seq = seq;
        assert!(double.report(server, Bytes::from(sample.encode_to_vec())));
    };
    // (an agent that is connected and has sent nothing: no data)
    let first = text_of(s.next().await.unwrap().unwrap()).await;
    assert_eq!(first.trim_end(), ": no data");
    report(1);
    let second = text_of(s.next().await.unwrap().unwrap()).await;
    assert!(second.contains("\"seq\":1"), "{second}");
    report(2);
    let third = text_of(s.next().await.unwrap().unwrap()).await;
    assert!(third.contains("\"seq\":2"), "{third}");
    double.disconnect(server);
    let fourth = text_of(s.next().await.unwrap().unwrap()).await;
    assert_eq!(fourth.trim_end(), ": no data");
}

/// A stream with no feature registers nothing and leaves nothing (the flags of the route are all off).
#[tokio::test(start_paused = true)]
async fn a_stream_with_no_collector_flags_registers_and_releases_nothing() {
    let server = Uuid::new_v4();
    let double = Arc::new(InMemoryAgentDirectory::new());
    let mut s = open_stream(double.clone(), double.clone(), server, Vec::new()).await;
    assert!(s.next().await.is_some());
    assert_eq!(counts(&double, server), vec![0; 4]);
    drop(s);
    settle().await;
    assert_eq!(counts(&double, server), vec![0; 4]);
}

struct Gen(u64);

impl Gen {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn text(&mut self) -> String {
        const PIECES: [&str; 12] = [
            "",
            "a",
            "nginx.service",
            "\u{f6}\u{e4}\u{fc}",
            "\u{1F600}\u{1F4A9}",
            "\u{0}",
            "line\nbreak\r\n\ttab",
            "\"quote\" \\ back",
            "--password=hunter2",
            "\u{202e}rtl",
            "\u{feff}bom",
            "/very/long/path/with/many/segments/and/more/and/more/and/more",
        ];
        let n = self.below(4);
        (0..n)
            .map(|_| PIECES[self.below(PIECES.len())])
            .collect::<Vec<_>>()
            .join("")
    }
    /// A number of every kind a double can hold but the negative zero (its difference is the author's `negzero` row) and NaN (which is not
    /// equal to itself: its bits are checked in the test below).
    fn number(&mut self) -> f64 {
        match self.below(9) {
            0 => 0.0,
            1 => f64::INFINITY,
            2 => f64::NEG_INFINITY,
            3 => f64::MAX,
            4 => f64::MIN_POSITIVE,
            5 => 5e-324,
            6 => -1.5,
            7 => (self.next() >> 11) as f64 / 7.0,
            _ => {
                let v = f64::from_bits(self.next());
                if v.is_nan() || v == 0.0 { 3.25 } else { v }
            }
        }
    }
    fn int(&mut self) -> i64 {
        [0, 1, -1, i64::MAX, i64::MIN, 1 << 40][self.below(6)]
    }
    fn labels(&mut self) -> std::collections::HashMap<String, String> {
        (0..self.below(4))
            .map(|_| (self.text(), self.text()))
            .collect()
    }
    fn metric(&mut self) -> grpc::MetricPoint {
        grpc::MetricPoint {
            metric_key: self.text(),
            labels: self.labels(),
            value: self.number(),
        }
    }
    fn many<T>(&mut self, max: usize, mut one: impl FnMut(&mut Self) -> T) -> Vec<T> {
        let n = self.below(max + 1);
        (0..n).map(|_| one(self)).collect()
    }
    fn timestamp(&mut self) -> Option<prost_types::Timestamp> {
        match self.below(3) {
            0 => None,
            1 => Some(prost_types::Timestamp::default()),
            _ => Some(prost_types::Timestamp {
                seconds: self.int(),
                nanos: (self.next() % 2_000_000_000) as i32 - 500_000_000,
            }),
        }
    }
    fn sample(&mut self) -> grpc::TelemetrySample {
        grpc::TelemetrySample {
            server_id: self.text(),
            session_id: self.text(),
            seq: self.next(),
            timestamp: self.timestamp(),
            metrics: self.many(6, |g| g.metric()),
            process_groups: self.many(4, |g| grpc::ProcessGroupSample {
                group_kind: (g.next() % 5) as i32 - 1, // 0..3 known, others unknown to the enum
                group_id: g.text(),
                labels: g.labels(),
                metrics: g.many(3, |g| g.metric()),
                is_watched: g.below(2) == 0,
            }),
            process_entries: self.many(40, |g| grpc::ProcessEntry {
                pid: g.next() as u32,
                ppid: g.next() as u32,
                name: g.text(),
                exe: g.text(),
                cmdline: g.text(),
                status: g.text(),
                user: g.text(),
                cpu_pct: g.number(),
                rss_mib: g.number(),
                virt_mib: g.number(),
                read_bytes_sec: g.number(),
                write_bytes_sec: g.number(),
                start_time: g.next(),
                iowait_ticks: g.next(),
            }),
            services: self.many(5, |g| grpc::ServiceInfo {
                name: g.text(),
                display_name: g.text(),
                status: g.text(),
                enabled: g.below(2) == 0,
                description: g.text(),
                is_agent: g.below(2) == 0,
            }),
            containers: self.many(4, |g| grpc::ContainerInfo {
                container_id: g.text(),
                name: g.text(),
                image: g.text(),
                state: (g.next() % 12) as i32,
                status: g.text(),
                created: g.int(),
                stack_name: g.text(),
                service_name: g.text(),
                ports: g.many(3, |g| grpc::ContainerPort {
                    private_port: g.next() as u32,
                    public_port: g.next() as u32,
                    protocol: g.text(),
                    ip: g.text(),
                }),
                cpu_pct: g.number(),
                memory_mib: g.number(),
                memory_limit_mib: g.number(),
                health_status: g.text(),
                read_kib_s: g.number(),
                write_kib_s: g.number(),
            }),
            web_stats: self.many(3, |g| grpc::WebStatsEntry {
                server_type: g.text(),
                vhost: g.text(),
                requests_per_min: g.int(),
                status_2xx: g.int(),
                status_3xx: g.int(),
                status_4xx: g.int(),
                status_5xx: g.int(),
                avg_response_time_ms: g.number(),
                bytes_sent: g.int(),
                top_by_count: g.many(2, |g| g.top_url()),
                top_by_time: g.many(2, |g| g.top_url()),
            }),
            stream_web: self.many(3, |g| grpc::StreamWebEntry {
                server_type: g.text(),
                container_key: g.text(),
                container_name: g.text(),
                format: g.text(),
                requests_per_min: g.int(),
                status_2xx: g.int(),
                status_3xx: g.int(),
                status_4xx: g.int(),
                status_5xx: g.int(),
                error_rate_pct: g.number(),
                top_offenders: g.many(2, |g| grpc::WebOffenderIp {
                    ip: g.text(),
                    count_4xx: g.int(),
                    count_5xx: g.int(),
                    total: g.int(),
                    error_rate_pct: g.number(),
                    last_seen: g.timestamp(),
                }),
                offender_count: g.int(),
                worst_error_rate_pct: g.number(),
            }),
            web_discovery: match self.below(3) {
                0 => None,
                1 => Some(grpc::WebServerDiscovery::default()),
                _ => Some(grpc::WebServerDiscovery {
                    native_detected: self.below(2) == 0,
                    streamed_detected: self.below(2) == 0,
                    streamed_containers: self.many(3, |g| g.text()),
                    logs_disabled: self.many(3, |g| g.text()),
                }),
            },
        }
    }
    fn top_url(&mut self) -> grpc::WebTopUrl {
        grpc::WebTopUrl {
            path: self.text(),
            count: self.int(),
            avg_time_ms: self.number(),
            bytes: self.int(),
            status: self.next() as i32,
        }
    }
}

/// The sample a handler reads through the port is the sample the hub holds, for 3000 samples of the reviewer's own generator (unicode,
/// extremes, empty and absent sub-messages, unknown enum values, labels, up to 40 processes). The negative zero is the author's named
/// difference and NaN is checked on its bits below.
#[tokio::test]
async fn the_hubs_sample_read_through_the_port_is_the_sample_the_hub_holds() {
    let hub = grpc_modes::AgentHub::new();
    let directory = grpc_modes::LocalAgentDirectory::new(hub.clone());
    let cache = disabled_cache();
    let server = Uuid::new_v4();
    let (tx, _rx) = tokio::sync::mpsc::channel(4);
    let registration = hub.register(server, tx).await;
    let mut gen_ = Gen(0x51ab_7e57_0b5e_55ed);
    for round in 0..3000 {
        let sample = gen_.sample();
        assert!(
            hub.store_telemetry(server, registration.generation, sample.clone())
                .await
        );
        let read = read_telemetry_sample(&directory, &cache, server)
            .await
            .expect("a sample");
        assert_eq!(read, sample, "round {round}");
        // what the cache path would have read (the bytes an ingress node publishes): the same sample, so the two paths agree
        let cached = {
            use prost::Message;
            grpc::TelemetrySample::decode(&sample.encode_to_vec()[..]).unwrap()
        };
        assert_eq!(
            read, cached,
            "round {round}: the local and the cache path agree"
        );
    }
}

/// NaN keeps its bits (payload and sign) through the port; infinities and the extremes too. (NaN is not equal to itself, so this is checked
/// on the bits.)
#[tokio::test]
async fn the_bits_of_non_finite_numbers_survive_the_port() {
    let hub = grpc_modes::AgentHub::new();
    let directory = grpc_modes::LocalAgentDirectory::new(hub.clone());
    let server = Uuid::new_v4();
    let (tx, _rx) = tokio::sync::mpsc::channel(4);
    let registration = hub.register(server, tx).await;
    let bits = [
        f64::NAN.to_bits(),
        0x7ff8_0000_0000_0001,
        0xfff8_dead_beef_0001,
        0x7ff0_0000_0000_0001,
        f64::INFINITY.to_bits(),
        f64::NEG_INFINITY.to_bits(),
        f64::MAX.to_bits(),
        5e-324f64.to_bits(),
    ];
    let sample = grpc::TelemetrySample {
        metrics: bits
            .iter()
            .map(|b| grpc::MetricPoint {
                metric_key: format!("k{b:x}"),
                labels: Default::default(),
                value: f64::from_bits(*b),
            })
            .collect(),
        ..Default::default()
    };
    assert!(
        hub.store_telemetry(server, registration.generation, sample)
            .await
    );
    let read = read_telemetry_sample(&directory, &disabled_cache(), server)
        .await
        .expect("a sample");
    let back: Vec<u64> = read.metrics.iter().map(|m| m.value.to_bits()).collect();
    assert_eq!(back, bits.to_vec());
}

/// The one difference the author found, pinned from the other side: a negative zero is a positive one after the port, in a singular
/// number, and stays itself inside a repeated one (a packed repeated field is not skipped by prost). Only singular defaults are dropped.
#[tokio::test]
async fn the_negative_zero_is_the_one_value_the_port_changes() {
    let hub = grpc_modes::AgentHub::new();
    let directory = grpc_modes::LocalAgentDirectory::new(hub.clone());
    let server = Uuid::new_v4();
    let (tx, _rx) = tokio::sync::mpsc::channel(4);
    let registration = hub.register(server, tx).await;
    let sample = grpc::TelemetrySample {
        metrics: vec![grpc::MetricPoint {
            metric_key: "z".into(),
            labels: Default::default(),
            value: -0.0,
        }],
        process_entries: vec![grpc::ProcessEntry {
            cpu_pct: -0.0,
            rss_mib: -0.0,
            ..Default::default()
        }],
        ..Default::default()
    };
    assert!(
        hub.store_telemetry(server, registration.generation, sample)
            .await
    );
    let read = read_telemetry_sample(&directory, &disabled_cache(), server)
        .await
        .expect("a sample");
    assert!(
        read.metrics[0].value.is_sign_positive(),
        "a singular -0.0 is 0.0 after the port"
    );
    assert!(read.process_entries[0].cpu_pct.is_sign_positive());
    // the JSON of the event is where a person would see it
    let json = build_telemetry_dto(&read, SECTIONS, true);
    let json = serde_json::to_string(&json).unwrap();
    assert!(
        !json.contains("-0.0") && !json.contains("\"value\":-0"),
        "{json}"
    );
}
