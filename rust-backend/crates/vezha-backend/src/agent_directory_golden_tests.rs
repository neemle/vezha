//! VEZHA-36 O6: the GOLDEN of what the handlers read of the agent hub (the call sites that O6 moves behind the `AgentDirectory` /
//! `TelemetryViewers` ports and `AgentGateway::reachable`).
//!
//! It was recorded FIRST, against the code of before O6 (`state.agent_hub.latest_telemetry` / `connected_count` /
//! `increment_viewers` / `decrement_viewers` in the handlers, and `remote_session_has_agent(gateway, has_bus, server)` in the two
//! remote-control upgrade routes), and the file `agent_directory_golden.txt` next to this one is that recording. The same generated
//! scenarios run, unchanged, against the code after O6: a row that differs is a change of behaviour of the backend.
//!
//! What it holds, by call site (the inventory is in `TESTING.md`, `## VEZHA-36 O6`):
//!
//! | call site | rows |
//! |---|---|
//! | `get_telemetry_sample` (server detail's web discovery, the services list, the containers routes) | the hub's sample first, else the cache's (hit, miss, garbage, error, stall), for every state of the hub |
//! | `build_sse_event` (the live-telemetry stream) | the same states, the frame the caller reads, for five sets of sections and both command-line levels |
//! | `connected_count` (the `vezha_connected_agents` gauge) | the count after each step of a generated script of registrations, replacements and endings |
//! | `increment_viewers` / `decrement_viewers` and the `ViewerGuard` (the on-demand collectors) | the `ConfigUpdate` the agent is pushed after each step of a generated script, the debounce of the last leave on the paused clock |
//! | `remote_session_has_agent` (the audit of VNC and docker exec) | every combination of "the hub holds the agent" and "the deployment has a bus" |
//!
//! Recording: `VEZHA_AGENT_DIRECTORY_GOLDEN_OUT=<path> cargo test ... agent_directory_golden` writes the rows to `<path>` instead of
//! comparing them. Not set in CI; the committed file is what is compared.
//!
//! The ONE part of this file that differs between the two trees is [`shim`]: the four one-line bridges between the scenario and the
//! call site (the call sites changed their parameters, not their behaviour). A sample's maps hold at most one entry, so the encoded
//! bytes (and the hash of the row) do not depend on the iteration order of a `HashMap`.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use uuid::Uuid;

use crate::fake_agent::sample_telemetry;
use crate::http_harness::TestApp;
use crate::nats_stub::NatsStub;
use crate::proto::v1 as grpc;
use crate::redis_stub::RedisStub;
use crate::*;

const GOLDEN: &str = include_str!("agent_directory_golden.txt");

/// The bridges to the call sites (the only code of the file that changes with O6).
mod shim {
    use super::*;

    use vezha_application::OnDemandFeature;

    /// The feature the hub knows by `name`, as the closed set of the port spells it.
    fn feature(name: &'static str) -> OnDemandFeature {
        OnDemandFeature::parse(name).expect("a feature of the closed set")
    }

    /// `build_sse_event` as the stream calls it, over the agent directory of `state` and the cache of `state`.
    pub(super) async fn sse_event(
        state: &AppState,
        server: Uuid,
        sections: TelemetrySections,
        full: bool,
    ) -> axum::response::sse::Event {
        build_sse_event(
            &*state.ports.agent_directory,
            &state.ports.cache,
            server,
            sections,
            full,
        )
        .await
    }

    /// What `/metrics` sets the gauge to.
    pub(super) async fn connected_count(state: &AppState) -> usize {
        state.ports.agent_directory.connected_count().await
    }

    /// The decision of the VNC and docker-exec routes: is there an agent to reach (audit rows are written only then).
    pub(super) async fn reachable(state: &AppState, server: Uuid) -> bool {
        state.ports.agents.reachable(server).await
    }

    /// `viewer_joined`, as the SSE handler registers a viewer of `feature`.
    pub(super) async fn join(state: &AppState, server: Uuid, name: &'static str) -> u32 {
        state
            .ports
            .telemetry_viewers
            .viewer_joined(server, feature(name))
            .await
    }

    /// `viewer_left`.
    pub(super) async fn leave(state: &AppState, server: Uuid, name: &'static str) {
        state
            .ports
            .telemetry_viewers
            .viewer_left(server, feature(name))
            .await
    }

    /// The guard the stream holds: dropping it leaves every feature.
    pub(super) fn guard(
        state: &AppState,
        server: Uuid,
        names: Vec<&'static str>,
    ) -> Box<dyn std::any::Any + Send> {
        Box::new(ViewerGuard {
            viewers: state.ports.telemetry_viewers.clone(),
            server_id: server,
            features: names.into_iter().map(feature).collect(),
        })
    }
}

/// DIFF-OLD, the ONE row of the golden that differs after the move: the negative zero comes back as the positive one (see
/// [`negative_zero_rows`]). The expected text is the recorded one with exactly that substitution, and nothing else may differ.
fn negative_zero_expected(recorded: &str) -> String {
    assert!(
        recorded.contains("\"value\":-0.0"),
        "the recorded row has no negative zero: {recorded}"
    );
    recorded.replace("\"value\":-0.0", "\"value\":0.0")
}

// ---------------------------------------------------------------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------------------------------------------------------------

/// FNV-1a 64: a stable hash of a text (the rows say the hash and the length of what a big sample renders to).
fn fnv(text: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in text.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// A tiny deterministic generator (xorshift64*): the scenarios are the same on every run and on both trees.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// The samples of the scenarios, by number: an empty one with a time, the fake agent's, a big one (300 processes, unicode,
/// secrets on the command lines), one with no time and non-finite numbers, one that is only a number.
fn variant(k: usize, server: Uuid) -> grpc::TelemetrySample {
    let mut sample = sample_telemetry(server);
    match k {
        0 => grpc::TelemetrySample {
            timestamp: sample.timestamp.clone(),
            ..Default::default()
        },
        1 => sample,
        2 => {
            sample.seq = 77;
            sample.process_entries = (0..300u32)
                .map(|i| grpc::ProcessEntry {
                    pid: i,
                    ppid: i / 3,
                    name: format!("pr\u{f6}ces-{i}"),
                    exe: format!("/usr/bin/p{i}"),
                    cmdline: format!("/usr/bin/p{i} --token=T{i} \u{1F600} \"q\""),
                    ..Default::default()
                })
                .collect();
            sample
        }
        3 => {
            sample.seq = u64::MAX;
            sample.timestamp = None;
            sample.metrics = vec![
                grpc::MetricPoint {
                    metric_key: "nan".to_string(),
                    labels: Default::default(),
                    value: f64::NAN,
                },
                grpc::MetricPoint {
                    metric_key: "inf".to_string(),
                    labels: [("k".to_string(), "v".to_string())].into(),
                    value: f64::INFINITY,
                },
                grpc::MetricPoint {
                    metric_key: "zero".to_string(),
                    labels: Default::default(),
                    value: 0.0,
                },
            ];
            sample
        }
        _ => {
            sample.seq = 5;
            sample.services.clear();
            sample.containers.clear();
            sample.web_stats.clear();
            sample.stream_web.clear();
            sample
        }
    }
}

/// What a sample is, as one text: its numbers and the hash of its encoded bytes.
fn sample_row(sample: Option<&grpc::TelemetrySample>) -> String {
    use prost::Message;
    match sample {
        None => "none".to_string(),
        Some(s) => {
            // (the server id of a scenario's sample is the scenario's own random uuid: not part of what the row says)
            let mut s = s.clone();
            s.server_id.clear();
            let bytes = s.encode_to_vec();
            format!(
                "seq={} metrics={} services={} containers={} processes={} encoded={}B#{:016x}",
                s.seq,
                s.metrics.len(),
                s.services.len(),
                s.containers.len(),
                s.process_entries.len(),
                bytes.len(),
                fnv(&String::from_utf8_lossy(&bytes))
            )
        }
    }
}

/// The frame an event is on the wire, canonical: the JSON of a `data:` line with sorted keys (the maps of the event are
/// `HashMap`s), and the time of a sample that has none (the time of the call) replaced by `<now>`.
async fn frame_row(event: axum::response::sse::Event) -> String {
    use axum::response::IntoResponse;
    let response = Sse::new(stream::iter([Ok::<_, Infallible>(event)])).into_response();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("the frame");
    let text = String::from_utf8(bytes.to_vec()).expect("a text frame");
    let mut out = Vec::new();
    for line in text.lines() {
        if let Some(data) = line.strip_prefix("data:") {
            let mut json: serde_json::Value =
                serde_json::from_str(data.trim()).expect("a JSON event");
            let unknown_time = json
                .get("timestamp")
                .and_then(|t| t.as_str())
                .is_some_and(|ts| !ts.starts_with("2026-01-01T00:00:00"));
            if unknown_time {
                json["timestamp"] = serde_json::Value::String("<now>".to_string());
            }
            let canonical = json.to_string();
            out.push(format!(
                "data len={} #{:016x} head={}",
                canonical.len(),
                fnv(&canonical),
                canonical.chars().take(70).collect::<String>()
            ));
        } else if !line.is_empty() {
            out.push(line.to_string());
        }
    }
    out.join(" | ")
}

const ALL: TelemetrySections = TelemetrySections {
    processes: true,
    services: true,
    containers: true,
    web_stats: true,
    stream_web: true,
};
const NONE: TelemetrySections = TelemetrySections {
    processes: false,
    services: false,
    containers: false,
    web_stats: false,
    stream_web: false,
};
const PROCESSES: TelemetrySections = TelemetrySections {
    processes: true,
    ..NONE
};
const SERVICES_AND_WEB: TelemetrySections = TelemetrySections {
    services: true,
    web_stats: true,
    ..NONE
};

/// The sections and the command-line level of the SSE rows: (name, sections, full command lines).
const SSE_CASES: [(&str, TelemetrySections, bool); 5] = [
    ("all/full", ALL, true),
    ("all/redacted", ALL, false),
    ("processes/full", PROCESSES, true),
    ("none/redacted", NONE, false),
    ("services+web/full", SERVICES_AND_WEB, true),
];

#[derive(Clone, Copy, Debug)]
enum HubState {
    /// No agent of the server is connected.
    Absent,
    /// An agent is connected and has sent nothing.
    NoSample,
    /// An agent is connected and the hub holds sample `k`.
    Sample(usize),
    /// An agent connected, was replaced by a newer stream (the old one's late sample is refused); the newer stream stored sample 2.
    Replaced,
    /// An agent sent sample 1, then a newer stream replaced it and has sent nothing yet.
    ReplacedBeforeTheNewSample,
    /// An agent sent sample 1 and went away.
    Ended,
}

impl HubState {
    fn name(self) -> String {
        match self {
            HubState::Absent => "hub: no agent".to_string(),
            HubState::NoSample => "hub: agent, no sample".to_string(),
            HubState::Sample(k) => format!("hub: sample {k}"),
            HubState::Replaced => "hub: replaced stream".to_string(),
            HubState::ReplacedBeforeTheNewSample => "hub: replaced, no new sample".to_string(),
            HubState::Ended => "hub: ended stream".to_string(),
        }
    }
}

/// Puts the hub of `state` in `hub_state` for `server`; the returned receivers keep the agents' channels open.
async fn arrange_hub(
    state: &AppState,
    server: Uuid,
    hub_state: HubState,
) -> Vec<mpsc::Receiver<Result<grpc::ServerToAgent, tonic::Status>>> {
    let hub = &state.agent_hub;
    let mut keep = Vec::new();
    let register = |keep: &mut Vec<_>| {
        let (tx, rx) = mpsc::channel(16);
        keep.push(rx);
        tx
    };
    match hub_state {
        HubState::Absent => {}
        HubState::NoSample => {
            let tx = register(&mut keep);
            let _ = hub.register(server, tx).await;
        }
        HubState::Sample(k) => {
            let tx = register(&mut keep);
            let registration = hub.register(server, tx).await;
            assert!(
                hub.store_telemetry(server, registration.generation, variant(k, server))
                    .await
            );
        }
        HubState::Replaced => {
            let old_tx = register(&mut keep);
            let old = hub.register(server, old_tx).await;
            let new_tx = register(&mut keep);
            let new = hub.register(server, new_tx).await;
            assert!(
                hub.store_telemetry(server, new.generation, variant(2, server))
                    .await
            );
            assert!(
                !hub.store_telemetry(server, old.generation, variant(1, server))
                    .await,
                "the replaced stream's sample is refused"
            );
        }
        HubState::ReplacedBeforeTheNewSample => {
            let old_tx = register(&mut keep);
            let old = hub.register(server, old_tx).await;
            assert!(
                hub.store_telemetry(server, old.generation, variant(1, server))
                    .await
            );
            let new_tx = register(&mut keep);
            let _new = hub.register(server, new_tx).await;
        }
        HubState::Ended => {
            let tx = register(&mut keep);
            let registration = hub.register(server, tx).await;
            assert!(
                hub.store_telemetry(server, registration.generation, variant(1, server))
                    .await
            );
            assert!(
                hub.deregister_if_current(server, registration.generation)
                    .await
            );
        }
    }
    keep
}

#[derive(Clone, Copy, Debug)]
enum CacheState {
    /// `REDIS_CONNECTION` unset: the disabled cache.
    Disabled,
    /// The key holds sample `k`.
    Hit(usize),
    /// The key is not there.
    Miss,
    /// The key holds bytes that are not a sample.
    Garbage,
    /// The server answers every `GET` with an error.
    Error,
    /// The server never answers a `GET` (the call site's 2 s bound ends it).
    Stall,
}

impl CacheState {
    fn name(self) -> String {
        match self {
            CacheState::Disabled => "cache: disabled".to_string(),
            CacheState::Hit(k) => format!("cache: sample {k}"),
            CacheState::Miss => "cache: miss".to_string(),
            CacheState::Garbage => "cache: garbage".to_string(),
            CacheState::Error => "cache: error".to_string(),
            CacheState::Stall => "cache: stall".to_string(),
        }
    }
}

/// The state of `app` with a cache in `cache_state` for `server`; the stub is returned to keep it alive.
async fn state_with_cache(
    app: &TestApp,
    server: Uuid,
    cache_state: CacheState,
) -> (AppState, Option<RedisStub>) {
    use prost::Message;
    let mut state = (*app.state).clone();
    let stub = match cache_state {
        CacheState::Disabled => None,
        other => {
            let stub = RedisStub::start().await;
            let key = format!("vezha:telemetry:{server}");
            match other {
                CacheState::Hit(k) => stub.put_blob(&key, variant(k, server).encode_to_vec()),
                CacheState::Garbage => stub.put_blob(&key, b"\xff\xfe not a sample \x00".to_vec()),
                CacheState::Error => stub.error_gets(),
                CacheState::Stall => stub.stall_gets(),
                CacheState::Miss | CacheState::Disabled => {}
            }
            Some(stub)
        }
    };
    if let Some(stub) = &stub {
        let cache = crate::redis_stub::cache_at(stub.url()).await;
        state.ports = Arc::new(vezha_application::Ports {
            cache,
            ..(*state.ports).clone()
        });
    }
    (state, stub)
}

// ---------------------------------------------------------------------------------------------------------------------------------
// the scenarios
// ---------------------------------------------------------------------------------------------------------------------------------

/// The sample of a server and the SSE event of it, for every state of the hub against every state of the cache.
async fn sample_rows() -> Vec<String> {
    let app = TestApp::unconnected().await;
    let mut rows = Vec::new();
    let hubs = [
        HubState::Absent,
        HubState::NoSample,
        HubState::Sample(0),
        HubState::Sample(1),
        HubState::Sample(2),
        HubState::Sample(3),
        HubState::Sample(4),
        HubState::Replaced,
        HubState::ReplacedBeforeTheNewSample,
        HubState::Ended,
    ];
    let caches = [
        CacheState::Disabled,
        CacheState::Hit(1),
        CacheState::Hit(3),
        CacheState::Miss,
        CacheState::Garbage,
        CacheState::Error,
        CacheState::Stall,
    ];
    for hub_state in hubs {
        for cache_state in caches {
            let server = Uuid::new_v4();
            let _agents = arrange_hub(&app.state, server, hub_state).await;
            let (state, _stub) = state_with_cache(&app, server, cache_state).await;
            let label = format!("{} / {}", hub_state.name(), cache_state.name());
            let hub_answers = !matches!(
                hub_state,
                HubState::Absent | HubState::NoSample | HubState::Ended
            );
            // a stalled cache is read for the length of the call site's bound: only the states that reach the cache, and few sections
            let reaches_stall = matches!(cache_state, CacheState::Stall) && !hub_answers;
            let sample = get_telemetry_sample(&state, server).await;
            rows.push(format!(
                "sample / {label} => {}",
                sample_row(sample.as_ref())
            ));
            let cases: &[(&str, TelemetrySections, bool)] = if reaches_stall {
                &SSE_CASES[1..2]
            } else {
                &SSE_CASES
            };
            for (name, sections, full) in cases {
                let event = shim::sse_event(&state, server, *sections, *full).await;
                rows.push(format!(
                    "sse / {label} / {name} => {}",
                    frame_row(event).await
                ));
            }
        }
    }
    rows
}

/// What the gauge of connected agents is set to after each step of a generated script of connections.
async fn count_rows() -> Vec<String> {
    let app = TestApp::unconnected().await;
    let servers: Vec<Uuid> = (0..6).map(|_| Uuid::new_v4()).collect();
    let mut generations: Vec<Option<u64>> = vec![None; servers.len()];
    let mut keep = Vec::new();
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut rows = vec![format!(
        "count / start => {}",
        shim::connected_count(&app.state).await
    )];
    for step in 0..90 {
        let i = rng.below(servers.len());
        let what = match rng.below(4) {
            // connect (a second connect of a connected server is a replacement)
            0 | 1 => {
                let (tx, rx) = mpsc::channel(4);
                keep.push(rx);
                let registration = app.state.agent_hub.register(servers[i], tx).await;
                generations[i] = Some(registration.generation);
                "connect"
            }
            // end the current stream
            2 => match generations[i] {
                Some(generation) => {
                    let removed = app
                        .state
                        .agent_hub
                        .deregister_if_current(servers[i], generation)
                        .await;
                    if removed {
                        generations[i] = None;
                    }
                    if removed {
                        "end (current)"
                    } else {
                        "end (stale)"
                    }
                }
                None => "end (nothing)",
            },
            // the end of a stream that is not the current one
            _ => match generations[i] {
                Some(generation) => {
                    let removed = app
                        .state
                        .agent_hub
                        .deregister_if_current(servers[i], generation.wrapping_sub(1))
                        .await;
                    if removed {
                        "end (older, removed!)"
                    } else {
                        "end (older, ignored)"
                    }
                }
                None => "end (older of nothing)",
            },
        };
        rows.push(format!(
            "count / step {step} server {i} {what} => {}",
            shim::connected_count(&app.state).await
        ));
    }
    rows
}

/// The `ConfigUpdate` an agent was pushed, as text.
fn config_rows(rx: &mut mpsc::Receiver<Result<grpc::ServerToAgent, tonic::Status>>) -> String {
    let mut pushes = Vec::new();
    while let Ok(message) = rx.try_recv() {
        match message {
            Ok(grpc::ServerToAgent {
                payload: Some(grpc::server_to_agent::Payload::ConfigUpdate(update)),
            }) => {
                let config = update.metric_config.unwrap_or_default();
                pushes.push(format!(
                    "config{:?} limit={}",
                    config.active_collectors, config.process_entry_limit
                ));
            }
            other => pushes.push(format!("other {:?}", other.map(|_| ()))),
        }
    }
    if pushes.is_empty() {
        "no push".to_string()
    } else {
        pushes.join(" ; ")
    }
}

/// Lets the spawned tasks of the hub and the paused clock run.
async fn settle(seconds: u64) {
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(Duration::from_secs(seconds)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
}

/// The viewers of the on-demand collectors: a generated script of joins and leaves over the four features of one agent, the
/// push the agent got after each step; the debounce of the last leave runs on the paused clock.
async fn viewer_rows() -> Vec<String> {
    let app = TestApp::unconnected().await;
    tokio::time::pause();
    let server = Uuid::new_v4();
    let (tx, mut rx) = mpsc::channel(256);
    let _registration = app.state.agent_hub.register(server, tx).await;
    let features: [&'static str; 4] = ["processes", "services", "containers", "web_stats"];
    let mut rng = Rng(0x1234_5678_9abc_def1);
    let mut rows = Vec::new();
    for step in 0..70 {
        let feature = features[rng.below(4)];
        if rng.below(5) < 3 {
            let count = shim::join(&app.state, server, feature).await;
            rows.push(format!(
                "viewers / step {step} join {feature} => count {count}; {}",
                config_rows(&mut rx)
            ));
        } else {
            shim::leave(&app.state, server, feature).await;
            // (a leave that takes a feature to zero pushes after the 5 s debounce; the other leaves push nothing)
            settle(6).await;
            rows.push(format!(
                "viewers / step {step} leave {feature} => {}",
                config_rows(&mut rx)
            ));
        }
    }
    // the guard of a stream: dropping it leaves each of its features
    for round in 0..3 {
        for f in features {
            // (start every round from nothing: leave what the script left, then settle; the script joins more than it leaves)
            for _ in 0..60 {
                shim::leave(&app.state, server, f).await;
            }
        }
        settle(6).await;
        let _ = config_rows(&mut rx);
        let held: Vec<&'static str> = match round {
            0 => vec!["processes"],
            1 => vec!["processes", "services", "containers", "web_stats"],
            _ => vec!["web_stats", "web_stats"],
        };
        let mut counts = Vec::new();
        for f in &held {
            counts.push(shim::join(&app.state, server, f).await);
        }
        let pushed_on_join = config_rows(&mut rx);
        let guard = shim::guard(&app.state, server, held.clone());
        drop(guard);
        settle(6).await;
        rows.push(format!(
            "viewers / guard round {round} {held:?} => joins {counts:?}; {pushed_on_join}; after the drop: {}",
            config_rows(&mut rx)
        ));
    }
    // a viewer of a server with no agent on this node: nothing to push to, the count still moves
    let nobody = Uuid::new_v4();
    let count = shim::join(&app.state, nobody, "processes").await;
    rows.push(format!("viewers / no agent => count {count}"));
    tokio::time::resume();
    rows
}

/// The viewers of a server whose agent is on ANOTHER node: no stream here, so the push of the configuration travels over the bus
/// (`publish_config`, what `business-api` does with `set_nats_for_config`), real time (the debounce of the last leave is 5 s).
async fn relayed_viewer_rows() -> Vec<String> {
    let stub = NatsStub::start().await;
    let app = TestApp::builder()
        .config_value("NATS_URL", &stub.url())
        .build()
        .await;
    app.state
        .agent_hub
        .set_nats_for_config(app.state.nats().expect("a bus"))
        .await;
    let server = Uuid::new_v4();
    let published = |stub: &NatsStub| -> String {
        let all = stub.published_on("vezha.");
        if all.is_empty() {
            return "nothing published".to_string();
        }
        all.iter()
            .map(|p| {
                format!(
                    "{} {}",
                    p.subject.replace(&server.to_string(), "<server>"),
                    p.text()
                )
            })
            .collect::<Vec<_>>()
            .join(" ; ")
    };
    let mut rows = Vec::new();
    let a = shim::join(&app.state, server, "processes").await;
    let b = shim::join(&app.state, server, "web_stats").await;
    let c = shim::join(&app.state, server, "processes").await;
    // (the publishes are made by the calls; the stub reads them from its socket, so wait for the two the joins make)
    let arrived = tokio::time::timeout(Duration::from_secs(5), async {
        while stub.published_on("vezha.").len() < 2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(arrived.is_ok(), "the two pushes of the first viewers");
    rows.push(format!(
        "relayed viewers / three joins => counts {a} {b} {c}; {}",
        published(&stub)
    ));
    shim::leave(&app.state, server, "processes").await;
    // (nothing is due: the count is still 1; give a wrong push time to arrive)
    tokio::time::sleep(Duration::from_millis(400)).await;
    rows.push(format!(
        "relayed viewers / a leave that keeps a viewer => {}",
        published(&stub)
    ));
    shim::leave(&app.state, server, "processes").await;
    shim::leave(&app.state, server, "web_stats").await;
    // the last leaves push after the 5 s debounce: wait for it (bounded)
    let before = stub.published_on("vezha.").len();
    let waited = tokio::time::timeout(Duration::from_secs(12), async {
        while stub.published_on("vezha.").len() < before + 2 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    rows.push(format!(
        "relayed viewers / the last leaves => pushed within the debounce: {}; {}",
        waited.is_ok(),
        published(&stub)
    ));
    rows
}

/// The data of an event as canonical JSON (sorted keys), in full.
async fn frame_json(event: axum::response::sse::Event) -> String {
    use axum::response::IntoResponse;
    let response = Sse::new(stream::iter([Ok::<_, Infallible>(event)])).into_response();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("the frame");
    let text = String::from_utf8(bytes.to_vec()).expect("a text frame");
    let data = text
        .lines()
        .find_map(|line| line.strip_prefix("data:"))
        .expect("a data line");
    serde_json::from_str::<serde_json::Value>(data.trim())
        .expect("a JSON event")
        .to_string()
}

/// A sample the hub holds with a NEGATIVE ZERO in it. A protobuf encoder leaves a field that equals its default out of the message (prost
/// compares `-0.0 == 0.0`, which is true), so a message an agent sent through prost never carries one and the hub never holds one, whatever
/// the agent computed; only a hand-written encoder can put the eight bytes of `-0.0` on the wire. O6 hands the sample out as the bytes of its
/// wire form, so the value that comes back is `0.0`: the one row of this file that differs after the move (see `negative_zero_expected`).
async fn negative_zero_rows() -> Vec<String> {
    let app = TestApp::unconnected().await;
    let server = Uuid::new_v4();
    let (tx, _rx) = mpsc::channel(4);
    let registration = app.state.agent_hub.register(server, tx).await;
    let sample = grpc::TelemetrySample {
        seq: 1,
        timestamp: Some(prost_types::Timestamp {
            seconds: 1_767_225_600,
            nanos: 0,
        }),
        metrics: vec![grpc::MetricPoint {
            metric_key: "negative-zero".to_string(),
            labels: Default::default(),
            value: -0.0,
        }],
        ..Default::default()
    };
    assert!(
        app.state
            .agent_hub
            .store_telemetry(server, registration.generation, sample)
            .await
    );
    let event = shim::sse_event(&app.state, server, NONE, false).await;
    vec![format!(
        "negzero / the hub holds a sample with a negative zero => {}",
        frame_json(event).await
    )]
}

/// The decision of the VNC and docker-exec routes for every combination of "the hub holds the agent" and "there is a bus".
async fn reach_rows() -> Vec<String> {
    let mut rows = Vec::new();
    let stub = NatsStub::start().await;
    let without_bus = TestApp::unconnected().await;
    let with_bus = TestApp::builder()
        .config_value("NATS_URL", &stub.url())
        .build()
        .await;
    for (bus_name, app) in [("no bus", &without_bus), ("a bus", &with_bus)] {
        let (here, elsewhere) = (Uuid::new_v4(), Uuid::new_v4());
        rows.push(format!(
            "reach / {bus_name} / nobody here => {}",
            shim::reachable(&app.state, here).await
        ));
        let (tx, _rx) = mpsc::channel(4);
        let registration = app.state.agent_hub.register(here, tx).await;
        rows.push(format!(
            "reach / {bus_name} / the agent is here => {}; another server => {}",
            shim::reachable(&app.state, here).await,
            shim::reachable(&app.state, elsewhere).await
        ));
        let _ = app
            .state
            .agent_hub
            .deregister_if_current(here, registration.generation)
            .await;
        rows.push(format!(
            "reach / {bus_name} / the agent left => {}",
            shim::reachable(&app.state, here).await
        ));
    }
    rows
}

#[tokio::test]
async fn what_the_handlers_read_of_the_agent_hub_is_what_it_always_was() {
    let mut rows = Vec::new();
    rows.extend(reach_rows().await);
    rows.extend(negative_zero_rows().await);
    rows.extend(count_rows().await);
    rows.extend(sample_rows().await);
    rows.extend(relayed_viewer_rows().await);
    rows.extend(viewer_rows().await);
    let text = rows.join("\n") + "\n";
    if let Ok(path) = std::env::var("VEZHA_AGENT_DIRECTORY_GOLDEN_OUT") {
        std::fs::write(&path, &text).expect("write the golden");
        return;
    }
    let golden: Vec<&str> = GOLDEN.lines().collect();
    let mut differing = 0;
    for (i, row) in rows.iter().enumerate() {
        let recorded = golden.get(i).copied();
        let expected = match recorded {
            Some(recorded) if recorded.starts_with("negzero / ") => {
                differing += 1;
                Some(negative_zero_expected(recorded))
            }
            other => other.map(str::to_string),
        };
        assert_eq!(
            Some(row.as_str()),
            expected.as_deref(),
            "row {i} differs from the golden"
        );
    }
    assert_eq!(differing, 1, "exactly one row differs by design");
    assert_eq!(
        golden.len(),
        rows.len(),
        "the golden has rows the run did not produce"
    );
}
