//! VEZHA-36 O6: the agent directory ports: the double passes the contract, the contract notices every way an implementation can be wrong
//! (a family of deliberately broken implementations, each a "plant" the suite must turn red), the closed set of features, the placeholder
//! and the routing gateway's `reachable`.

use std::collections::{HashMap, HashSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use bytes::Bytes;
use uuid::Uuid;

use crate::testing::{
    DirectoryEnd, Doubles, InMemoryAgentDirectory, InMemoryAgents, block_on,
    port_contract_agent_directory, port_contract_telemetry_viewers,
};
use crate::{
    AgentDirectory, AgentGateway, Command, CommandReply, GatewayError, LiveSessionCounts,
    OnDemandFeature, Ports, RoutingGateway, SessionId, TelemetryViewers, Tunnel, TunnelKind,
};

const A: Uuid = Uuid::from_u128(0xa);
const B: Uuid = Uuid::from_u128(0xb);

/// The agents' side over the double.
struct DoubleEnd<D>(Arc<D>);

fn wire(server: Uuid, n: u64) -> Bytes {
    Bytes::from(format!("sample {server} #{n}"))
}

#[async_trait]
impl DirectoryEnd for DoubleEnd<InMemoryAgentDirectory> {
    async fn connect(&self, server: Uuid) {
        self.0.connect(server);
    }
    async fn disconnect(&self, server: Uuid) {
        self.0.disconnect(server);
    }
    async fn report(&self, server: Uuid, n: u64) -> Bytes {
        let bytes = wire(server, n);
        assert!(self.0.report(server, bytes.clone()));
        bytes
    }
    async fn ignore_for_address(&self, server: Uuid, ignored: bool) {
        self.0.ignore_for_address(server, ignored);
    }
}

fn panic_text(run: impl FnOnce()) -> Option<String> {
    let result = catch_unwind(AssertUnwindSafe(run));
    result.err().map(|payload| {
        payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_string()))
            .unwrap_or_default()
    })
}

// ---------------------------------------------------------------------------------------------------------------------------------
// the double passes
// ---------------------------------------------------------------------------------------------------------------------------------

#[test]
fn the_double_passes_the_directory_contract() {
    let double = Arc::new(InMemoryAgentDirectory::new());
    block_on(port_contract_agent_directory(
        &*double,
        &DoubleEnd(double.clone()),
        A,
        B,
    ));
}

/// A newer stream of a connected server REPLACES the registration but not the sample: the hub removes a sample only when the current stream
/// ENDS (the golden's `replaced, no new sample` rows), so the last sample stays until the newer stream sends one. The double does the same.
#[test]
fn the_double_keeps_the_last_sample_across_a_replacement_as_the_hub_does() {
    let double = InMemoryAgentDirectory::new();
    double.connect(A);
    assert!(double.report(A, Bytes::from_static(b"first")));
    double.ignore_for_address(A, true);
    double.connect(A);
    block_on(async {
        assert_eq!(double.connected_count().await, 1, "still one agent");
        assert_eq!(
            double.latest_telemetry(A).await,
            Some(Bytes::from_static(b"first")),
            "the sample of the stream that was replaced stays until the newer one sends its own"
        );
    });
    assert!(
        double.ip_mismatch_ignored(A),
        "the policy stays too: the newer stream has not told its own yet"
    );
    assert!(double.report(A, Bytes::from_static(b"second")));
    block_on(async {
        assert_eq!(
            double.latest_telemetry(A).await,
            Some(Bytes::from_static(b"second"))
        );
    });
    // ... and an ending is what removes it
    double.disconnect(A);
    double.connect(A);
    block_on(async {
        assert!(double.latest_telemetry(A).await.is_none());
    });
    assert!(!double.ip_mismatch_ignored(A));
}

#[test]
fn the_double_passes_the_viewers_contract() {
    block_on(port_contract_telemetry_viewers(
        &InMemoryAgentDirectory::new(),
        A,
        B,
    ));
}

#[test]
fn the_double_keeps_what_the_hub_keeps_and_refuses_what_the_hub_refuses() {
    let double = InMemoryAgentDirectory::new();
    // a sample of an agent that is not connected is refused (the hub refuses the sample of a stream that no longer owns the registration)
    assert!(!double.report(A, Bytes::from_static(b"x")));
    block_on(async {
        assert!(double.latest_telemetry(A).await.is_none());
    });
    // a policy for a server with no stream is nothing
    double.ignore_for_address(A, true);
    assert!(!double.ip_mismatch_ignored(A));
    // the viewers are counted whether or not an agent is connected here
    block_on(async {
        assert_eq!(double.viewer_joined(A, OnDemandFeature::Services).await, 1);
    });
    assert_eq!(double.viewers(A, OnDemandFeature::Services), 1);
    assert_eq!(double.viewers(A, OnDemandFeature::Processes), 0);
    assert_eq!(double.viewers(B, OnDemandFeature::Services), 0);
    // an empty sample is a sample (zero bytes), not the absence of one
    double.connect(A);
    assert!(double.report(A, Bytes::new()));
    block_on(async {
        assert_eq!(double.latest_telemetry(A).await, Some(Bytes::new()));
    });
}

// ---------------------------------------------------------------------------------------------------------------------------------
// the contract notices every flaw
// ---------------------------------------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DirectoryFlaw {
    /// Two agents are counted as three.
    CountOffByOne,
    /// The sample of ANY server is handed out for a server that sent none.
    SampleOfAnyServer,
    /// The sample of a stream that ended is still handed out.
    SampleSurvivesTheStream,
    /// A read takes the sample away.
    ReadConsumesTheSample,
    /// One stream ignored for its address makes every stream ignored.
    MismatchForEveryone,
    /// A stream ignored for its address stays ignored after a policy that is not IP_MISMATCH.
    MismatchNeverClears,
    /// A stream that ended is still ignored for its address.
    MismatchSurvivesTheStream,
    /// A replacement is counted as a new agent.
    ReplacementCountsAgain,
    /// The older of two samples wins.
    OldestSampleWins,
}

struct BrokenDirectory {
    inner: Arc<InMemoryAgentDirectory>,
    flaw: DirectoryFlaw,
    remembered: Mutex<HashMap<Uuid, Bytes>>,
    taken: Mutex<HashSet<Uuid>>,
    sticky: Mutex<HashSet<Uuid>>,
    replacements: Mutex<usize>,
    connected_once: Mutex<HashSet<Uuid>>,
    first_sample: Mutex<HashMap<Uuid, Bytes>>,
}

impl BrokenDirectory {
    fn new(flaw: DirectoryFlaw) -> Arc<Self> {
        Arc::new(BrokenDirectory {
            inner: Arc::new(InMemoryAgentDirectory::new()),
            flaw,
            remembered: Mutex::default(),
            taken: Mutex::default(),
            sticky: Mutex::default(),
            replacements: Mutex::new(0),
            connected_once: Mutex::default(),
            first_sample: Mutex::default(),
        })
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[async_trait]
impl AgentDirectory for BrokenDirectory {
    async fn connected_count(&self) -> usize {
        let real = self.inner.connected_count().await;
        match self.flaw {
            DirectoryFlaw::CountOffByOne if real >= 2 => real + 1,
            DirectoryFlaw::ReplacementCountsAgain => real + *lock(&self.replacements),
            _ => real,
        }
    }

    async fn latest_telemetry(&self, server: Uuid) -> Option<Bytes> {
        let real = self.inner.latest_telemetry(server).await;
        match self.flaw {
            DirectoryFlaw::SampleOfAnyServer => {
                if real.is_some() {
                    return real;
                }
                // (whatever a server sent, for a server that sent nothing)
                for other in [A, B] {
                    if let Some(sample) = self.inner.latest_telemetry(other).await {
                        return Some(sample);
                    }
                }
                None
            }
            DirectoryFlaw::SampleSurvivesTheStream => {
                if let Some(sample) = &real {
                    lock(&self.remembered).insert(server, sample.clone());
                    return real;
                }
                lock(&self.remembered).get(&server).cloned()
            }
            DirectoryFlaw::ReadConsumesTheSample => {
                if lock(&self.taken).contains(&server) {
                    return None;
                }
                if real.is_some() {
                    lock(&self.taken).insert(server);
                }
                real
            }
            DirectoryFlaw::OldestSampleWins => {
                let real = real?;
                Some(
                    lock(&self.first_sample)
                        .entry(server)
                        .or_insert(real)
                        .clone(),
                )
            }
            _ => real,
        }
    }

    fn ip_mismatch_ignored(&self, server: Uuid) -> bool {
        let real = self.inner.ip_mismatch_ignored(server);
        match self.flaw {
            DirectoryFlaw::MismatchForEveryone => {
                real || [A, B].iter().any(|s| self.inner.ip_mismatch_ignored(*s))
            }
            DirectoryFlaw::MismatchNeverClears => {
                if real {
                    lock(&self.sticky).insert(server);
                }
                real || lock(&self.sticky).contains(&server)
            }
            DirectoryFlaw::MismatchSurvivesTheStream => {
                real || lock(&self.sticky).contains(&server)
            }
            _ => real,
        }
    }
}

/// The agents' side over a broken directory: it drives the inner double and tells the broken one what it needs to be wrong.
struct BrokenEnd(Arc<BrokenDirectory>);

#[async_trait]
impl DirectoryEnd for BrokenEnd {
    async fn connect(&self, server: Uuid) {
        // a second `connect` of a connected server is a replacement: the flawed directory counts it as one more agent
        if !lock(&self.0.connected_once).insert(server) {
            *lock(&self.0.replacements) += 1;
        }
        self.0.inner.connect(server);
    }
    async fn disconnect(&self, server: Uuid) {
        lock(&self.0.connected_once).remove(&server);
        if self.0.flaw == DirectoryFlaw::MismatchSurvivesTheStream
            && self.0.inner.ip_mismatch_ignored(server)
        {
            lock(&self.0.sticky).insert(server);
        }
        self.0.inner.disconnect(server);
    }
    async fn report(&self, server: Uuid, n: u64) -> Bytes {
        let bytes = wire(server, n);
        assert!(self.0.inner.report(server, bytes.clone()));
        bytes
    }
    async fn ignore_for_address(&self, server: Uuid, ignored: bool) {
        self.0.inner.ignore_for_address(server, ignored);
    }
}

fn contract_fails_for(flaw: DirectoryFlaw) -> Option<String> {
    let directory = BrokenDirectory::new(flaw);
    panic_text(|| {
        block_on(port_contract_agent_directory(
            &*directory,
            &BrokenEnd(directory.clone()),
            A,
            B,
        ))
    })
}

#[test]
fn the_directory_contract_notices_a_count_that_is_off() {
    let text = contract_fails_for(DirectoryFlaw::CountOffByOne).expect("the suite must fail");
    assert!(text.contains("two agents"), "{text}");
}

#[test]
fn the_directory_contract_notices_a_sample_of_another_server() {
    let text = contract_fails_for(DirectoryFlaw::SampleOfAnyServer).expect("the suite must fail");
    assert!(text.contains("another server's sample"), "{text}");
}

#[test]
fn the_directory_contract_notices_a_sample_that_outlives_its_stream() {
    let text =
        contract_fails_for(DirectoryFlaw::SampleSurvivesTheStream).expect("the suite must fail");
    assert!(text.contains("goes with the stream"), "{text}");
}

#[test]
fn the_directory_contract_notices_a_read_that_takes_the_sample() {
    let text =
        contract_fails_for(DirectoryFlaw::ReadConsumesTheSample).expect("the suite must fail");
    assert!(text.contains("a read leaves the sample"), "{text}");
}

#[test]
fn the_directory_contract_notices_an_address_policy_that_leaks_to_other_servers() {
    let text = contract_fails_for(DirectoryFlaw::MismatchForEveryone).expect("the suite must fail");
    assert!(text.contains("the other server's stream is not"), "{text}");
}

#[test]
fn the_directory_contract_notices_an_address_policy_that_never_clears() {
    let text = contract_fails_for(DirectoryFlaw::MismatchNeverClears).expect("the suite must fail");
    assert!(text.contains("clears it"), "{text}");
}

#[test]
fn the_directory_contract_notices_an_address_policy_that_outlives_its_stream() {
    let text =
        contract_fails_for(DirectoryFlaw::MismatchSurvivesTheStream).expect("the suite must fail");
    assert!(text.contains("no stream here is not ignored"), "{text}");
}

#[test]
fn the_directory_contract_notices_a_replacement_counted_as_a_new_agent() {
    let text =
        contract_fails_for(DirectoryFlaw::ReplacementCountsAgain).expect("the suite must fail");
    assert!(text.contains("replacement is not a third agent"), "{text}");
}

#[test]
fn the_directory_contract_notices_an_older_sample_that_wins() {
    let text = contract_fails_for(DirectoryFlaw::OldestSampleWins).expect("the suite must fail");
    assert!(text.contains("the newest sample replaces"), "{text}");
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ViewerFlaw {
    /// The count is per feature only: the servers share it.
    SharedAcrossServers,
    /// The count is per server only: the features share it.
    SharedAcrossFeatures,
    /// The count goes below zero (and wraps).
    GoesNegative,
    /// A leave does nothing.
    LeaveIgnored,
    /// A join answers the count before it.
    JoinAnswersTheOldCount,
    /// A leave takes the count to zero whatever it was.
    LeaveClears,
}

struct BrokenViewers {
    flaw: ViewerFlaw,
    counts: Mutex<HashMap<(Uuid, OnDemandFeature), i64>>,
}

impl BrokenViewers {
    fn key(&self, server: Uuid, feature: OnDemandFeature) -> (Uuid, OnDemandFeature) {
        match self.flaw {
            ViewerFlaw::SharedAcrossServers => (Uuid::nil(), feature),
            ViewerFlaw::SharedAcrossFeatures => (server, OnDemandFeature::Processes),
            _ => (server, feature),
        }
    }
}

#[async_trait]
impl TelemetryViewers for BrokenViewers {
    async fn viewer_joined(&self, server: Uuid, feature: OnDemandFeature) -> u32 {
        let mut counts = lock(&self.counts);
        let count = counts.entry(self.key(server, feature)).or_insert(0);
        let before = *count;
        *count += 1;
        match self.flaw {
            ViewerFlaw::JoinAnswersTheOldCount => before as u32,
            _ => *count as u32,
        }
    }

    async fn viewer_left(&self, server: Uuid, feature: OnDemandFeature) {
        let mut counts = lock(&self.counts);
        let count = counts.entry(self.key(server, feature)).or_insert(0);
        match self.flaw {
            ViewerFlaw::LeaveIgnored => {}
            ViewerFlaw::GoesNegative => *count -= 1,
            ViewerFlaw::LeaveClears => *count = 0,
            _ => *count = (*count - 1).max(0),
        }
    }
}

fn viewers_fail_for(flaw: ViewerFlaw) -> Option<String> {
    let broken = BrokenViewers {
        flaw,
        counts: Mutex::default(),
    };
    panic_text(|| block_on(port_contract_telemetry_viewers(&broken, A, B)))
}

#[test]
fn the_viewers_contract_notices_every_flaw() {
    for (flaw, says) in [
        (ViewerFlaw::SharedAcrossServers, "viewers"),
        (ViewerFlaw::SharedAcrossFeatures, "viewers"),
        (ViewerFlaw::GoesNegative, "never goes below zero"),
        (ViewerFlaw::LeaveIgnored, "viewers"),
        (ViewerFlaw::JoinAnswersTheOldCount, "the first viewer"),
        (ViewerFlaw::LeaveClears, "viewers"),
    ] {
        let text = viewers_fail_for(flaw).unwrap_or_else(|| panic!("{flaw:?} passed the contract"));
        assert!(text.contains(says), "{flaw:?}: {text}");
    }
    // the control: a correct counter passes
    assert_eq!(
        panic_text(|| block_on(port_contract_telemetry_viewers(
            &InMemoryAgentDirectory::new(),
            A,
            B
        ))),
        None
    );
}

/// A join with await points, as the hub's has (VEZHA-36 O6c, F-4 of the O6b QA): it takes the count, WAITS (two `Pending`s, each wakes
/// itself) and then answers. `gives_back` says whether a join dropped while it waits returns its count (the cancel safety clause of the
/// port) or keeps it (the defect of O6 that the clause exists for).
struct SlowViewers {
    gives_back: bool,
    counts: Arc<Mutex<HashMap<(Uuid, OnDemandFeature), u32>>>,
    /// Joins that were dropped while they waited (a suite that never cancels one proves nothing).
    cancelled: Arc<Mutex<u32>>,
}

/// Gives the count of a join back when it is dropped before it returned.
struct JoinUndo {
    counts: Arc<Mutex<HashMap<(Uuid, OnDemandFeature), u32>>>,
    cancelled: Arc<Mutex<u32>>,
    key: (Uuid, OnDemandFeature),
    armed: bool,
}

impl Drop for JoinUndo {
    fn drop(&mut self) {
        if self.armed {
            *lock(&self.cancelled) += 1;
            let mut counts = lock(&self.counts);
            let count = counts.entry(self.key).or_insert(0);
            *count = count.saturating_sub(1);
        }
    }
}

impl SlowViewers {
    fn new(gives_back: bool) -> Self {
        SlowViewers {
            gives_back,
            counts: Arc::default(),
            cancelled: Arc::default(),
        }
    }
}

#[async_trait]
impl TelemetryViewers for SlowViewers {
    async fn viewer_joined(&self, server: Uuid, feature: OnDemandFeature) -> u32 {
        let key = (server, feature);
        let count = {
            let mut counts = lock(&self.counts);
            let count = counts.entry(key).or_insert(0);
            *count += 1;
            *count
        };
        let mut undo = JoinUndo {
            counts: self.counts.clone(),
            cancelled: self.cancelled.clone(),
            key,
            armed: self.gives_back,
        };
        crate::testing::yield_now().await;
        crate::testing::yield_now().await;
        undo.armed = false;
        count
    }

    async fn viewer_left(&self, server: Uuid, feature: OnDemandFeature) {
        let mut counts = lock(&self.counts);
        let count = counts.entry((server, feature)).or_insert(0);
        *count = count.saturating_sub(1);
    }
}

#[test]
fn the_viewers_contract_is_passed_by_a_join_that_waits_and_gives_its_count_back_when_dropped() {
    let slow = SlowViewers::new(true);
    block_on(port_contract_telemetry_viewers(&slow, A, B));
    assert!(
        *lock(&slow.cancelled) >= 4,
        "the clause cancelled joins that were waiting (a suite that never drops a waiting join proves nothing): {}",
        *lock(&slow.cancelled)
    );
}

#[test]
fn the_viewers_contract_notices_a_join_that_keeps_its_count_when_dropped() {
    let slow = SlowViewers::new(false);
    let text = panic_text(|| block_on(port_contract_telemetry_viewers(&slow, A, B)))
        .expect("a join that keeps the count of a dropped join passed the contract");
    assert!(
        text.contains("kept its count") && text.contains("dropped after 1 polls"),
        "{text}"
    );
}

// ---------------------------------------------------------------------------------------------------------------------------------
// the closed set of features
// ---------------------------------------------------------------------------------------------------------------------------------

#[test]
fn a_feature_has_one_name_and_every_name_one_feature() {
    let names: HashSet<&str> = OnDemandFeature::ALL.iter().map(|f| f.as_str()).collect();
    assert_eq!(
        names.len(),
        OnDemandFeature::ALL.len(),
        "two features share a name"
    );
    assert_eq!(
        names,
        HashSet::from(["processes", "services", "containers", "web_stats"])
    );
    for feature in OnDemandFeature::ALL {
        assert_eq!(OnDemandFeature::parse(feature.as_str()), Some(feature));
    }
    for not_a_feature in [
        "",
        "Processes",
        "processes ",
        " processes",
        "process",
        "web-stats",
        "webstats",
        "cpu",
        "memory",
        "ssl",
        "\u{0}",
        "processes\u{0}",
        "telepathy",
    ] {
        assert_eq!(
            OnDemandFeature::parse(not_a_feature),
            None,
            "{not_a_feature:?}"
        );
    }
    // the order of `ALL` is the hub's (processes, services, containers, web stats) and it is sorted by the derived `Ord`
    let mut sorted = OnDemandFeature::ALL;
    sorted.sort();
    assert_eq!(sorted, OnDemandFeature::ALL);
}

// ---------------------------------------------------------------------------------------------------------------------------------
// the placeholder and the doubles in `Ports`
// ---------------------------------------------------------------------------------------------------------------------------------

/// The placeholder is LOUD (VEZHA-36 O6b, F-2 of the O6 QA; O6 had it answer "nobody, no sample, no viewer"): a directory that nobody
/// wired must not give the true answers of a node with no agent, it names itself, as every fallible port names itself in its
/// `NotWired` error. The gateway's own reads stay what the O5 slices made them (fail closed, infallible).
#[test]
fn the_unwired_directory_is_loud_about_every_operation() {
    let ports = Ports::unwired(Arc::new(crate::testing::ManualClock::at_unix(0)));
    let named = |port: &str, operation: &str, run: &dyn Fn()| {
        let text = panic_text(run).unwrap_or_else(|| {
            panic!("{port}.{operation}: the placeholder answered instead of failing")
        });
        assert_eq!(
            text,
            format!("port `{port}` is not wired to an adapter (operation `{operation}`)"),
            "{port}.{operation}"
        );
    };
    named("agent_directory", "connected_count", &|| {
        block_on(ports.agent_directory.connected_count());
    });
    named("agent_directory", "latest_telemetry", &|| {
        block_on(ports.agent_directory.latest_telemetry(A));
    });
    named("agent_directory", "ip_mismatch_ignored", &|| {
        ports.agent_directory.ip_mismatch_ignored(A);
    });
    named("telemetry_viewers", "viewer_joined", &|| {
        block_on(
            ports
                .telemetry_viewers
                .viewer_joined(A, OnDemandFeature::Processes),
        );
    });
    named("telemetry_viewers", "viewer_left", &|| {
        block_on(
            ports
                .telemetry_viewers
                .viewer_left(A, OnDemandFeature::Processes),
        );
    });
    block_on(async {
        assert!(!ports.agents.reachable(A).await);
        assert!(!ports.agents.is_online(A).await);
    });
}

#[test]
fn the_doubles_build_ports_whose_directory_and_viewers_are_the_same_double() {
    let doubles = Doubles::new();
    let ports = doubles.ports();
    doubles.agent_directory.connect(A);
    assert!(doubles.agent_directory.report(A, Bytes::from_static(b"s")));
    block_on(async {
        assert_eq!(ports.agent_directory.connected_count().await, 1);
        assert_eq!(
            ports.agent_directory.latest_telemetry(A).await,
            Some(Bytes::from_static(b"s"))
        );
        assert_eq!(
            ports
                .telemetry_viewers
                .viewer_joined(A, OnDemandFeature::WebStats)
                .await,
            1
        );
    });
    assert_eq!(
        doubles
            .agent_directory
            .viewers(A, OnDemandFeature::WebStats),
        1
    );
}

// ---------------------------------------------------------------------------------------------------------------------------------
// `reachable`
// ---------------------------------------------------------------------------------------------------------------------------------

/// A gateway that says what it is told and sends nothing.
struct Told {
    online: bool,
    reach: bool,
    asked: Mutex<Vec<&'static str>>,
}

impl Told {
    fn new(online: bool, reach: bool) -> Arc<Self> {
        Arc::new(Told {
            online,
            reach,
            asked: Mutex::default(),
        })
    }
}

#[async_trait]
impl AgentGateway for Told {
    async fn send_command(&self, _: Uuid, _: Command) -> Result<CommandReply, GatewayError> {
        unreachable!("not asked")
    }
    async fn fire_command(&self, _: Uuid, _: Command) -> Result<(), GatewayError> {
        unreachable!("not asked")
    }
    async fn open_tunnel(
        &self,
        _: Uuid,
        _: SessionId,
        _: TunnelKind,
        _: Bytes,
    ) -> Result<Tunnel, GatewayError> {
        unreachable!("not asked")
    }
    async fn is_online(&self, _: Uuid) -> bool {
        lock(&self.asked).push("is_online");
        self.online
    }
    async fn reachable(&self, _: Uuid) -> bool {
        lock(&self.asked).push("reachable");
        self.reach
    }
    async fn live_session_counts(&self, _: Option<Uuid>) -> LiveSessionCounts {
        LiveSessionCounts::default()
    }
}

/// A gateway that overrides nothing of `reachable`: the default answers.
struct OnlyOnline(bool);

#[async_trait]
impl AgentGateway for OnlyOnline {
    async fn send_command(&self, _: Uuid, _: Command) -> Result<CommandReply, GatewayError> {
        unreachable!("not asked")
    }
    async fn fire_command(&self, _: Uuid, _: Command) -> Result<(), GatewayError> {
        unreachable!("not asked")
    }
    async fn open_tunnel(
        &self,
        _: Uuid,
        _: SessionId,
        _: TunnelKind,
        _: Bytes,
    ) -> Result<Tunnel, GatewayError> {
        unreachable!("not asked")
    }
    async fn is_online(&self, _: Uuid) -> bool {
        self.0
    }
    async fn live_session_counts(&self, _: Option<Uuid>) -> LiveSessionCounts {
        LiveSessionCounts::default()
    }
}

#[test]
fn a_gateway_that_says_nothing_of_reachability_is_reachable_where_it_is_online() {
    block_on(async {
        assert!(OnlyOnline(true).reachable(A).await);
        assert!(!OnlyOnline(false).reachable(A).await);
    });
}

/// The two terms of `remote_session_has_agent` of before O6, `is_online || a bus is configured`, over every combination: the agent here or
/// not, a relay behind the routing gateway or not.
#[test]
fn the_routing_gateway_is_reachable_when_the_agent_is_here_or_a_relay_stands_behind_it() {
    let relay = || Some(Arc::new(InMemoryAgents::relay()) as Arc<dyn AgentGateway>);
    block_on(async {
        for (here, relayed, expected) in [
            (true, false, true),
            (false, false, false),
            (false, true, true),
            (true, true, true),
        ] {
            let local = Arc::new(InMemoryAgents::new());
            if here {
                local.connect(A);
            }
            let routing = RoutingGateway::new(local, if relayed { relay() } else { None });
            assert_eq!(
                routing.reachable(A).await,
                expected,
                "agent here {here}, relay {relayed}"
            );
            // the old expression, term by term
            assert_eq!(
                routing.is_online(A).await || relayed,
                expected,
                "the expression of before"
            );
            // a server nobody has: only the relay can be a way
            assert_eq!(
                routing.reachable(B).await,
                relayed,
                "another server, relay {relayed}"
            );
        }
    });
}

/// The routing gateway asks the LOCAL half's `reachable` (not its `is_online`), and the relay's only when the local half says no.
#[test]
fn the_routing_gateway_asks_the_halves_what_they_are_asked_for() {
    block_on(async {
        // local: not online, but reachable (a local half that has a way for another reason)
        let (local, relay) = (Told::new(false, true), Told::new(false, false));
        let routing = RoutingGateway::new(local.clone(), Some(relay.clone()));
        assert!(routing.reachable(A).await);
        assert_eq!(*lock(&local.asked), vec!["reachable"]);
        assert!(
            lock(&relay.asked).is_empty(),
            "the relay is asked only when the local half has no way"
        );

        // local: online but not reachable: reachable decides (the answer is the half's own)
        let (local, relay) = (Told::new(true, false), Told::new(false, true));
        let routing = RoutingGateway::new(local.clone(), Some(relay.clone()));
        assert!(routing.reachable(A).await, "the relay's reachable counts");
        assert_eq!(*lock(&relay.asked), vec!["reachable"]);

        // neither
        let (local, relay) = (Told::new(true, false), Told::new(true, false));
        let routing = RoutingGateway::new(local, Some(relay));
        assert!(!routing.reachable(A).await);
    });
}
