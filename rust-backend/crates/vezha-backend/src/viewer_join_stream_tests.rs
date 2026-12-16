//! VEZHA-36 O6b: the live-telemetry stream gives its viewers back on EVERY exit of its open (F-1 of the O6 QA), and the composition of the
//! ports names every port (F-2). Plain tier: no database, no socket, no sleep.
//!
//! F-1 at the level of the stream: `open_telemetry_stream` joins one viewer per feature and builds the stream that owns them. A client
//! that leaves while a join waits for a slow agent drops that future half way; the O6 code ran the joins in the handler BEFORE the guard
//! existed, so every count taken so far stayed. The tests here run the REAL function over a port whose join can be made to wait, panic or
//! never return, drop the future after every number of polls (a poll count, not a clock: each wait of the model is one `Pending`), and
//! assert that no viewer is left and none that another stream holds is taken. The port-level proof, over the real hub, is
//! `grpc_modes/viewer_join_tests.rs`. A CONTROL runs the same sweep over the shape of O6 (the loop first, the guard after it) and must
//! find leaks: a sweep that cannot see the defect proves nothing.
//!
//! F-2: the scans at the bottom pin that `business_ports` names every field of `Ports` and has no `..` tail.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use async_trait::async_trait;
use futures_util::{Stream, StreamExt};
use uuid::Uuid;
use vezha_application::testing::InMemoryAgentDirectory;
use vezha_application::{AgentDirectory, OnDemandFeature, TelemetryViewers};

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

const ALL: [OnDemandFeature; 4] = OnDemandFeature::ALL;

/// A future that is `Pending` once and then ready: one await point of the model.
struct Wait(bool);

impl Future for Wait {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            return Poll::Ready(());
        }
        self.0 = true;
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

/// How a join of the model ends.
#[derive(Clone, Copy)]
enum Fate {
    /// Waits `waits` times, then joins.
    Joins { waits: u32 },
    /// Waits `waits` times, then the join of number `call` (0 based) panics.
    PanicsAt { call: usize, waits: u32 },
    /// The join of number `call` never returns; the ones before it wait `waits` times and join.
    HangsAt { call: usize, waits: u32 },
}

/// The port of the model: the double of the directory with a join that has await points. The count is taken at the END of the wait (the
/// join is cancel safe, as the port's contract says: a join dropped before it returned did not happen); the stream's own guard is what
/// the tests are about.
struct SlowViewers {
    inner: Arc<InMemoryAgentDirectory>,
    fate: Fate,
    calls: AtomicUsize,
}

impl SlowViewers {
    fn new(inner: Arc<InMemoryAgentDirectory>, fate: Fate) -> Arc<SlowViewers> {
        Arc::new(SlowViewers {
            inner,
            fate,
            calls: AtomicUsize::new(0),
        })
    }
}

#[async_trait]
impl TelemetryViewers for SlowViewers {
    async fn viewer_joined(&self, server: Uuid, feature: OnDemandFeature) -> u32 {
        let call = self.calls.fetch_add(1, Ordering::SeqCst);
        let waits = match self.fate {
            Fate::Joins { waits } | Fate::PanicsAt { waits, .. } | Fate::HangsAt { waits, .. } => {
                waits
            }
        };
        for _ in 0..waits {
            Wait(false).await;
        }
        match self.fate {
            Fate::PanicsAt { call: at, .. } if at == call => panic!("the join panics"),
            Fate::HangsAt { call: at, .. } if at == call => std::future::pending::<()>().await,
            _ => {}
        }
        self.inner.viewer_joined(server, feature).await
    }

    async fn viewer_left(&self, server: Uuid, feature: OnDemandFeature) {
        self.inner.viewer_left(server, feature).await;
    }
}

fn counts(double: &InMemoryAgentDirectory, server: Uuid) -> Vec<u32> {
    ALL.iter().map(|f| double.viewers(server, *f)).collect()
}

async fn settle() {
    // (the guard leaves from a task it spawns)
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
}

/// The shape of the code of O6, kept here as the CONTROL of the sweep: the joins first, in the caller's own future, and the guard built
/// after them.
async fn open_the_o6_way(
    directory: Arc<dyn AgentDirectory>,
    viewers: Arc<dyn TelemetryViewers>,
    server: Uuid,
    features: Vec<OnDemandFeature>,
) -> Events {
    for &f in &features {
        viewers.viewer_joined(server, f).await;
    }
    Box::pin(telemetry_event_stream(
        directory,
        ViewerGuard {
            viewers,
            server_id: server,
            features,
        },
        disabled_cache(),
        server,
        SECTIONS,
        Arc::new(AtomicBool::new(true)),
    ))
}

async fn open_the_new_way(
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

/// What a sweep found.
#[derive(Debug, Default)]
struct Found {
    /// How many cut points were tried (the future dropped after 0, 1, 2 ... polls).
    cut_points: usize,
    /// Of them: those after which the double still held a count the OTHER stream does not (a leak), or lacked one it does (a steal).
    wrong: Vec<String>,
    /// Of them: those at which the guard held a viewer at the instant of the drop (the cut came after at least one join returned).
    held_at_the_drop: usize,
    /// The number of polls the open took to complete.
    polls_to_open: usize,
}

type Opener = fn(
    Arc<dyn AgentDirectory>,
    Arc<dyn TelemetryViewers>,
    Uuid,
    Vec<OnDemandFeature>,
) -> Pin<Box<dyn Future<Output = Events> + Send>>;

fn control_opener(
    d: Arc<dyn AgentDirectory>,
    v: Arc<dyn TelemetryViewers>,
    s: Uuid,
    f: Vec<OnDemandFeature>,
) -> Pin<Box<dyn Future<Output = Events> + Send>> {
    Box::pin(open_the_o6_way(d, v, s, f))
}

fn real_opener(
    d: Arc<dyn AgentDirectory>,
    v: Arc<dyn TelemetryViewers>,
    s: Uuid,
    f: Vec<OnDemandFeature>,
) -> Pin<Box<dyn Future<Output = Events> + Send>> {
    Box::pin(open_the_new_way(d, v, s, f))
}

/// Drops the open after every number of polls (a poll count with a no-op waker: each wait of the model is one `Pending`), on a double
/// that ANOTHER stream already holds a viewer of every feature on (so a leak shows as a count above 1, a steal as a count below).
async fn sweep(opener: Opener, features: Vec<OnDemandFeature>, waits: u32) -> Found {
    let mut found = Found::default();
    for cut in 0..200usize {
        let server = Uuid::new_v4();
        let double = Arc::new(InMemoryAgentDirectory::new());
        double.connect(server);
        for f in ALL {
            double.viewer_joined(server, f).await;
        }
        let viewers = SlowViewers::new(double.clone(), Fate::Joins { waits });
        let mut open = opener(double.clone(), viewers, server, features.clone());
        let mut cx = Context::from_waker(Waker::noop());
        let mut opened = None;
        for _ in 0..=cut {
            if let Poll::Ready(stream) = open.as_mut().poll(&mut cx) {
                opened = Some(stream);
                break;
            }
        }
        match opened {
            Some(stream) => {
                found.polls_to_open = cut + 1;
                let mut expected = vec![1; 4];
                for f in &features {
                    expected[ALL.iter().position(|a| a == f).unwrap()] += 1;
                }
                assert_eq!(
                    counts(&double, server),
                    expected,
                    "an open that completed holds one viewer per feature it asked for"
                );
                drop(stream);
                settle().await;
                assert_eq!(
                    counts(&double, server),
                    vec![1; 4],
                    "and gives them back when dropped"
                );
                return found;
            }
            None => {
                found.cut_points += 1;
                if counts(&double, server) != vec![1; 4] {
                    found.held_at_the_drop += 1;
                }
                drop(open);
                settle().await;
                if counts(&double, server) != vec![1; 4] {
                    found.wrong.push(format!(
                        "dropped after {} polls: {:?} (the other stream holds [1, 1, 1, 1])",
                        cut + 1,
                        counts(&double, server)
                    ));
                }
            }
        }
    }
    panic!("the open never completed: {found:?}");
}

/// THE SWEEP: no cut point of the real open leaves a viewer (or takes another stream's).
#[tokio::test]
async fn the_open_dropped_after_every_number_of_polls_leaves_no_viewer() {
    for waits in [0, 1, 2, 3] {
        let found = sweep(real_opener, ALL.to_vec(), waits).await;
        assert!(found.wrong.is_empty(), "waits {waits}: {:?}", found.wrong);
        // 4 joins of `waits` waits each: the open completes at poll 4 * waits + 1, and there are 4 * waits cut points before it
        assert_eq!(
            found.cut_points,
            4 * waits as usize,
            "waits {waits}: {found:?}"
        );
        assert_eq!(found.polls_to_open, 4 * waits as usize + 1);
        if waits > 0 {
            // a cut after the first join returned: the guard HELD a viewer at the instant of the drop, and gave it back
            assert!(
                found.held_at_the_drop >= 3 * waits as usize,
                "waits {waits}: {found:?}"
            );
        }
    }
    // a subset of the features, in any order
    for features in [
        vec![],
        vec![OnDemandFeature::WebStats],
        vec![OnDemandFeature::Containers, OnDemandFeature::Processes],
    ] {
        let found = sweep(real_opener, features.clone(), 2).await;
        assert!(found.wrong.is_empty(), "{features:?}: {:?}", found.wrong);
        assert_eq!(
            found.cut_points,
            2 * features.len(),
            "{features:?}: {found:?}"
        );
    }
}

/// THE CONTROL: the same sweep over the shape of O6 finds the leak at every cut point that comes after a join returned (the viewers
/// joined so far stay) and at none before. A sweep that did not would be no proof of the real one.
#[tokio::test]
async fn the_same_sweep_finds_the_leak_in_the_shape_of_o6() {
    let found = sweep(control_opener, ALL.to_vec(), 2).await;
    assert_eq!(found.cut_points, 8);
    // with two waits per join the joins return at polls 3, 5, 7 and 9: a drop after 3 polls or more (six of the eight cut points) has
    // joined at least one viewer, and the guard that would give it back does not exist yet
    assert_eq!(
        found.wrong.len(),
        6,
        "the cut points after the first join returned leak what was joined: {found:?}"
    );
    assert!(
        found.wrong[0].starts_with("dropped after 3 polls"),
        "{:?}",
        found.wrong
    );
}

/// A panic in a join (the model's third) while the stream is being opened: the unwinding drops the guard, and the two joins that
/// returned are given back.
#[tokio::test]
async fn a_join_that_panics_gives_back_the_viewers_joined_before_it() {
    let server = Uuid::new_v4();
    let double = Arc::new(InMemoryAgentDirectory::new());
    double.connect(server);
    for f in ALL {
        double.viewer_joined(server, f).await;
    }
    let viewers = SlowViewers::new(double.clone(), Fate::PanicsAt { call: 2, waits: 1 });
    let directory = double.clone();
    let task =
        tokio::spawn(
            async move { open_the_new_way(directory, viewers, server, ALL.to_vec()).await },
        );
    let failed = task.await.err().expect("the open panicked");
    assert!(failed.is_panic());
    settle().await;
    assert_eq!(counts(&double, server), vec![1; 4]);
}

/// A timeout cuts the open while the third join never returns (the clock is paused: the wait is the clock's): the first two are given
/// back.
#[tokio::test(start_paused = true)]
async fn an_open_cut_by_a_timeout_gives_back_the_viewers_joined_before_it() {
    let server = Uuid::new_v4();
    let double = Arc::new(InMemoryAgentDirectory::new());
    double.connect(server);
    let viewers = SlowViewers::new(double.clone(), Fate::HangsAt { call: 2, waits: 1 });
    let cut = tokio::time::timeout(
        Duration::from_secs(1),
        open_the_new_way(double.clone(), viewers, server, ALL.to_vec()),
    )
    .await;
    assert!(
        cut.is_err(),
        "the open waits on the third join until the timeout"
    );
    // (the two joins that returned were held by the guard at the instant of the drop; the leave runs from a task)
    settle().await;
    assert_eq!(counts(&double, server), vec![0; 4]);
}

/// The guard is the one of the stream: a live stream holds what it joined across its polls and gives it back when dropped (the existing
/// exits are pinned by `qa_o6_tests`; this is the pairing of the new open with them).
#[tokio::test(start_paused = true)]
async fn an_opened_stream_holds_its_viewers_until_it_is_dropped() {
    let server = Uuid::new_v4();
    let double = Arc::new(InMemoryAgentDirectory::new());
    double.connect(server);
    let viewers = SlowViewers::new(double.clone(), Fate::Joins { waits: 2 });
    let mut stream = open_the_new_way(double.clone(), viewers, server, ALL.to_vec()).await;
    assert_eq!(counts(&double, server), vec![1; 4]);
    assert!(stream.next().await.is_some());
    assert_eq!(counts(&double, server), vec![1; 4]);
    drop(stream);
    settle().await;
    assert_eq!(counts(&double, server), vec![0; 4]);
}

// ---------------------------------------------------------------------------------------------------------------------------------
// the scans: F-1 and F-2 as the source says them
// ---------------------------------------------------------------------------------------------------------------------------------

fn read(relative: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(relative);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
        .replace("\r\n", "\n")
}

/// The production code of a file as the scans read it: cut at the first test module, comment lines and trailing comments dropped.
fn code(text: &str) -> String {
    let end = crate::source_corpus::production_end(text);
    text[..end]
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .map(|line| match line.find("//") {
            Some(at) if !line[..at].contains('"') => &line[..at],
            _ => line,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The text of the item that starts at `start` and ends where `end` first appears after it.
fn between<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
    let from = text
        .find(start)
        .unwrap_or_else(|| panic!("`{start}` not found"));
    let to = text[from..]
        .find(end)
        .unwrap_or_else(|| panic!("`{end}` not found after `{start}`"));
    &text[from..from + to]
}

#[test]
fn the_handler_opens_its_stream_through_the_one_function_that_holds_the_guard_first() {
    let live = code(&read("src/http/telemetry_live.rs"));
    let handler = between(
        &live,
        "pub(crate) async fn stream_live_telemetry(",
        "pub(crate) fn hold_permit",
    );
    assert!(
        handler.contains("open_telemetry_stream("),
        "the handler opens the stream through the one function"
    );
    assert!(
        !handler.contains("viewer_joined") && !handler.contains(".join("),
        "the handler joins no viewer itself: its future would be dropped with the counts taken and no guard"
    );
    assert!(
        !handler.contains("telemetry_event_stream("),
        "the handler builds no stream of its own (the guard would be built after a join)"
    );
    // the guard exists before the first await of the function that joins
    let open = between(
        &live,
        "pub(crate) async fn open_telemetry_stream(",
        "pub(crate) fn telemetry_event_stream(",
    );
    let guard_at = open
        .find("ViewerGuard::new(")
        .expect("the guard is built in the open");
    let await_at = open.find(".await").expect("the open awaits the joins");
    assert!(
        guard_at < await_at,
        "the guard is built after the first await of the open"
    );
    // the only join of the viewer port in the file is the guard's own, which records it only after it returned
    assert_eq!(
        live.matches("viewer_joined(").count(),
        1,
        "one call of the join, in the guard"
    );
    let join = between(
        &live,
        "pub(crate) async fn join(",
        "impl Drop for ViewerGuard",
    );
    let call_at = join.find("viewer_joined(").unwrap();
    let record_at = join
        .find("self.features.push(feature)")
        .expect("the guard records the join");
    assert!(call_at < record_at, "a join is recorded before it returned");
    // the one await between the call and the record is the join's own: any other is a window in which the future can be dropped with
    // the join returned and not recorded
    assert_eq!(
        join[call_at..record_at].matches(".await").count(),
        1,
        "an await between the return of the join and its record is a cancel window"
    );
}

#[test]
fn the_hub_arms_the_guard_of_a_join_right_after_it_takes_the_count() {
    let config = code(&read("src/grpc_modes/hub_config.rs"));
    let join = between(
        &config,
        "pub async fn increment_viewers(",
        "pub async fn decrement_viewers(",
    );
    let taken = join.find("fetch_add(").expect("the join takes the count");
    let armed = join
        .find("ViewerJoinGuard::arm(")
        .expect("the join arms a guard");
    let first_wait_after = join[taken..]
        .find(".await")
        .map(|at| at + taken)
        .expect("the join waits after the count");
    assert!(
        taken < armed && armed < first_wait_after,
        "the guard is armed between the count and the first await after it"
    );
    let pushed = join
        .find("push_collection_config(server_id).await")
        .expect("the first viewer pushes");
    let disarmed = join.find(".disarm()").expect("the guard is stood down");
    assert!(
        pushed < disarmed,
        "the guard is stood down before the last await of the join"
    );
    let tail = join[disarmed..].replace(".disarm();", "");
    assert_eq!(
        tail.split_whitespace().collect::<Vec<_>>(),
        ["new_val", "}"],
        "nothing but the return of the count follows the stand-down"
    );
    // the guard gives the count back inside its drop (O6c: one atomic step) and spawns the stop debounce only; the position of the
    // two is pinned by `viewer_join_o6c_tests`
    let guard = code(&read("src/grpc_modes/viewer_join_guard.rs"));
    assert!(guard.contains("release_viewer("));
    assert!(guard.contains("hub.arm_stop_debounce(server_id, feature)"));
    assert!(guard.contains("runtime.spawn("));
}

/// The fields of `Ports` as the application crate declares them.
fn ports_fields() -> Vec<String> {
    let text = read("../vezha-application/src/ports.rs");
    let body = between(&text, "pub struct Ports {", "\n}\n");
    body.lines()
        .filter_map(|line| line.trim().strip_prefix("pub "))
        .filter_map(|rest| rest.split_once(':'))
        .map(|(name, _)| name.trim().to_string())
        .collect()
}

/// What is wrong with the composition `text` (the body of `business_ports`): a `..` tail, the placeholder, a field that is not named.
fn composition_problems(text: &str, fields: &[String]) -> Vec<String> {
    let mut problems = Vec::new();
    let literal = between(text, "Ports {", "\n    })");
    if literal.contains("..") {
        problems.push("a `..` tail".to_string());
    }
    if text.contains("unwired") {
        problems.push("the placeholder `unwired`".to_string());
    }
    for field in fields {
        let named = literal.lines().any(|line| {
            let line = line.trim();
            line.strip_prefix(field.as_str())
                .is_some_and(|rest| rest.starts_with(',') || rest.starts_with(':'))
        });
        if !named {
            problems.push(format!("the field `{field}` is not named"));
        }
    }
    problems
}

fn business_ports_text() -> String {
    let state = code(&read("src/app_state.rs"));
    between(
        &state,
        "pub(crate) fn business_ports(",
        "pub(crate) fn agent_gateway(",
    )
    .to_string()
}

#[test]
fn the_composition_of_the_ports_names_every_port_and_has_no_placeholder_tail() {
    let fields = ports_fields();
    assert!(fields.len() >= 12, "the fields of `Ports`: {fields:?}");
    for must in [
        "clock",
        "bus",
        "agents",
        "agent_directory",
        "telemetry_viewers",
        "cluster_access",
        "mcp_store",
        "server_registry",
        "agent_runtime",
    ] {
        assert!(
            fields.iter().any(|f| f == must),
            "{must} is not a field of `Ports`: {fields:?}"
        );
    }
    let text = business_ports_text();
    assert_eq!(composition_problems(&text, &fields), Vec::<String>::new());
}

/// The scan itself, on planted text: each way to leave a port to the placeholder is found.
#[test]
fn the_composition_scan_finds_a_forgotten_port_a_tail_and_the_placeholder() {
    let fields = ports_fields();
    let text = business_ports_text();
    assert!(composition_problems(&text, &fields).is_empty());
    // a tail
    // (VEZHA-29 S-RAW-11: the LAST field of the composition is `licences` now, the one the tail is planted after; it was
    // `platform_admin_read` since S-RAW-9)
    let tail = text.replace(
        "        licences,\n    })",
        "        licences,\n        ..vezha_application::Ports::unwired(clock)\n    })",
    );
    assert_ne!(tail, text, "the plant changed the text");
    let problems = composition_problems(&tail, &fields);
    assert!(
        problems.iter().any(|p| p.contains("`..` tail")),
        "{problems:?}"
    );
    assert!(
        problems.iter().any(|p| p.contains("unwired")),
        "{problems:?}"
    );
    // a forgotten port (the new one of the next slice), for each field
    for field in &fields {
        let forgotten: String = text
            .lines()
            .filter(|line| {
                let line = line.trim();
                !(line.starts_with(&format!("{field}:")) || line == format!("{field},"))
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert_ne!(forgotten, text, "{field}: the plant removed nothing");
        let problems = composition_problems(&forgotten, &fields);
        assert_eq!(
            problems,
            vec![format!("the field `{field}` is not named")],
            "{field}"
        );
    }
    // a field that does not exist yet: a slice that adds `clock2` to `Ports` and forgets it here
    let mut more = fields.clone();
    more.push("future_port".to_string());
    assert_eq!(
        composition_problems(&text, &more),
        vec!["the field `future_port` is not named".to_string()]
    );
}
