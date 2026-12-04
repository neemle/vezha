//! Test doubles of the ports (VEZHA-208 S0): a `CommandExecutor` that records what it is given and
//! answers from a function, and a `MetricSink` that records the frames it is given and can close
//! after a number of them. Test code only; they obey the rule of the module (std, tokio sync, the
//! wire messages, the ports).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use super::command::{BoxFuture, CommandExecutor, LocalBoxFuture, Outcome, SessionFrame};
use super::metric::{MetricFrame, MetricSink, SinkClosed};
use crate::wire::Command;

type Answer = Box<dyn Fn(&Command) -> Outcome + Send + Sync>;

/// A `CommandExecutor` that answers every command with `answer(&command)` and records the commands,
/// the session frames and the number of `stop_all` calls.
pub struct SpyExecutor {
    answer: Answer,
    pub commands: Mutex<Vec<Command>>,
    pub frames: Mutex<Vec<SessionFrame>>,
    pub stops: AtomicUsize,
}

impl SpyExecutor {
    pub fn new(answer: impl Fn(&Command) -> Outcome + Send + Sync + 'static) -> Self {
        Self {
            answer: Box::new(answer),
            commands: Mutex::new(Vec::new()),
            frames: Mutex::new(Vec::new()),
            stops: AtomicUsize::new(0),
        }
    }

    /// An executor no command type of which is claimed.
    pub fn unhandled() -> Self {
        Self::new(|_| Outcome::Unhandled)
    }

    pub fn stop_calls(&self) -> usize {
        self.stops.load(Ordering::SeqCst)
    }
}

impl CommandExecutor for SpyExecutor {
    fn handle(&self, command: Command) -> LocalBoxFuture<'_, Outcome> {
        let outcome = (self.answer)(&command);
        self.commands
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(command);
        Box::pin(async move { outcome })
    }

    fn session_frame(&self, frame: SessionFrame) -> LocalBoxFuture<'_, ()> {
        self.frames
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(frame);
        Box::pin(async {})
    }

    fn stop_all(&self) -> LocalBoxFuture<'_, ()> {
        self.stops.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {})
    }
}

/// A `MetricSink` that keeps the frames it took; after `close_after` frames it answers `SinkClosed`.
#[derive(Default)]
pub struct RecordingSink {
    pub frames: Mutex<Vec<MetricFrame>>,
    close_after: Option<usize>,
}

impl RecordingSink {
    pub fn new() -> Self {
        Self {
            frames: Mutex::new(Vec::new()),
            close_after: None,
        }
    }

    /// A sink that takes `n` frames and is closed after them.
    pub fn closing_after(n: usize) -> Self {
        Self {
            frames: Mutex::new(Vec::new()),
            close_after: Some(n),
        }
    }

    pub fn taken(&self) -> Vec<MetricFrame> {
        self.frames
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl MetricSink for RecordingSink {
    fn publish(&self, frame: MetricFrame) -> BoxFuture<'_, Result<(), SinkClosed>> {
        let mut frames = self.frames.lock().unwrap_or_else(|e| e.into_inner());
        let result = match self.close_after {
            Some(n) if frames.len() >= n => Err(SinkClosed),
            _ => {
                frames.push(frame);
                Ok(())
            }
        };
        Box::pin(async move { result })
    }
}

// ── S1: the clock, a collector and a platform probe ──────────────────────────────────────────────

use std::sync::atomic::AtomicU64;
use std::time::Duration;

use super::clock::Clock;
use super::collector::{CollectCtx, Collector, CollectorSpec, Samples};
use super::platform::{
    CoreTimes, CpuUsage, DiskCounters, FilesystemUsage, MemoryUsage, NetInterface, PlatformProbe,
    SensorReading,
};
use crate::wire::{MetricPoint, ServiceInfo};

/// A clock that moves only when a test moves it.
#[derive(Default)]
pub struct FakeClock {
    nanos: AtomicU64,
}

impl FakeClock {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn advance(&self, by: Duration) {
        self.nanos.fetch_add(by.as_nanos() as u64, Ordering::SeqCst);
    }

    pub fn set(&self, to: Duration) {
        self.nanos.store(to.as_nanos() as u64, Ordering::SeqCst);
    }
}

impl Clock for FakeClock {
    fn now(&self) -> Duration {
        Duration::from_nanos(self.nanos.load(Ordering::SeqCst))
    }
}

/// A door a test holds shut and opens by hand (VEZHA-208 S4a: the load-proof form of "a run that takes
/// 900 ms"). A run that comes to the gate waits until it is opened, and tells the test that it has come;
/// the test waits for THAT (an event, not a sleep), so that what it asserts next does not depend on how
/// quickly a loaded machine starts a worker thread, and it holds the run for exactly as long as it needs
/// (for ever, if the point is that nobody waits for it).
pub struct Gate {
    state: Mutex<(bool, usize)>,
    changed: Condvar,
}

impl Gate {
    /// A gate that is shut.
    pub fn shut() -> Arc<Gate> {
        Arc::new(Gate {
            state: Mutex::new((false, 0)),
            changed: Condvar::new(),
        })
    }

    pub fn open(&self) {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).0 = true;
        self.changed.notify_all();
    }

    /// A run came to the gate; wait here until it is open (a scripted resolver of the engine's tests
    /// comes here too, so that one gate holds a hung lookup).
    pub fn pass(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.1 += 1;
        self.changed.notify_all();
        while !state.0 {
            state = self.changed.wait(state).unwrap_or_else(|e| e.into_inner());
        }
    }

    /// Wait until `runs` runs have come to the gate. `limit` is a bound on a test that has gone wrong
    /// (a run that never started), not a measure of anything: it is minutes.
    pub fn wait_for_runs(&self, runs: usize, limit: Duration) -> bool {
        let end = std::time::Instant::now() + limit;
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while state.1 < runs {
            let left = end.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return false;
            }
            state = self
                .changed
                .wait_timeout(state, left)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        true
    }
}

type Produce = Box<dyn Fn(&CollectCtx) -> Samples + Send + Sync>;

/// A collector a test scripts: what it emits, how long a run takes, whether it panics; it counts its
/// runs and the calls of `on_enable` / `on_disable`, and remembers the contexts it was given.
pub struct ScriptedCollector {
    pub spec: CollectorSpec,
    produce: Produce,
    /// A run sleeps this long (a real sleep: the run is on a worker thread).
    pub delay: Duration,
    /// A run waits at this gate until the test opens it (see [`Gate`]); no sleep.
    pub gate: Option<Arc<Gate>>,
    pub panics: bool,
    pub runs: AtomicUsize,
    pub enables: AtomicUsize,
    pub disables: AtomicUsize,
    pub contexts: Mutex<Vec<CollectCtx>>,
}

impl ScriptedCollector {
    /// A collector that emits `points` metric points `m.<id>` on every run.
    pub fn with_points(spec: CollectorSpec, points: usize) -> Self {
        let id = spec.id.clone();
        Self::new(spec, move |_| {
            Samples::metrics(
                (0..points)
                    .map(|i| MetricPoint {
                        metric_key: format!("m.{id}"),
                        labels: [("i".to_string(), i.to_string())].into(),
                        value: i as f64,
                    })
                    .collect(),
            )
        })
    }

    pub fn new(
        spec: CollectorSpec,
        produce: impl Fn(&CollectCtx) -> Samples + Send + Sync + 'static,
    ) -> Self {
        Self {
            spec,
            produce: Box::new(produce),
            delay: Duration::ZERO,
            gate: None,
            panics: false,
            runs: AtomicUsize::new(0),
            enables: AtomicUsize::new(0),
            disables: AtomicUsize::new(0),
            contexts: Mutex::new(Vec::new()),
        }
    }

    pub fn runs(&self) -> usize {
        self.runs.load(Ordering::SeqCst)
    }
}

impl Collector for ScriptedCollector {
    fn describe(&self) -> CollectorSpec {
        self.spec.clone()
    }

    fn collect(&self, ctx: &CollectCtx) -> Samples {
        self.runs.fetch_add(1, Ordering::SeqCst);
        self.contexts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(ctx.clone());
        if !self.delay.is_zero() {
            std::thread::sleep(self.delay);
        }
        if let Some(gate) = &self.gate {
            gate.pass();
        }
        if self.panics {
            panic!("a scripted collector that panics");
        }
        (self.produce)(ctx)
    }

    fn on_enable(&self) {
        self.enables.fetch_add(1, Ordering::SeqCst);
    }

    fn on_disable(&self) {
        self.disables.fetch_add(1, Ordering::SeqCst);
    }
}

/// A `PlatformProbe` whose readings a test sets; every call returns the current value of its field
/// (`disk_counters` and `net_interfaces` can be advanced between runs by setting the field again).
#[derive(Default)]
pub struct ScriptedProbe {
    pub cpu: Mutex<CpuUsage>,
    pub times: Mutex<Vec<CoreTimes>>,
    pub memory: Mutex<MemoryUsage>,
    pub nets: Mutex<Vec<NetInterface>>,
    pub filesystems: Mutex<Vec<FilesystemUsage>>,
    pub disks: Mutex<Vec<DiskCounters>>,
    pub services: Mutex<Vec<ServiceInfo>>,
    /// Every `services()` call: when, and on which thread (the restart tests tell workers apart).
    pub service_calls: Mutex<Vec<(std::time::Instant, std::thread::ThreadId)>>,
}

fn read<T: Clone>(m: &Mutex<T>) -> T {
    m.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

impl PlatformProbe for ScriptedProbe {
    fn cpu_usage(&self) -> CpuUsage {
        read(&self.cpu)
    }
    fn cpu_times(&self) -> Vec<CoreTimes> {
        read(&self.times)
    }
    fn memory(&self) -> MemoryUsage {
        read(&self.memory)
    }
    fn net_interfaces(&self) -> Vec<NetInterface> {
        read(&self.nets)
    }
    fn filesystems(&self) -> Vec<FilesystemUsage> {
        read(&self.filesystems)
    }
    fn disk_counters(&self) -> Vec<DiskCounters> {
        read(&self.disks)
    }
    fn services(&self) -> Vec<ServiceInfo> {
        self.service_calls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((std::time::Instant::now(), std::thread::current().id()));
        read(&self.services)
    }
    fn sensors(&self) -> Vec<SensorReading> {
        Vec::new()
    }
}
