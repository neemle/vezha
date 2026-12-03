//! QA of VEZHA-208 S1 (`--ignored` probe, prints a number): the restart race of the collectors that
//! keep one run flag for the life of the collector. It is the one the S1 author named (F-1, "left
//! alone on purpose") and the one VEZHA-155 fixed for the web collectors only.
//!
//!   cargo test qa_probe -- --ignored --nocapture --test-threads 1

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use super::ServiceCollector;
use crate::ports::collector::Collector;
use crate::ports::doubles::ScriptedProbe;
use crate::ports::platform::{
    CoreTimes, CpuUsage, DiskCounters, FilesystemUsage, MemoryUsage, NetInterface, PlatformProbe,
    SensorReading,
};
use crate::wire::ServiceInfo;

/// The cadences of the background workers are read from the code (a refresh period is not observable
/// without waiting for it). The characterization of S1 pinned the VALUES of the named constants; five
/// plants that kept the constants and put another literal into the loop (a 7 s sleep, a 50 ms budget,
/// a fresh `System` every third round) survived it. This pins the USE: each loop waits by its
/// constant, once, in the file that owns it (a text pin in the manner of `upgrade/tests/ag6.rs`: a
/// change of a worker's loop has to change this on purpose).
#[test]
fn qa_each_background_worker_waits_and_stops_by_its_named_constant() {
    // LF-normalised: a checkout on Windows with core.autocrlf has CRLF line ends, and the multi-line
    // needles below (`...,\n`) would then match nothing (VEZHA-26 native Windows run, CRLF copy)
    let process = include_str!("process.rs").replace("\r\n", "\n");
    let containers = include_str!("containers.rs").replace("\r\n", "\n");
    let services = include_str!("services.rs").replace("\r\n", "\n");
    let (process, containers, services) = (&process[..], &containers[..], &services[..]);
    let once = |text: &str, needle: &str| {
        assert_eq!(text.matches(needle).count(), 1, "`{needle}`");
    };
    once(process, "std::thread::sleep(HOST_REFRESH)");
    once(process, "let refresh_secs = HOST_REFRESH.as_secs_f64();");
    once(process, "cycle.is_multiple_of(FULL_REFRESH_EVERY)");
    once(process, "                MAX_ENTRIES,\n");
    once(process, "tokio::time::sleep(DOCKER_REFRESH)");
    once(process, "                DOCKER_BUDGET,\n");
    once(containers, "tokio::time::sleep(DOCKER_REFRESH)");
    once(containers, "                DOCKER_BUDGET,\n");
    // (S1b: the period is a field of the collector, `SERVICES_REFRESH` its default, so a test can run
    // the worker at a period of its own)
    once(services, "std::thread::sleep(refresh)");
    once(services, "Self::with_refresh(probe, SERVICES_REFRESH)");
}

/// A probe that counts how often the services were asked for.
#[derive(Default)]
struct CountingProbe {
    inner: ScriptedProbe,
    service_calls: AtomicUsize,
}

impl PlatformProbe for CountingProbe {
    fn cpu_usage(&self) -> CpuUsage {
        self.inner.cpu_usage()
    }
    fn cpu_times(&self) -> Vec<CoreTimes> {
        self.inner.cpu_times()
    }
    fn memory(&self) -> MemoryUsage {
        self.inner.memory()
    }
    fn net_interfaces(&self) -> Vec<NetInterface> {
        self.inner.net_interfaces()
    }
    fn filesystems(&self) -> Vec<FilesystemUsage> {
        self.inner.filesystems()
    }
    fn disk_counters(&self) -> Vec<DiskCounters> {
        self.inner.disk_counters()
    }
    fn services(&self) -> Vec<ServiceInfo> {
        self.service_calls.fetch_add(1, Ordering::SeqCst);
        Vec::new()
    }
    fn sensors(&self) -> Vec<SensorReading> {
        Vec::new()
    }
}

/// The service worker asks the probe every 10 s. A viewer leaves and another arrives within the
/// 10 s the worker sleeps (switch off, switch on): there is one run flag, the new worker starts
/// beside the old one, the old one wakes to a flag that is `true` again, and both go on for good.
/// Over 25 s a single worker asks 3 times (0, 10, 20 s); two workers ask 6 times.
#[tokio::test]
#[ignore = "a probe: takes 25 s"]
async fn qa_probe_a_restart_within_the_period_leaves_two_service_workers() {
    let probe = Arc::new(CountingProbe::default());
    let collector = ServiceCollector::new(probe.clone());
    collector.on_enable();
    tokio::time::sleep(Duration::from_millis(300)).await;
    collector.on_disable();
    collector.on_enable();
    tokio::time::sleep(Duration::from_secs(25)).await;
    collector.on_disable();
    println!(
        "QA-RESTART-RACE: service probe asked {} times in 25 s after switch on, off, on (one worker: 3, two workers: 6)",
        probe.service_calls.load(Ordering::SeqCst)
    );
}
