//! CPU states, load, context switches, interrupts and the task counts (VEZHA-208 S1b), over the
//! `PlatformProbe`. Where the `cpu` collector of S1 reports usage and iowait, this one reports the
//! split of the time: user, nice, system, idle, irq, softirq, steal, guest and iowait, as percent of
//! the machine's CPU time between two runs.
//!
//! `cpu.iowait_pct` of S1 is NOT that: it is the iowait share of the time since boot (a counter divided
//! by a counter), which hardly moves on a machine that has been up for a week. It is kept as it was
//! (the characterization pins it) and `cpu.iowait_now_pct` of this collector is the share of the
//! last interval.

use std::sync::Arc;

use super::rate::{growth, per_second, percent, Points, Previous};
use super::spec::fast;
use crate::ports::clock::Clock;
use crate::ports::collector::{CollectCtx, Collector, CollectorSpec, Samples};
use crate::ports::platform::{CoreTimes, PlatformProbe, SystemCounters};
use crate::wire::CollectionFeature;

/// The counters of one run, kept for the next.
#[derive(Clone)]
struct Reading {
    times: Vec<CoreTimes>,
    system: SystemCounters,
}

pub struct CpuDetailCollector {
    probe: Arc<dyn PlatformProbe>,
    clock: Arc<dyn Clock>,
    previous: Previous<Reading>,
}

impl CpuDetailCollector {
    pub fn new(probe: Arc<dyn PlatformProbe>, clock: Arc<dyn Clock>) -> Self {
        Self {
            probe,
            clock,
            previous: Previous::new(),
        }
    }
}

/// The growth of the time counters over the cores both readings have, summed.
#[derive(Default)]
struct Spent {
    user: f64,
    nice: f64,
    system: f64,
    idle: f64,
    iowait: f64,
    irq: f64,
    softirq: f64,
    steal: f64,
    guest: f64,
    guest_nice: f64,
}

/// A core whose counters did not all grow (it went offline and came back, the machine was
/// restored from a snapshot) adds nothing: its difference is not time spent.
fn spent(before: &[CoreTimes], now: &[CoreTimes]) -> Spent {
    let mut sum = Spent::default();
    for n in now {
        let Some(b) = before.iter().find(|b| b.core == n.core) else {
            continue;
        };
        let d = |now: f64, before: f64| now - before;
        let parts = [
            d(n.user, b.user),
            d(n.nice, b.nice),
            d(n.system, b.system),
            d(n.idle, b.idle),
            d(n.iowait, b.iowait),
            d(n.irq, b.irq),
            d(n.softirq, b.softirq),
            d(n.steal, b.steal),
            d(n.guest, b.guest),
            d(n.guest_nice, b.guest_nice),
        ];
        if parts.iter().any(|p| !p.is_finite() || *p < 0.0) {
            continue;
        }
        sum.user += parts[0];
        sum.nice += parts[1];
        sum.system += parts[2];
        sum.idle += parts[3];
        sum.iowait += parts[4];
        sum.irq += parts[5];
        sum.softirq += parts[6];
        sum.steal += parts[7];
        sum.guest += parts[8];
        sum.guest_nice += parts[9];
    }
    sum
}

impl Collector for CpuDetailCollector {
    fn describe(&self) -> CollectorSpec {
        fast("cpu_detail", CollectionFeature::Cpu, 64)
    }

    /// `load.*`, the two task gauges, then (from the second run) the CPU states and the rates of the
    /// system counters.
    fn collect(&self, _ctx: &CollectCtx) -> Samples {
        let mut out = Points::new();

        let load = self.probe.load_average();
        if let Some(load) = load {
            out.gauge("load.avg_1m", load.one);
            out.gauge("load.avg_5m", load.five);
            out.gauge("load.avg_15m", load.fifteen);
        }
        let system = self.probe.system_counters().unwrap_or_default();
        // the scheduler's own count of runnable tasks (/proc/stat) is the better of the two
        if let Some(running) = system.procs_running.or(load.map(|l| l.running)) {
            out.gauge("proc.running", running as f64);
        }
        if let Some(blocked) = system.procs_blocked {
            out.gauge("proc.blocked", blocked as f64);
        }
        if let Some(load) = load {
            out.gauge("proc.tasks_total", load.tasks as f64);
        }

        let now = Reading {
            times: self.probe.cpu_times(),
            system,
        };
        if let Some((seconds, before)) = self.previous.exchange(self.clock.now(), now.clone()) {
            let rate = |key: &str, before: Option<u64>, now: Option<u64>, out: &mut Points| {
                if let Some(grown) = before.zip(now).and_then(|(b, n)| growth(b, n)) {
                    out.gauge(key, per_second(grown, seconds));
                }
            };
            rate(
                "sys.context_switches_s",
                before.system.context_switches,
                now.system.context_switches,
                &mut out,
            );
            rate(
                "sys.interrupts_s",
                before.system.interrupts,
                now.system.interrupts,
                &mut out,
            );
            rate(
                "sys.softirqs_s",
                before.system.softirqs,
                now.system.softirqs,
                &mut out,
            );
            rate(
                "proc.forks_s",
                before.system.forks,
                now.system.forks,
                &mut out,
            );

            let s = spent(&before.times, &now.times);
            // guest time is inside user and nice (the kernel counts it in both), so it is not in the
            // denominator and is taken out of the two it is in
            let whole =
                s.user + s.nice + s.system + s.idle + s.iowait + s.irq + s.softirq + s.steal;
            if whole > 0.0 {
                let pct = |part: f64| percent(part, whole);
                out.gauge("cpu.user_pct", pct(s.user - s.guest));
                out.gauge("cpu.nice_pct", pct(s.nice - s.guest_nice));
                out.gauge("cpu.system_pct", pct(s.system));
                out.gauge("cpu.idle_pct", pct(s.idle));
                out.gauge("cpu.iowait_now_pct", pct(s.iowait));
                out.gauge("cpu.irq_pct", pct(s.irq));
                out.gauge("cpu.softirq_pct", pct(s.softirq));
                out.gauge("cpu.steal_pct", pct(s.steal));
                out.gauge("cpu.guest_pct", pct(s.guest + s.guest_nice));
            }
        }
        Samples::metrics(out.into_vec())
    }
}
