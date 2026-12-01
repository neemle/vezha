//! The host's own state (VEZHA-208 S1b), every ten seconds: uptime, the entropy pool, open file handles,
//! pressure stall information (PSI), temperature sensors, fans and batteries.
//!
//! None of it exists everywhere: PSI needs a kernel from 4.20 with the files exposed (a container
//! often has them, an old or hardened host does not), sensors need hwmon (a virtual machine has
//! none), a server has no battery. What the probe does not answer is not a series; nothing is an
//! error. No `CollectionFeature` covers this family, so it is on whatever the backend's list says
//! (see `spec::slow`).
//!
//! Sensors, fans and supplies are capped ([`MAX_SENSORS`], [`MAX_FANS`], [`MAX_SUPPLIES`]), in
//! chip-and-label order.

use std::sync::Arc;

use super::rate::{capped, percent, Points};
use super::spec::slow;
use crate::ports::collector::{CollectCtx, Collector, CollectorSpec, Samples};
use crate::ports::platform::{PlatformProbe, PressureLine};

/// The temperature sensors one run reports.
pub const MAX_SENSORS: usize = 64;
/// The fans one run reports.
pub const MAX_FANS: usize = 32;
/// The batteries and adapters one run reports.
pub const MAX_SUPPLIES: usize = 8;

/// 64 temperatures, 32 fans, 16 supply series, 6 PSI lines of 3 windows (the CPU has a `full` line on a
/// kernel from 5.13), 5 scalars: 135 at the caps.
const SERIES_BUDGET: usize = 256;

pub struct SystemCollector {
    probe: Arc<dyn PlatformProbe>,
}

impl SystemCollector {
    pub fn new(probe: Arc<dyn PlatformProbe>) -> Self {
        Self { probe }
    }
}

impl Collector for SystemCollector {
    fn describe(&self) -> CollectorSpec {
        slow("system", None, SERIES_BUDGET)
    }

    fn collect(&self, _ctx: &CollectCtx) -> Samples {
        let mut out = Points::new();

        if let Some(up) = self.probe.uptime() {
            out.gauge("sys.uptime_s", up.up_seconds);
        }
        if let Some(bits) = self.probe.entropy_bits() {
            out.gauge("sys.entropy_bits", bits as f64);
        }
        if let Some(fh) = self.probe.file_handles() {
            out.gauge("sys.fd_allocated", fh.allocated as f64);
            out.gauge("sys.fd_max", fh.max as f64);
            out.gauge(
                "sys.fd_used_pct",
                percent(fh.allocated as f64, fh.max as f64),
            );
        }

        for p in self.probe.pressure() {
            let mut emit = |key: &str, line: &PressureLine| {
                for (window, value) in [
                    ("10s", line.avg10),
                    ("60s", line.avg60),
                    ("300s", line.avg300),
                ] {
                    out.labelled(key, &[("resource", &p.resource), ("window", window)], value);
                }
            };
            emit("psi.some_pct", &p.some);
            if let Some(full) = &p.full {
                emit("psi.full_pct", full);
            }
        }

        let (temps, _) = capped(self.probe.sensors(), MAX_SENSORS, |s| &s.chip);
        for t in temps {
            out.labelled(
                "sensor.temp_celsius",
                &[("chip", &t.chip), ("label", &t.label)],
                t.celsius,
            );
        }
        let (fans, _) = capped(self.probe.fans(), MAX_FANS, |f| &f.chip);
        for f in fans {
            out.labelled(
                "sensor.fan_rpm",
                &[("chip", &f.chip), ("label", &f.label)],
                f.rpm,
            );
        }
        let (supplies, _) = capped(self.probe.power_supplies(), MAX_SUPPLIES, |s| &s.name);
        for s in supplies {
            let labels = [("supply", s.name.as_str())];
            if let Some(capacity) = s.capacity_pct {
                out.labelled("power.battery_pct", &labels, capacity);
            }
            if let Some(online) = s.online {
                out.labelled("power.ac_online", &labels, if online { 1.0 } else { 0.0 });
            }
        }
        Samples::metrics(out.into_vec())
    }
}
