//! The data-source subsystems of the collectors that are not plain host readings: the SSL certificate
//! scanner, the web access-log tailer (with the web forensics) and the Stream Web collector.
//!
//! Since VEZHA-208 S1 this module no longer decides WHICH collector runs, WHEN or with what state:
//! the collectors are adapters of the `Collector` port (`crate::adapters::collectors`), each owning its
//! caches and its workers, scheduled by `crate::ports::scheduler`. What stays here is what they call.
//! (The cpu, memory, network, disk and filesystem collectors moved to the adapters over the
//! `PlatformProbe`; `CollectorManager` and `collect_telemetry_sample` are the registry and
//! `sampling::assemble`.)

pub mod ssl;
pub mod streamweb;
pub mod webstats;
