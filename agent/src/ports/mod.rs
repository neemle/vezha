//! The ports of the host agent (VEZHA-208 S0, S1): the traits the rest of the agent is written against.
//!
//! A port says WHAT the agent needs or offers, in terms of the agent's own contract messages
//! (`crate::wire`: plain data, generated from `proto/`), never in terms of how it is done. The
//! implementations are the adapters (`crate::adapters`), the transport (`crate::grpc`) calls the
//! ports and never the subsystems behind them.
//!
//! The dependency rule, enforced by `scripts/ci/check-agent-ports.sh` (VEZHA-208 S0):
//!
//! * this module imports nothing from `crate::adapters`, `crate::grpc` or any subsystem of the
//!   agent (`process`, `metrics`, `terminal`, `vnc`, `mcp`, `integrity`, `upgrade`, ...), and no
//!   `tonic` or `tokio::net` type: only `std`, `tokio::sync` / `tokio::time` / `tokio::task`,
//!   `crate::wire` and this module itself;
//! * `grpc/stream.rs` decodes frames and calls the ports; it does not call the command families
//!   or the collectors directly.
//!
//! S0 introduced the two seams the stream loop needs: [`command`] (a command from the backend in,
//! its outcome out) and [`metric`] (what the 1 Hz loop emits). S1 adds the collector side:
//!
//! * [`collector`]: the `Collector` port, what a collector says about itself (`CollectorSpec`),
//!   what it is told (`CollectCtx`) and what it returns (`Samples`);
//! * [`registry`]: the collectors of a stream in registration order, which of them are switched on;
//! * [`scheduler`] and [`clock`]: which collector is due, and the run with a timeout, a series budget
//!   and a report, on a clock that a test moves by hand;
//! * [`platform`]: the `PlatformProbe` (what the host collectors read from the operating system);
//! * [`config`]: the `ConfigStore` (where the agent keeps its files).

pub mod clock;
pub mod collector;
pub mod command;
pub mod config;
pub mod metric;
pub mod platform;
pub mod registry;
pub mod scheduler;

#[cfg(test)]
pub mod doubles;
#[cfg(test)]
mod registry_tests;
#[cfg(test)]
mod scheduler_tests;
#[cfg(test)]
mod qa_scheduler_tests;
