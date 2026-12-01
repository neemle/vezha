//! The ports of the host agent (VEZHA-208 S0): the traits the rest of the agent is written against.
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
//!   `tonic` or `tokio::net` type: only `std`, `tokio::sync` / `tokio::time`, `crate::wire` and
//!   this module itself;
//! * `grpc/stream.rs` decodes frames and calls the ports; it does not call the command families
//!   directly.
//!
//! S0 introduces the two seams the stream loop needs: [`command`] (a command from the backend in,
//! its outcome out) and [`metric`] (what the 1 Hz loop emits). The collector port, the scheduler,
//! the platform probe and the configuration store follow in S1 (`rust-backend/TESTING.md`,
//! `## VEZHA-208 S0`, "What S1 does").

pub mod command;
pub mod metric;

#[cfg(test)]
pub mod doubles;
