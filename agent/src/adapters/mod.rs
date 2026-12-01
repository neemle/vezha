//! The adapters of the host agent (VEZHA-208 S0): the implementations of the ports of
//! `crate::ports`, the only place where a port meets a subsystem.
//!
//! * [`commands`]: the `CommandExecutor` port over a registry of command handlers, one module per
//!   family of commands (docker, forensics, directory watches, file commands, upgrade, terminal /
//!   VNC sessions), each calling its subsystem exactly as `grpc/stream.rs` did before the move;
//! * [`sink`]: the `MetricSink` port over the outbound channel of the gRPC stream.
//!
//! The rule (`scripts/ci/check-agent-ports.sh`): an adapter does not import `crate::grpc`, the
//! transport that calls the ports; it takes the contract messages from `crate::wire`. S1 adds the
//! per-OS and per-protocol collector adapters here.

pub mod commands;
pub mod sink;
