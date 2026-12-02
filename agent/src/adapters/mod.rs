//! The adapters of the host agent (VEZHA-208 S0, S1): the implementations of the ports of
//! `crate::ports`, the only place where a port meets a subsystem.
//!
//! * [`commands`]: the `CommandExecutor` port over a registry of command handlers, one module per
//!   family of commands (docker, forensics, directory watches, file commands, upgrade, terminal /
//!   VNC sessions), each calling its subsystem exactly as `grpc/stream.rs` did before the move;
//! * [`sink`]: the `MetricSink` port over the outbound channel of the gRPC stream;
//! * [`collectors`] (S1): the native collectors (cpu, memory, network, disk, filesystem, ssl, the
//!   process, container, service and web ones) as adapters of the `Collector` port, each owning its
//!   state; `native_registry` assembles them;
//! * [`declarative`] (S2): the declarative collector engine, collectors as data (definitions the operator
//!   binds to local targets), behind the same `Collector` port;
//! * [`platform`] (S1): the `PlatformProbe` over `sysinfo` and the operating system (`/proc` on
//!   Linux, stubs for macOS and Windows);
//! * [`scheduling`] (S1): the `Clock` of the scheduler over the runtime's clock;
//! * [`config`] (S1): the `ConfigStore` over the platform paths of `crate::config`.
//!
//! The rule (`scripts/ci/check-agent-ports.sh`): an adapter does not import `crate::grpc`, the
//! transport that calls the ports; it takes the contract messages from `crate::wire`.

pub mod collectors;
pub mod commands;
pub mod config;
pub mod declarative;
pub mod platform;
pub mod scheduling;
pub mod sink;
