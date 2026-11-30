//! The NATS adapter of the Vezha backend (VEZHA-36 O1a, wired by O1b): [`NatsEventBus`] implements the `EventBus` port of
//! `vezha-application` over `async-nats`.
//!
//! The dependency rule (rulebook 201.1, `ci/arch/architecture.toml`, `scripts/ci/check-adapter-nats-deps.sh`): this crate
//! depends on `vezha-application` and `vezha-domain` (the closed edge set: adapters -> application + domain), on the ONE client
//! crate `async-nats`, and on `async-trait`, `bytes`, `futures-util`, `tokio` and `tracing`; never on the backend, never on
//! another adapter, and it holds no MAC code. The payload sealing of `nats_auth` (the `VZN1` envelope) reaches it through the
//! `Sealer` trait of the application crate; which subjects are sealed is the subject registry's rule
//! (`vezha_application::Subjects::seal_of`).
//!
//! Since O1b the backend links this crate and names no NATS client of its own in production code: the one place a process makes a
//! client is [`NatsEventBus::connect`] (the connect options, the bound on the start-up, the event callback that counts a slow
//! consumer), and a deployment without `NATS_URL` holds a [`DisabledBus`].
//!
//! The files (one `[[module]]` entry each in `ci/arch/architecture.toml`; the crate is single-layer, so for `same_layer = "deny"` its
//! files are one module, as the Postgres and Redis adapters'):
//!
//! * `bus.rs`: the bus, the subscription, the request, the seal policy and the counters;
//! * `classify.rs`: the table from the `async-nats` errors to the `BusError` of the port;
//! * `connect.rs`: the connect options, the bound on the start-up, the background retry, the slow-consumer event;
//! * `disabled.rs`: the bus of a deployment without NATS.
//!
//! The tests of the crate: the unit tests of everything that needs no server (the classification of the `async-nats` errors, the
//! skip of a message the port cannot represent, the seal policy, the deadline of a request, the pause schedule, over a scripted message
//! source), the start-up against what can be at the other end of an address (`tests/startup_o1b.rs`: refused, blackholed, mute, a
//! server that starts later), and the contract suites of the application crate run through [`NatsEventBus`] against a REAL NATS
//! server (`tests/real_nats.rs`, `tests/qa_real_nats.rs`, `tests/real_nats_startup.rs`, `#[ignore]`d: see `rust-backend/TESTING.md`,
//! `## VEZHA-36 O1a` and `## VEZHA-36 O1b`).

#![forbid(unsafe_code)]

mod bus;
mod classify;
mod connect;
mod disabled;

pub use bus::{BusCounters, NatsEventBus, NatsSubscription};
pub use connect::{ConnectError, ConnectPolicy, NatsConnect, NatsCredentials, strip_userinfo};
pub use disabled::DisabledBus;

#[cfg(test)]
mod bus_tests;
#[cfg(test)]
mod classify_tests;
#[cfg(test)]
mod connect_tests;
