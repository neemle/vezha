//! The declarative collector engine, version 1 (VEZHA-208 S2): collectors as data.
//!
//! A collector here is not Rust code written per application; it is a TOML DEFINITION (what to read,
//! how to map it into Vezha metrics) run by this engine behind the `Collector` port of S1, bound by the
//! operator's configuration to the targets it reads. Hundreds of collectors can be written as data;
//! the engine, its limits and its security rules are written once.
//!
//! * [`definition`]: the format (`schema = 1`), strict, size and depth limited;
//! * [`binding`]: the operator's `[collectors.<id>]` tables: the ONLY place a target, an address, a
//!   file or a credential file path comes from;
//! * [`loader`]: reads the definitions (`collectors/*.toml`), the tables (`agent.toml`, `conf.d/*.toml`)
//!   through the `ConfigStore` port, rejects what is invalid without stopping the agent, registers the
//!   collectors (all switched off; the enabled ones switched on); the composition point of the stream is
//!   [`register`];
//! * [`collector`]: the `Collector` of a definition: its spec, its own `up`, `collect_ms` and
//!   `dropped_series` points;
//! * [`sources`]: the source kinds: `openmetrics`, `http_json`, `statsd`, `log_parse`, `file_parse`,
//!   `probe`, and (S4a) `http_text` and `tcp_text`; no source runs a program: there is no `exec` kind,
//!   and the guard (rule 3i) keeps every process API out of this directory;
//! * the parts they share: [`openmetrics`] (the text parser), [`jsonpath`] (the restricted path
//!   language), [`pattern`] (regular expressions under limits), [`net`] (the one bounded HTTP client),
//!   [`emit`] (caps, budget, rates), [`naming`] (keys, labels, sanitising).
//!
//! The rules of this layer (`scripts/ci/check-agent-ports.sh`, rule 3d): it imports of the rest of
//! the agent only `crate::ports` and `crate::wire`, holds no process-wide state, and is named by
//! nothing but the composition point of `grpc/stream.rs` (so no command handler can start a collector
//! or give it a target). Security rules, each with tests: targets from the local configuration only;
//! timeouts, response and line caps; no redirect off the origin; no credential in a URL, a log or
//! an error; secrets from files by path; key, label and series caps under the ingest's; names
//! sanitised and namespaced `app.<definition>.<metric>`; a hung or hostile target costs its own worker
//! and delays no other collector (the scheduler's timeouts); invalid configuration is rejected, never
//! fatal.

pub mod atomic;
pub mod binding;
pub mod catalog;
pub mod collector;
pub mod definition;
pub mod discovery;
pub mod emit;
pub mod jsonpath;
pub mod loader;
pub mod naming;
pub mod net;
pub mod openmetrics;
pub mod pack;
pub mod pattern;
pub mod snmp;
pub mod sources;

pub use loader::register;

#[cfg(test)]
mod binding_tests;
#[cfg(test)]
mod catalog_tests;
#[cfg(test)]
mod definition_tests;
#[cfg(test)]
mod discovery_tests;
#[cfg(test)]
mod examples_tests;
#[cfg(test)]
mod golden_tests;
#[cfg(test)]
mod json_tests;
#[cfg(test)]
mod loader_tests;
#[cfg(test)]
mod log_tests;
#[cfg(test)]
mod pack_fuzz_tests;
#[cfg(test)]
mod pack_tests;
#[cfg(test)]
mod probe_tests;
#[cfg(test)]
mod qa_s3_tests;
#[cfg(test)]
mod qa_s4a_tests;
#[cfg(test)]
mod qa_s4c2_logrotate_tests;
#[cfg(test)]
mod qa_s4c2_tests;
#[cfg(test)]
mod qa_s4c3_tests;
#[cfg(test)]
mod qa_s4c4_tests;
#[cfg(test)]
mod qa_s4c_tests;
#[cfg(test)]
mod qa_tests;
#[cfg(test)]
mod rotation_tests;
#[cfg(test)]
mod s3_tests;
#[cfg(test)]
mod s3b_tests;
#[cfg(test)]
mod s3bqa_tests;
#[cfg(test)]
mod s4a_tests;
#[cfg(test)]
mod s4c2_tests;
#[cfg(test)]
mod s4c3_tests;
#[cfg(test)]
mod s4c4_tests;
#[cfg(test)]
mod scrape_tests;
#[cfg(test)]
mod security_tests;
#[cfg(test)]
mod statsd_recv_tests;
#[cfg(test)]
mod statsd_tests;
#[cfg(test)]
mod testkit;
#[cfg(test)]
mod text_tests;
