//! The domain crate of the Vezha backend (VEZHA-34 D1): values and rules that need no I/O, no framework and no
//! clock of their own. See `Cargo.toml` for the dependency rule and `ci/arch/architecture.toml` for the layer.

pub mod access;
#[cfg(test)]
mod access_tests;
pub mod alert_rule;
#[cfg(test)]
mod alert_rule_tests;
pub mod alert_semantics;
#[cfg(test)]
mod alert_semantics_tests;
pub mod alerting;
pub mod alerting_cadence;
#[cfg(test)]
mod alerting_cadence_tests;
pub mod alerting_catalog;
#[cfg(test)]
mod alerting_catalog_tests;
#[cfg(test)]
mod alerting_d3a2_qa_tests;
pub mod alerting_filter;
#[cfg(test)]
mod alerting_filter_tests;
pub mod alerting_incident;
#[cfg(test)]
mod alerting_incident_policy_tests;
#[cfg(test)]
mod alerting_incident_tests;
pub mod alerting_judge;
#[cfg(test)]
mod alerting_judge_tests;
pub mod alerting_offline;
#[cfg(test)]
mod alerting_offline_einc3_tests;
#[cfg(test)]
mod alerting_offline_qa3_tests;
#[cfg(test)]
mod alerting_offline_qa_tests;
#[cfg(test)]
mod alerting_offline_tests;
#[cfg(test)]
mod alerting_qa_tests;
#[cfg(test)]
mod alerting_telemetry_tests;
#[cfg(test)]
mod alerting_tests;
pub mod alerting_window;
#[cfg(test)]
mod alerting_window_tests;
// VEZHA-208 S11a QA: the window of `6be09e6d` verbatim (the differential oracle) and the reviewer's own tests
#[cfg(test)]
mod alert_s11a_qa_tests;
#[cfg(test)]
#[allow(dead_code, clippy::all)]
mod alerting_window_s11a_qa_old;
pub mod audit_command;
#[cfg(test)]
mod audit_command_qa_tests;
#[cfg(test)]
mod audit_command_tests;
pub mod client_address;
pub mod datetime;
#[cfg(test)]
mod datetime_tests;
pub mod entities;
#[cfg(test)]
mod entities_tests;
pub mod hello_text;
#[cfg(test)]
mod hello_text_tests;
pub mod integrity_input;
#[cfg(test)]
mod integrity_input_tests;
pub mod ip_stick;
#[cfg(test)]
mod ip_stick_tests;
pub mod licence_resolver;
#[cfg(test)]
mod licence_resolver_tests;
pub mod license_duration;
#[cfg(test)]
mod license_duration_tests;
pub mod licensing;
#[cfg(test)]
mod licensing_tests;
pub mod log_gate;
#[cfg(test)]
mod log_gate_tests;
pub mod notification_policy;
pub mod pagination;
#[cfg(test)]
mod pagination_tests;
pub mod policy;
#[cfg(test)]
mod policy_eux1_tests;
#[cfg(test)]
mod policy_qa_tests;
#[cfg(test)]
mod policy_tests;
#[cfg(test)]
mod qa_d5_entities_tests;
#[cfg(test)]
mod qa_d5_telemetry_tests;
pub mod validation;
#[cfg(test)]
mod validation_tests;
