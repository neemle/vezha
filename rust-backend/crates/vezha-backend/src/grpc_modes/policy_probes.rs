//! TEST ONLY (VEZHA-34 D2): the probes of the characterization tests of the policy rules
//! (`grpc_ingress_tests/policy_characterization_tests.rs`). `ServerPolicy` keeps most of its fields private and
//! `resolve_server_policy` is private to `grpc_modes`, so the sibling test module reads them through these functions,
//! which return ONE line of text each (the same names ran against the unsplit functions before the split).

use super::*;

impl ServerPolicy {
    pub(crate) fn probe(&self) -> String {
        format!(
            "mode={} reasons={:?} licence={} expires={:?} ip_policy={} effective_ip={:?} pinned={:?} stick={} collectors={:?} owner={} geo={}",
            self.ingest_mode,
            self.ignore_reasons,
            self.effective_license,
            self.license_expires_at.as_ref().map(|t| t.seconds),
            self.ip_mismatch_policy,
            self.effective_ip,
            self.pinned_ip,
            self.ip_stick_mode,
            self.enabled_collectors,
            self.owner.state.label(),
            self.geo_undecided.map_or("none", GeoUndecided::as_str),
        )
    }
}

/// `resolve_server_policy` as one line of text (`ServerPolicy::probe`), or the status.
pub(crate) async fn resolve_server_policy_probe(
    runtime: &dyn vezha_application::AgentRuntime,
    server_id: Uuid,
    client_ip: Option<IpAddr>,
    geoip: Option<&maxminddb::Reader<Vec<u8>>>,
) -> String {
    match resolve_server_policy(runtime, server_id, client_ip, geoip).await {
        Ok(policy) => policy.probe(),
        Err(status) => format!("status {:?} {}", status.code(), status.message()),
    }
}

/// `lookup_geo_place` (the GeoIP lookup of the client address: no database of rules, no rule) for the QA tests of
/// the lookup (`grpc_ingress_tests/qa_d34d2_lookup_tests.rs`).
pub(crate) fn lookup_geo_place_probe(
    geoip: Option<&maxminddb::Reader<Vec<u8>>>,
    client_ip: Option<IpAddr>,
) -> GeoLookup {
    lookup_geo_place(geoip, client_ip)
}

/// The geo check of a hello (the facts of `load_geo_facts` judged by `decide_geo`) as what it does to a fresh
/// `(mode, reasons)` = `(1, [])`, as one line of text.
pub(crate) async fn check_geo_blocks_probe(
    runtime: &dyn vezha_application::AgentRuntime,
    geoip: Option<&maxminddb::Reader<Vec<u8>>>,
    client_ip: Option<IpAddr>,
    owner_id: Uuid,
) -> String {
    let facts = load_geo_facts(runtime, geoip, client_ip, owner_id).await;
    let (mode, reasons, undecided) = match vezha_domain::policy::decide_geo(&facts) {
        GeoDecision::Blocked => (
            wire_ingest_mode(IngestMode::Ignore),
            vec![wire_ignore_reason(IgnoreReason::GeoBlocked)],
            None,
        ),
        GeoDecision::Allowed => (wire_ingest_mode(IngestMode::Active), Vec::new(), None),
        GeoDecision::Undecided(cause) => (
            wire_ingest_mode(IngestMode::Active),
            Vec::new(),
            Some(cause),
        ),
    };
    format!(
        "mode={mode} reasons={reasons:?} undecided={}",
        undecided.map_or("none", GeoUndecided::as_str)
    )
}
