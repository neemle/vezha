//! VEZHA-34 D2: the wire values of the policy decision. `vezha_domain::policy` decides in plain enums
//! (`IngestMode`, `IgnoreReason`, `IpMismatchPolicy`) and knows no number; `grpc_modes` maps each one to the number
//! the proto gives it. Before the split the numbers were literals (`1`, `2`, `3`) inside `resolve_server_policy`;
//! the agent reads them, so they are pinned here as the proto's own numbers (`proto/vezha/v1/common.proto`).

use super::*;

#[test]
fn the_ingest_modes_are_the_protos_numbers() {
    assert_eq!(wire_ingest_mode(IngestMode::Active), 1);
    assert_eq!(wire_ingest_mode(IngestMode::Ignore), 2);
    assert_eq!(
        wire_ingest_mode(IngestMode::Active),
        grpc::IngestMode::Active as i32
    );
    assert_eq!(
        wire_ingest_mode(IngestMode::Ignore),
        grpc::IngestMode::Ignore as i32
    );
}

#[test]
fn the_ignore_reasons_are_the_protos_numbers() {
    assert_eq!(wire_ignore_reason(IgnoreReason::LicenseExpired), 1);
    assert_eq!(wire_ignore_reason(IgnoreReason::PlatformPaused), 2);
    assert_eq!(wire_ignore_reason(IgnoreReason::GeoBlocked), 3);
    assert_eq!(wire_ignore_reason(IgnoreReason::IpMismatch), 4);
}

#[test]
fn the_ip_mismatch_policies_are_the_protos_numbers() {
    assert_eq!(wire_ip_mismatch_policy(IpMismatchPolicy::Reject), 1);
    assert_eq!(wire_ip_mismatch_policy(IpMismatchPolicy::Ignore), 2);
    assert_eq!(wire_ip_mismatch_policy(IpMismatchPolicy::Allow), 3);
}
