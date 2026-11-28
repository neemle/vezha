//! The wire numbers of the policy decision (VEZHA-34 D2). `vezha_domain::policy` decides in plain enums and knows no
//! number; each enum is mapped here to the number the proto gives it (`proto/vezha/v1/common.proto`), pinned by
//! `policy_wire_tests`.

use vezha_domain::policy::{IgnoreReason, IngestMode, IpMismatchPolicy};

use crate::proto::v1 as grpc;

/// The wire value of the ingest mode a decision tells (`grpc::IngestMode`).
pub(super) fn wire_ingest_mode(mode: IngestMode) -> i32 {
    match mode {
        IngestMode::Active => grpc::IngestMode::Active as i32,
        IngestMode::Ignore => grpc::IngestMode::Ignore as i32,
    }
}

/// The wire value of an ignore reason (`grpc::IgnoreReason`).
pub(super) fn wire_ignore_reason(reason: IgnoreReason) -> i32 {
    match reason {
        IgnoreReason::LicenseExpired => grpc::IgnoreReason::LicenseExpired as i32,
        IgnoreReason::PlatformPaused => grpc::IgnoreReason::PlatformPaused as i32,
        IgnoreReason::GeoBlocked => grpc::IgnoreReason::GeoBlocked as i32,
        IgnoreReason::IpMismatch => grpc::IgnoreReason::IpMismatch as i32,
    }
}

/// The wire value of the owner's IP mismatch policy (`grpc::IpMismatchPolicy`).
pub(super) fn wire_ip_mismatch_policy(policy: IpMismatchPolicy) -> i32 {
    match policy {
        IpMismatchPolicy::Reject => grpc::IpMismatchPolicy::Reject as i32,
        IpMismatchPolicy::Ignore => grpc::IpMismatchPolicy::Ignore as i32,
        IpMismatchPolicy::Allow => grpc::IpMismatchPolicy::Allow as i32,
    }
}
