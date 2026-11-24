//! The ingest mode of ONE agent stream, kept where the stream's read loop can see it (VEZHA-160).
//!
//! The mode used to be only TOLD to the agent (the Welcome and every 30 s a PolicyUpdate); the hub
//! went on storing and publishing whatever the stream sent, so a paused, unlicensed or ignored
//! server fed telemetry as long as its agent chose to. The hub now records the mode it sends: at
//! the hello (the Welcome's value) and at every policy refresh (the PolicyUpdate's value), in an
//! [`IngestGate`] shared by the stream's policy loop (the writer) and its read loop (the
//! reader). While the mode is not Active the read loop drops the stream's telemetry before it is
//! stored or published and counts it (`metrics::IngestModeDrops`); heartbeats, events and command
//! results do not pass through the gate. The gate follows the policy, so a stream that was
//! ignored is stored again at the first refresh that says Active, with no reconnect.

use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use crate::metrics::IngestDropReason;
use crate::proto::v1 as grpc;

/// `AtomicU8` value of an Active stream. The other values are the drop reasons below.
const ACTIVE: u8 = 0;

fn code_of(reason: IngestDropReason) -> u8 {
    match reason {
        IngestDropReason::LicenseExpired => 1,
        IngestDropReason::PlatformPaused => 2,
        IngestDropReason::GeoBlocked => 3,
        IngestDropReason::IgnoreMode => 4,
    }
}

fn reason_of(code: u8) -> Option<IngestDropReason> {
    match code {
        ACTIVE => None,
        1 => Some(IngestDropReason::LicenseExpired),
        2 => Some(IngestDropReason::PlatformPaused),
        3 => Some(IngestDropReason::GeoBlocked),
        _ => Some(IngestDropReason::IgnoreMode),
    }
}

/// What a policy (`ingest_mode`, `ignore_reasons`) means for the stream's telemetry: `None` when
/// it is stored, the reason it is dropped otherwise. Only `INGEST_MODE_ACTIVE` stores: a mode
/// that is Ignore, unspecified or unknown fails closed. The reason is the first one the policy
/// lists (the resolver lists the licence, then the pause, then the geo block); a mode with no
/// reason named is the server's own Ignore setting.
pub(crate) fn drop_reason(mode: i32, ignore_reasons: &[i32]) -> Option<IngestDropReason> {
    if mode == grpc::IngestMode::Active as i32 {
        return None;
    }
    Some(match ignore_reasons.first().copied() {
        Some(r) if r == grpc::IgnoreReason::LicenseExpired as i32 => {
            IngestDropReason::LicenseExpired
        }
        Some(r) if r == grpc::IgnoreReason::PlatformPaused as i32 => {
            IngestDropReason::PlatformPaused
        }
        Some(r) if r == grpc::IgnoreReason::GeoBlocked as i32 => IngestDropReason::GeoBlocked,
        _ => IngestDropReason::IgnoreMode,
    })
}

/// The recorded ingest mode of one stream. One word, so the reader never sees a mode with the
/// reason of another one.
pub(crate) struct IngestGate {
    code: AtomicU8,
    /// VEZHA-1 TL review (F1): the stream is ignored AND the reason IP_MISMATCH is among the
    /// reasons it was told (whatever its position: the drop label is the first reason only), for
    /// the admin servers list. Set and cleared with the mode by the same `set`, and gone with the
    /// gate when the stream closes.
    ip_mismatch: AtomicBool,
}

/// True when the policy ignores the stream and names the address mismatch among its reasons.
pub(crate) fn ignored_for_ip_mismatch(ingest_mode: i32, ignore_reasons: &[i32]) -> bool {
    ingest_mode != grpc::IngestMode::Active as i32
        && ignore_reasons.contains(&(grpc::IgnoreReason::IpMismatch as i32))
}

impl IngestGate {
    /// The gate of a stream that was just told `ingest_mode` and `ignore_reasons` in its Welcome.
    pub(crate) fn from_policy(ingest_mode: i32, ignore_reasons: &[i32]) -> Self {
        let gate = Self {
            code: AtomicU8::new(ACTIVE),
            ip_mismatch: AtomicBool::new(false),
        };
        gate.set(ingest_mode, ignore_reasons);
        gate
    }

    /// Records the policy the stream is being told (the hello's and each refresh's).
    pub(crate) fn set(&self, ingest_mode: i32, ignore_reasons: &[i32]) {
        let code = drop_reason(ingest_mode, ignore_reasons).map_or(ACTIVE, code_of);
        self.ip_mismatch.store(
            ignored_for_ip_mismatch(ingest_mode, ignore_reasons),
            Ordering::Release,
        );
        self.code.store(code, Ordering::Release);
    }

    /// `Some(reason)` while the stream's telemetry must be dropped, `None` while it is stored.
    pub(crate) fn dropping(&self) -> Option<IngestDropReason> {
        reason_of(self.code.load(Ordering::Acquire))
    }

    /// True while the stream is decided Ignore with the reason IP_MISMATCH (VEZHA-1 TL review).
    pub(crate) fn ip_mismatch_ignored(&self) -> bool {
        self.ip_mismatch.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACTIVE_MODE: i32 = grpc::IngestMode::Active as i32;
    const IGNORE_MODE: i32 = grpc::IngestMode::Ignore as i32;

    #[test]
    fn only_the_active_mode_stores() {
        assert_eq!(drop_reason(ACTIVE_MODE, &[]), None);
        // an Active mode with reasons listed is still Active (the mode decides)
        assert_eq!(drop_reason(ACTIVE_MODE, &[1]), None);
        assert_eq!(
            drop_reason(IGNORE_MODE, &[]),
            Some(IngestDropReason::IgnoreMode)
        );
        // unspecified and unknown modes fail closed
        assert_eq!(drop_reason(0, &[]), Some(IngestDropReason::IgnoreMode));
        assert_eq!(drop_reason(99, &[]), Some(IngestDropReason::IgnoreMode));
    }

    #[test]
    fn the_reason_is_the_first_one_the_policy_lists() {
        assert_eq!(
            drop_reason(IGNORE_MODE, &[1, 2]),
            Some(IngestDropReason::LicenseExpired)
        );
        assert_eq!(
            drop_reason(IGNORE_MODE, &[2]),
            Some(IngestDropReason::PlatformPaused)
        );
        assert_eq!(
            drop_reason(IGNORE_MODE, &[3]),
            Some(IngestDropReason::GeoBlocked)
        );
        // IP_MISMATCH (4) and an unknown reason have no label of their own
        assert_eq!(
            drop_reason(IGNORE_MODE, &[4]),
            Some(IngestDropReason::IgnoreMode)
        );
        assert_eq!(
            drop_reason(IGNORE_MODE, &[77]),
            Some(IngestDropReason::IgnoreMode)
        );
    }

    #[test]
    fn the_gate_follows_the_policy_both_ways() {
        let gate = IngestGate::from_policy(ACTIVE_MODE, &[]);
        assert_eq!(gate.dropping(), None);
        gate.set(IGNORE_MODE, &[2]);
        assert_eq!(gate.dropping(), Some(IngestDropReason::PlatformPaused));
        gate.set(IGNORE_MODE, &[1]);
        assert_eq!(gate.dropping(), Some(IngestDropReason::LicenseExpired));
        gate.set(ACTIVE_MODE, &[]);
        assert_eq!(gate.dropping(), None);
        let ignored = IngestGate::from_policy(IGNORE_MODE, &[3]);
        assert_eq!(ignored.dropping(), Some(IngestDropReason::GeoBlocked));
    }

    /// VEZHA-1 TL review (F1): the admin list shows that a server is ignored for its address.
    /// The flag follows the policy both ways, whatever the position of the reason, and an Active
    /// policy never carries it.
    #[test]
    fn the_ip_mismatch_flag_follows_the_policy_both_ways() {
        const MISMATCH: i32 = grpc::IgnoreReason::IpMismatch as i32;
        let gate = IngestGate::from_policy(ACTIVE_MODE, &[]);
        assert!(!gate.ip_mismatch_ignored());
        gate.set(IGNORE_MODE, &[MISMATCH]);
        assert!(gate.ip_mismatch_ignored());
        // the reason is not the first one (the drop label is the first reason): still flagged
        gate.set(IGNORE_MODE, &[2, MISMATCH]);
        assert!(gate.ip_mismatch_ignored());
        assert_eq!(gate.dropping(), Some(IngestDropReason::PlatformPaused));
        // the decision changes: cleared
        gate.set(IGNORE_MODE, &[2]);
        assert!(!gate.ip_mismatch_ignored());
        gate.set(IGNORE_MODE, &[MISMATCH]);
        gate.set(ACTIVE_MODE, &[]);
        assert!(!gate.ip_mismatch_ignored());
        // an Active mode that lists the reason is not "ignored"
        gate.set(ACTIVE_MODE, &[MISMATCH]);
        assert!(!gate.ip_mismatch_ignored());
        // a stream told at its hello
        assert!(IngestGate::from_policy(IGNORE_MODE, &[MISMATCH]).ip_mismatch_ignored());
        assert!(!IngestGate::from_policy(IGNORE_MODE, &[1, 3]).ip_mismatch_ignored());
    }
}
