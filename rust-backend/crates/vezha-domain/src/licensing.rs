//! Licence rules of the business API that need no I/O (VEZHA-34 D4): the levels the admin API takes and the decision of the
//! Total gate.
//!
//! The effective licence of a server is resolved in [`crate::licence_resolver`] (D1) over the assignments the backend loads;
//! `try_effective_license_level` (backend) is the loader and `resolve_effective_licence` the decision, so nothing of it is left
//! to move. The Total gate of the forensics and integrity routes is split the same way: the backend LOADS the level (a read of
//! the pool, which may fail) and hands the facts to [`decide_total_gate`], which decides.

use crate::licence_resolver;

/// The levels the admin API accepts (`create_license`, `update_user_license`): decided by the
/// ONE level parser the resolver uses (VEZHA-162), so a spelling accepted here is always a
/// level the ingress and the gates understand. The set is unchanged: `Total`, `Level360`,
/// `Level720`, `Free`.
pub fn is_valid_license_level(level: &str) -> bool {
    licence_resolver::parse_level_text(level).is_some_and(|t| t.admin_api)
}

/// What the backend learned about the licence level of a server (the facts of the Total gate).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LicenceLookup {
    /// The lookup worked: the effective level in its one spelling (`360`, `720`, `Total`), or `None` for "no active licence",
    /// which is the Free level.
    Level(Option<String>),
    /// The lookup itself FAILED (VEZHA-214): that is not Free.
    Unavailable,
}

/// Why the Total gate does not let a request through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TotalGateRefusal {
    /// The level could not be read: the 503 of the outage contract, not a 403 that tells a licensed user the licence is
    /// missing (VEZHA-214).
    LevelUnavailable,
    /// The level was read and is not `Total` (a server with no active licence is on `Free`).
    TotalRequired,
}

/// The decision of `require_total_license_or_refuse`: "no active license" is Free; a lookup that FAILED is not.
pub fn decide_total_gate(lookup: LicenceLookup) -> Result<(), TotalGateRefusal> {
    let level = match lookup {
        LicenceLookup::Level(level) => level.unwrap_or_else(|| "Free".to_string()),
        LicenceLookup::Unavailable => return Err(TotalGateRefusal::LevelUnavailable),
    };
    if level == "Total" {
        Ok(())
    } else {
        Err(TotalGateRefusal::TotalRequired)
    }
}
