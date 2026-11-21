//! Canary for `large-error-threshold` in `agent/clippy.toml` (VEZHA-246; the backend has the same in
//! `rust-backend/crates/vezha-backend/tests/clippy_threshold_canary.rs`, VEZHA-190).
//!
//! The threshold is 177: `tonic::Status` (176 bytes) is tolerated, anything of 177 bytes or more
//! is flagged by `clippy::result_large_err`. Raising the value (or deleting the file and
//! re-adding an allow) would silence the lint for larger errors and nothing else would notice:
//! the baseline gate only fails on NEW warnings.
//!
//! `#[expect]` closes that gap. This function returns an error of exactly 177 bytes, so the lint
//! must fire here; if the threshold is raised above 177 the expectation is unfulfilled and
//! rustc reports `unfulfilled_lint_expectations`, a new warning that `scripts/ci/clippy-gate.sh`
//! rejects. (Lowering the threshold is harmless today: the agent has no synchronous function that
//! returns a Status, so there is nothing at 176 bytes for the lint to find.) When
//! `tonic::Status` changes size and the threshold is moved on purpose, move the array length
//! below with it (clippy.toml says so as well).
#![allow(dead_code)]

#[expect(clippy::result_large_err)]
pub fn canary() -> Result<(), [u8; 177]> {
    Ok(())
}
