//! Canary for `large-error-threshold` in `rust-backend/clippy.toml` (VEZHA-190, QA).
//!
//! The threshold is 177: `tonic::Status` (176 bytes) is tolerated, anything of 177 bytes or more
//! is flagged by `clippy::result_large_err`. Raising the value (or deleting the file and
//! re-adding an allow) would silence the lint for larger errors and nothing else would notice:
//! the baseline gate only fails on NEW warnings.
//!
//! `#[expect]` closes that gap. This function returns an error of exactly 177 bytes, so the lint
//! must fire here; if the threshold is raised above 177 the expectation is unfulfilled and
//! rustc reports `unfulfilled_lint_expectations`, a new warning that `scripts/ci/clippy-gate.sh`
//! rejects. If the threshold is lowered the Status sites of `grpc_modes.rs` fail the gate
//! instead. When `tonic::Status` changes size and the threshold is moved on purpose, move the
//! array length below with it (clippy.toml says so as well).
#![allow(dead_code)]

#[expect(clippy::result_large_err)]
pub fn canary() -> Result<(), [u8; 177]> {
    Ok(())
}
