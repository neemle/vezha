//! Canary for `large-error-threshold` in `agent/clippy.toml` (VEZHA-246; the backend has the same in
//! `rust-backend/crates/vezha-backend/tests/clippy_threshold_canary.rs`, VEZHA-190).
//!
//! The threshold is 177, the value of the backend (where `tonic::Status` is 176 bytes; the agent's tonic
//! 0.14 boxes it to 8): anything of 177 bytes or more is flagged by `clippy::result_large_err`.
//! Raising the value (or deleting the file and re-adding an allow) would silence the lint for larger
//! errors and nothing else would notice: the baseline gate only fails on NEW warnings.
//!
//! `#[expect]` closes that gap. This function returns an error of exactly 177 bytes, so the lint
//! must fire here; if the threshold is raised above 177 the expectation is unfulfilled and
//! rustc reports `unfulfilled_lint_expectations`, a new warning that `scripts/ci/clippy-gate.sh`
//! rejects. (Lowering the threshold, or deleting clippy.toml, is not noticed by this canary: the 177-byte
//! error is flagged at the default 128 as well; it is harmless today, the agent has no error type between
//! 128 and 176 bytes. `scripts/ci/check-ci-guards.sh` (VEZHA-243) is what notices a deleted file.) When the
//! threshold is moved on purpose, move the array length below with it (clippy.toml says so as well).
#![allow(dead_code)]

#[expect(clippy::result_large_err)]
pub fn canary() -> Result<(), [u8; 177]> {
    Ok(())
}
