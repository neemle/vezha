// VEZHA-37 (rule M2 of the VEZHA-30 plan): `pub(crate) use` facades of the modules the main.rs split moves code
// into, one blank-line-separated block per slice, so every old path keeps resolving (`use compat::*;` in main.rs).
// Slice F1 makes this file `#[cfg(test)]`-only. Written by scripts/dev/move-region.py.
