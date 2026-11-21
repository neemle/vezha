#!/usr/bin/env bash
# Install and select the pinned Rust toolchain (VEZHA-50).
#
#   setup-rust.sh
#
# The version lives in ci/RUST_VERSION: the clippy and rustfmt baselines are only valid for
# the toolchain that produced them, so CI must not float with `stable`. Uses the rustup that
# is preinstalled on GitHub-hosted runners (and in the rust:* Docker images); components
# clippy and rustfmt are installed with it. Before that it runs the toolchain-pin guard and the
# CI-guard meta-check (VEZHA-243), see below.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)

# VEZHA-243: every Rust job runs this script, so every Rust job fails here when the toolchain pin
# drifted (a Dockerfile, the README, a workflow) or when a CI guard was deleted (the lint-rust steps
# of ci.yml, the calls below, the clippy canary). The lines are searched for literally by
# check-ci-guards.sh: keep them exactly as they are, one command per line, directly after the
# bash check, `set -euo pipefail` and `root=...` (it rejects any other line ahead of them, so they
# cannot be hidden in an `if`, a function or behind an `exit`), and before the install.
bash "$root/scripts/ci/check-toolchain-pin.sh"
bash "$root/scripts/ci/check-ci-guards.sh"

version=$(bash "$root/scripts/ci/rust-version.sh")

rustup toolchain install "$version" --profile minimal --component clippy --component rustfmt --no-self-update
rustup default "$version"
if [ -n "${GITHUB_ENV:-}" ]; then
  # Make every later step use it regardless of any other rustup default or override.
  echo "RUSTUP_TOOLCHAIN=${version}" >>"$GITHUB_ENV"
fi
rustc --version
cargo --version
cargo clippy --version
cargo fmt --version
