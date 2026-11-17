#!/usr/bin/env bash
# Install and select the pinned Rust toolchain (VEZHA-50).
#
#   setup-rust.sh
#
# The version lives in ci/RUST_VERSION: the clippy and rustfmt baselines are only valid for
# the toolchain that produced them, so CI must not float with `stable`. Uses the rustup that
# is preinstalled on GitHub-hosted runners (and in the rust:* Docker images); components
# clippy and rustfmt are installed with it.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
version=$(tr -d '[:space:]' <"$root/ci/RUST_VERSION")
if [ -z "$version" ]; then
  echo "ci/RUST_VERSION is empty" >&2
  exit 1
fi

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
