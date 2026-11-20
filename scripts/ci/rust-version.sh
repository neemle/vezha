#!/usr/bin/env bash
# Print the pinned Rust toolchain version (VEZHA-190).
#
#   rust-version.sh          prints e.g. 1.100.0
#
# The ONE source is ci/RUST_VERSION (the clippy and rustfmt baselines are only valid for the
# toolchain that produced them). setup-rust.sh and the agent jobs of ci.yml / release.yml read
# the version through this script, so no workflow hard-codes it:
#
#   - id: rust-version
#     run: |
#       version=$(bash scripts/ci/rust-version.sh)    # an assignment, so `bash -e` stops on a failure
#       echo "version=$version" >> "$GITHUB_OUTPUT"   # (echo "$(cmd)" would hide it and pass an empty version)
#   - uses: dtolnay/rust-toolchain@<full commit sha>   # master
#     with:
#       toolchain: ${{ steps.rust-version.outputs.version }}
#
# Fails (exit 1, one line on stderr, nothing on stdout) when the file is missing, empty or
# not exactly MAJOR.MINOR.PATCH. Plain bash 3.2 compatible (the macOS runners).
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
file="$root/ci/RUST_VERSION"
if [ ! -f "$file" ]; then
  echo "ci/RUST_VERSION is missing" >&2
  exit 1
fi
version=$(tr -d '[:space:]' <"$file")
if [ -z "$version" ]; then
  echo "ci/RUST_VERSION is empty" >&2
  exit 1
fi
if ! [[ $version =~ ^1\.[0-9]+\.[0-9]+$ ]]; then
  echo "ci/RUST_VERSION must be a full version like 1.100.0 (got '$version')" >&2
  exit 1
fi
printf '%s\n' "$version"
