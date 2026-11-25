#!/usr/bin/env bash
# One-line check (VEZHA-184, F10/F11): the Rust image tag of the three Dockerfiles that BUILD Rust
# has the same major.minor as ci/RUST_VERSION.
#
#   check-rust-version.sh
#
# Files: Dockerfile.production, docker/Dockerfile.agent-linux, Dockerfile.tests. Each must have at
# least one `FROM rust:<tag>` line and every such tag must be major.minor-equal to ci/RUST_VERSION
# (`1.100`, `1.100.3` and `${RUST_VERSION}` resolved from the file's `ARG RUST_VERSION=1.100` all
# match 1.100.0; the patch floats in the Docker tags, so only major.minor is compared).
#
# check-toolchain-pin.sh (VEZHA-190) already scans EVERY Dockerfile, workflow and README row for a
# version literal; this is the narrow, named check the TL review asked for. It fails closed where
# that scan is silent: a missing file, a file with no `FROM rust:` line (a base-image change would
# otherwise drop the pin without a sound), an `${ARG}` tag whose ARG has no value. check-ci-guards.sh
# runs it (every Rust job runs that through setup-rust.sh). Self-test: test-check-rust-version.sh.
#
# Needs bash, grep, sed and awk only (the Linux runner, a Linux container). Exit 0 and a summary
# line, or 1 with one line per mismatch.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"

full=$(bash scripts/ci/rust-version.sh)
want=${full%.*}

status=0
report() {
  echo "check-rust-version: $*" >&2
  status=1
}

checked=0
for f in Dockerfile.production docker/Dockerfile.agent-linux Dockerfile.tests; do
  if [ ! -f "$f" ]; then
    report "$f is missing (nothing was checked there)"
    continue
  fi
  text=$(tr -d '\r' <"$f")
  # every `FROM [--platform=..] rust:<tag>`: the tag up to the first '-' or space ("1.100-alpine", "${RUST_VERSION}-alpine")
  tags=$(printf '%s\n' "$text" | sed -n -E 's/^[[:space:]]*FROM[[:space:]]+(--[^[:space:]]+[[:space:]]+)*rust:([^-[:space:]]+).*$/\2/p')
  if [ -z "$tags" ]; then
    report "$f: no 'FROM rust:<tag>' line (the Rust version of this image is not pinned there any more)"
    continue
  fi
  while IFS= read -r tag; do
    [ -n "$tag" ] || continue
    ver=$tag
    case "$tag" in
      '${'*'}')
        name=${tag#'${'}
        name=${name%'}'}
        ver=$(printf '%s\n' "$text" | sed -n -E "s/^[[:space:]]*ARG[[:space:]]+${name}=[\"']?([^\"'[:space:]]*)[\"']?[[:space:]]*\$/\\1/p" | head -n 1)
        if [ -z "$ver" ]; then
          report "$f: FROM rust:\${${name}} but no 'ARG ${name}=<version>' line gives it a value"
          continue
        fi
        ;;
    esac
    if ! [[ $ver =~ ^1\.[0-9]+(\.[0-9]+)?$ ]]; then
      report "$f: the tag '$tag' (value '$ver') is not a Rust version like 1.100 or 1.100.0"
      continue
    fi
    checked=$((checked + 1))
    mm=$(printf '%s\n' "$ver" | cut -d. -f1,2)
    if [ "$mm" != "$want" ]; then
      report "$f: rust:$tag is $mm, but ci/RUST_VERSION is $full (major.minor $want)"
    fi
  done <<<"$tags"
done

if [ "$status" -ne 0 ]; then
  echo "check-rust-version: FAILED (ci/RUST_VERSION is $full; the Dockerfile tags must be $want)" >&2
  exit 1
fi
echo "check-rust-version: OK: $checked rust: tag(s) in 3 Dockerfiles are $want, as ci/RUST_VERSION ($full)"
