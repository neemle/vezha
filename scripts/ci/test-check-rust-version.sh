#!/usr/bin/env bash
# Self-test of scripts/ci/check-rust-version.sh (VEZHA-184, F10/F11): the real tree passes, and each
# PLANTED drift in a copy (a Dockerfile tag, an ARG, a removed FROM, a missing file, a bumped
# ci/RUST_VERSION) makes it fail for the reason it names. Also checks that check-ci-guards.sh runs it.
#
#   test-check-rust-version.sh
#
# The copy lives in a mktemp directory; the tree is never touched. Needs bash, sed, grep, awk.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

failures=0
cases=0
planted=0
rc=0
out=""

check() { # check NAME EXPECTED-RC PATTERN
  local name=$1 want=$2 pattern=${3:-}
  cases=$((cases + 1))
  if [ "$rc" -ne "$want" ]; then
    failures=$((failures + 1))
    echo "FAIL: $name: exit $rc, expected $want"
    printf '%s\n' "$out" | sed 's/^/    | /'
  elif [ -n "$pattern" ] && ! printf '%s\n' "$out" | grep -Eq -- "$pattern"; then
    failures=$((failures + 1))
    echo "FAIL: $name: exit $rc as expected, but the output does not match /$pattern/"
    printf '%s\n' "$out" | sed 's/^/    | /'
  elif [ "$want" -ne 0 ]; then
    planted=$((planted + 1))
    echo "ok (red as planted, exit $rc): $name"
  else
    echo "ok (exit 0): $name"
  fi
}

fresh() {
  rm -rf "$tmp/t"
  mkdir -p "$tmp/t/ci" "$tmp/t/scripts/ci" "$tmp/t/docker"
  cp "$root/ci/RUST_VERSION" "$tmp/t/ci/"
  cp "$root/scripts/ci/rust-version.sh" "$root/scripts/ci/check-rust-version.sh" "$tmp/t/scripts/ci/"
  cp "$root/Dockerfile.production" "$root/Dockerfile.tests" "$tmp/t/"
  cp "$root/docker/Dockerfile.agent-linux" "$tmp/t/docker/"
}
edit() { # edit FILE SED-EXPRESSION in the copy; fails loudly when nothing changed
  local before after
  before=$(cat "$tmp/t/$1")
  sed -i -E "$2" "$tmp/t/$1"
  after=$(cat "$tmp/t/$1")
  if [ "$before" = "$after" ]; then
    echo "FAIL: the test edit '$2' changed nothing in $1 (the Dockerfile format moved?)"
    exit 2
  fi
}
run() {
  rc=0
  out=$(cd "$tmp/t" && bash scripts/ci/check-rust-version.sh 2>&1) || rc=$?
}

fresh; run
check "PASS the real tree (production ARG, agent-linux ARG, tests literal)" 0 'OK: 5 rust: tag\(s\) in 3 Dockerfiles are 1\.100'

fresh; edit Dockerfile.tests 's#rust:1\.100-alpine#rust:1.100.7-alpine#'; run
check "PASS a patch-level tag (rust:1.100.7) still matches major.minor" 0 'OK:'

fresh; sed -i 's/$/\r/' "$tmp/t/Dockerfile.production" "$tmp/t/docker/Dockerfile.agent-linux" "$tmp/t/Dockerfile.tests"; run
check "PASS CRLF Dockerfiles are read the same" 0 'OK:'

fresh; edit Dockerfile.tests 's#rust:1\.100-alpine#rust:1.93-alpine#'; run
check "PLANTED Dockerfile.tests says rust:1.93 (the value the ticket quotes)" 1 'Dockerfile\.tests: rust:1\.93 is 1\.93, but ci/RUST_VERSION is 1\.100\.0'

fresh; edit Dockerfile.production 's#^ARG RUST_VERSION=1\.100#ARG RUST_VERSION=1.101#'; run
check "PLANTED Dockerfile.production ARG RUST_VERSION=1.101 (both FROM lines drift)" 1 'Dockerfile.production: rust:1.101 is 1.101.*FROM rust:[$][{]RUST_VERSION'

fresh; edit docker/Dockerfile.agent-linux 's#^ARG RUST_VERSION=1\.100#ARG RUST_VERSION=1.99.2#'; run
check "PLANTED docker/Dockerfile.agent-linux ARG RUST_VERSION=1.99.2" 1 'Dockerfile\.agent-linux: rust:.*is 1\.99'

fresh; edit docker/Dockerfile.agent-linux '/^ARG RUST_VERSION=/d'; run
check "PLANTED the ARG is deleted, the FROM still uses \${RUST_VERSION}" 1 "no 'ARG RUST_VERSION=<version>' line"

fresh; edit Dockerfile.tests 's#^FROM rust:1\.100-alpine#FROM alpine:3#'; run
check "PLANTED Dockerfile.tests no longer starts FROM rust (the pin vanished silently)" 1 "Dockerfile\\.tests: no recognisable rust FROM line"

# VEZHA-184 QA fix (finding 6): spellings the first version could not see. Each drifted form is planted red, each
# current form must pass (so the parser reads them, instead of skipping them as 'no rust FROM').
fresh; edit Dockerfile.tests 's#^FROM rust:1\.100-alpine#from rust:1.100-alpine#'; run
check "PASS a lowercase 'from rust:1.100-alpine' is read (and counted)" 0 'OK: 5 rust: tag\(s\)'

fresh; edit Dockerfile.tests 's#^FROM rust:1\.100-alpine#from rust:1.93-alpine#'; run
check "PLANTED a lowercase 'from rust:1.93-alpine' (a case-sensitive reader saw no FROM at all)" 1 'rust:1.93 is 1.93, but ci/RUST_VERSION'

fresh; edit Dockerfile.tests 's#^FROM rust:1\.100-alpine#FROM docker.io/library/rust:1.100-alpine#'; run
check "PASS 'FROM docker.io/library/rust:1.100-alpine' is read (and counted)" 0 'OK: 5 rust: tag\(s\)'

fresh; edit Dockerfile.tests 's#^FROM rust:1\.100-alpine#FROM docker.io/library/rust:1.93-alpine#'; run
check "PLANTED 'FROM docker.io/library/rust:1.93-alpine' (the registry prefix hid the image)" 1 'rust:1.93 is 1.93, but ci/RUST_VERSION'

fresh; edit Dockerfile.tests 's#^FROM rust:1\.100-alpine#FROM ghcr.io/mirror/rust:1.93-alpine#'; run
check "PLANTED a mirror 'FROM ghcr.io/mirror/rust:1.93-alpine'" 1 'rust:1.93 is 1.93, but ci/RUST_VERSION'

fresh; edit Dockerfile.tests 's#^FROM rust:1\.100-alpine#FROM --platform=$BUILDPLATFORM rust:1.100-alpine#'; run
check "PASS 'FROM --platform=\$BUILDPLATFORM rust:1.100-alpine' is read (and counted)" 0 'OK: 5 rust: tag\(s\)'

fresh; edit Dockerfile.tests 's#^FROM rust:1\.100-alpine#FROM --platform=$BUILDPLATFORM rust:1.93-alpine#'; run
check "PLANTED 'FROM --platform=\$BUILDPLATFORM rust:1.93-alpine'" 1 'rust:1.93 is 1.93, but ci/RUST_VERSION'

fresh; edit Dockerfile.tests 's#^FROM rust:1\.100-alpine#ARG V=1.100\nFROM rust:$V-alpine#'; run
check "PASS an ARG-based tag 'rust:\$V-alpine' (ARG V=1.100) is expanded and counted" 0 'OK: 5 rust: tag\(s\)'

fresh; edit Dockerfile.tests 's#^FROM rust:1\.100-alpine#ARG V=1.93\nFROM rust:$V-alpine#'; run
check "PLANTED an ARG-based tag 'rust:\$V-alpine' with ARG V=1.93" 1 'rust:1.93 is 1.93.*FROM rust:[$]V-alpine'

fresh; edit Dockerfile.tests 's#^FROM rust:1\.100-alpine#FROM rust:${V:-1.93}-alpine#'; run
check "PLANTED 'rust:\${V:-1.93}-alpine' (the ARG-less default is the version)" 1 'is 1\.93, but ci/RUST_VERSION'

fresh; edit Dockerfile.tests 's#^FROM rust:1\.100-alpine#ARG IMAGE=rust:1.93-alpine\nFROM ${IMAGE} AS test#'; run
check "PLANTED 'FROM \${IMAGE}' with ARG IMAGE=rust:1.93-alpine (the whole reference is an ARG)" 1 'is 1\.93, but ci/RUST_VERSION'

fresh; edit Dockerfile.tests 's#^FROM rust:1\.100-alpine#ARG IMAGE="rust:1.100-alpine"\nFROM ${IMAGE} AS test#'; run
check "PASS 'FROM \${IMAGE}' with a quoted ARG IMAGE=\"rust:1.100-alpine\"" 0 'OK: 5 rust: tag\(s\)'

fresh; edit Dockerfile.tests 's#^FROM rust:1\.100-alpine#FROM ${IMAGE} AS test#'; run
check "PLANTED 'FROM \${IMAGE}' with no ARG at all: no recognisable rust FROM (fails closed)" 1 'Dockerfile\.tests: no recognisable rust FROM line'

fresh; edit Dockerfile.tests 's#^FROM rust:1\.100-alpine#FROM rust:${V}-alpine#'; run
check "PLANTED 'rust:\${V}-alpine' with no ARG V" 1 "no 'ARG V=<version>' line"

fresh; edit Dockerfile.tests 's#^FROM rust:1\.100-alpine#FROM rust AS test#'; run
check "PLANTED an untagged 'FROM rust AS test' (latest is not a pin)" 1 'FROM rust has no tag'

fresh; edit Dockerfile.tests 's#^FROM rust:1\.100-alpine#FROM rust@sha256:0000000000000000000000000000000000000000000000000000000000000000#'; run
check "PLANTED a digest-only 'FROM rust@sha256:...' (no version to compare)" 1 'has no tag'

fresh; edit Dockerfile.tests 's#^FROM rust:1\.100-alpine#FROM rust:1.100@sha256:0000000000000000000000000000000000000000000000000000000000000000#'; run
check "PASS 'FROM rust:1.100@sha256:...' (tag plus digest) is compared by its tag" 0 'OK: 5 rust: tag\(s\)'

fresh; edit Dockerfile.tests 's#^FROM rust:1\.100-alpine#FROM alpine:3 AS test#'; edit Dockerfile.production 's#^FROM rust:\$\{RUST_VERSION\}-alpine AS chef#from chef-base AS chef#'; run
check "PLANTED Dockerfile.tests loses its rust FROM although Dockerfile.production still has one (per file)" 1 "Dockerfile\\.tests: no recognisable rust FROM line"

fresh; rm "$tmp/t/docker/Dockerfile.agent-linux"; run
check "PLANTED docker/Dockerfile.agent-linux is missing" 1 'Dockerfile\.agent-linux is missing'

fresh; echo 1.101.0 >"$tmp/t/ci/RUST_VERSION"; run
check "PLANTED ci/RUST_VERSION bumped to 1.101.0 and the Dockerfiles not" 1 'is 1\.100, but ci/RUST_VERSION is 1\.101\.0'

fresh; edit Dockerfile.tests 's#rust:1\.100-alpine#rust:latest-alpine#'; run
check "PLANTED a floating tag (rust:latest) is not a version" 1 "is not a Rust version"

# check-ci-guards.sh runs it: the real tree passes, and a copy of the tree without the script fails
cp_tree() {
  rm -rf "$tmp/g"
  mkdir -p "$tmp/g/ci" "$tmp/g/scripts/ci" "$tmp/g/docker" "$tmp/g/.github" "$tmp/g/rust-backend/crates/vezha-backend/tests" "$tmp/g/agent/tests"
  cp "$root/ci/RUST_VERSION" "$tmp/g/ci/"
  cp "$root/scripts/ci/"*.sh "$tmp/g/scripts/ci/"
  cp -R "$root/.github/." "$tmp/g/.github/"
  cp "$root/Dockerfile.production" "$root/Dockerfile.tests" "$tmp/g/"
  cp "$root/docker/Dockerfile.agent-linux" "$tmp/g/docker/"
  cp "$root/rust-backend/clippy.toml" "$tmp/g/rust-backend/"
  cp "$root/rust-backend/crates/vezha-backend/Cargo.toml" "$tmp/g/rust-backend/crates/vezha-backend/"
  cp "$root/rust-backend/crates/vezha-backend/tests/clippy_threshold_canary.rs" "$tmp/g/rust-backend/crates/vezha-backend/tests/"
  cp "$root/agent/clippy.toml" "$root/agent/Cargo.toml" "$tmp/g/agent/"
  cp "$root/agent/tests/clippy_threshold_canary.rs" "$tmp/g/agent/tests/"
}
guards() {
  rc=0
  out=$(cd "$tmp/g" && bash scripts/ci/check-ci-guards.sh 2>&1) || rc=$?
}
cp_tree; guards
check "PASS check-ci-guards.sh on a copy of the tree runs check-rust-version.sh" 0 'check-rust-version: OK'

cp_tree; sed -i -E 's#rust:1\.100-alpine#rust:1.93-alpine#' "$tmp/g/Dockerfile.tests"; guards
check "PLANTED check-ci-guards.sh fails when Dockerfile.tests drifts" 1 'check-rust-version.sh failed'

cp_tree; rm "$tmp/g/scripts/ci/check-rust-version.sh"; guards
check "PLANTED check-ci-guards.sh fails when check-rust-version.sh is deleted" 1 'check-rust-version.sh is missing'

echo
echo "test-check-rust-version: $cases cases, $planted planted failures went red as expected, $failures unexpected"
if [ "$failures" -ne 0 ]; then
  echo "test-check-rust-version: FAILED" >&2
  exit 1
fi
echo "test-check-rust-version: OK"
