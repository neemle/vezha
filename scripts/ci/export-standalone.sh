#!/usr/bin/env bash
# The public export builds and tests STANDALONE (VEZHA-59, M0 / M3): the allow-list export of HEAD is
# written into a throwaway directory OUTSIDE this repository and built and tested there, with nothing of
# the private tree in reach. The export can therefore not rot: a file the build needs that the allow-list
# or the overlay forgot, a path that points into rust-backend/, a backend floor in a baseline, or a build
# that needs a system protoc turns this script red.
#
#   export-standalone.sh [options]
#
#   --rev REV           revision to export (default HEAD; only COMMITTED files are exported)
#   --keep DIR          export into DIR (must not exist or be empty) and leave it there; default: a temp directory
#                       that is removed at the end
#   --check-only        the export and the structural checks only (no cargo): seconds, no toolchain needed
#   --allowlist FILE    allow-list handed to export.sh (the self-test plants broken ones)
#   --overlay FILE      overlay map handed to export.sh
#   --private-floor FILE  the private floor file the exported agent lines are compared with
#                       (default ci/baselines/test-floor.txt of this repository)
#
# What it does, in this order (the first failure stops it, exit 1; usage and setup errors exit 2):
#   1. export.sh --no-identities --allow-unfilled-denylist TREE   (export + overlay + the secret/identity scan + the
#      workflow validator; the owner WARN findings do not fail, FAIL findings do)
#   2. structure of the tree: no .git, agent/Cargo.lock + agent/build.rs + every .proto build.rs names are there,
#      ci/baselines/test-floor.txt carries ONLY `agent N` and `agent-windows-rdp N` lines and they equal the
#      private ones (a drift of the two copies fails), the toolchain on PATH is the one of ci/RUST_VERSION
#   3. the self-tests of the exported tooling that run without a network (verify-action-pins, licences, workflows)
#   4. in TREE only: `cargo build --locked` and scripts/ci/agent-tests.sh (the agent tests with their floor).
#      PROTOC is unset and a `protoc` that fails is put first on PATH: the build has to bring its own protoc.
# CARGO_TARGET_DIR is honoured; default agent/target of this repository (cached by CI), which holds no source.
# Needs bash, git, tar, awk, python3, cargo (not with --check-only). No network except the cargo registry.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
rev=HEAD
keep=""
check_only=0
allowlist=""
overlay=""
private_floor="$root/ci/baselines/test-floor.txt"

die() { echo "export-standalone: $*" >&2; exit 2; }
fail() { echo "export-standalone: FAIL: $*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --rev) shift; [ $# -gt 0 ] || die "--rev needs a revision"; rev=$1 ;;
    --keep) shift; [ $# -gt 0 ] || die "--keep needs a directory"; keep=$1 ;;
    --check-only) check_only=1 ;;
    --allowlist) shift; [ $# -gt 0 ] || die "--allowlist needs a file"; allowlist=$1 ;;
    --overlay) shift; [ $# -gt 0 ] || die "--overlay needs a file"; overlay=$1 ;;
    --private-floor) shift; [ $# -gt 0 ] || die "--private-floor needs a file"; private_floor=$1 ;;
    -h | --help) sed -n '2,/^# Needs bash/p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2 ;;
    *) die "unknown argument: $1" ;;
  esac
  shift
done
[ -f "$private_floor" ] || die "no private floor file: $private_floor"

work=$(mktemp -d)
cleanup() { rm -rf "$work"; }
trap cleanup EXIT
if [ -n "$keep" ]; then tree=$keep; else tree="$work/export"; fi
case "$(cd "$(dirname "$tree")" 2>/dev/null && pwd)/$(basename "$tree")" in
  "$root" | "$root"/*) die "the export directory must be outside the repository ($root)" ;;
esac

# ---- 1. export ---------------------------------------------------------------------------------------
started=$SECONDS
args=(--rev "$rev" --no-identities --allow-unfilled-denylist)
[ -z "$allowlist" ] || args+=(--allowlist "$allowlist")
[ -z "$overlay" ] || args+=(--overlay "$overlay")
echo "export-standalone: [1] export of ${rev} into ${tree}"
if ! bash "$root/scripts/public-export/export.sh" "${args[@]}" "$tree"; then
  fail "export.sh failed (a FAIL finding of the scan or the workflow validator, or a setup error: see above)"
fi
files=$(find "$tree" -type f | wc -l | tr -d ' ')
echo "export-standalone: exported ${files} files in $((SECONDS - started)) s"

# ---- 2. structure -------------------------------------------------------------------------------------
echo "export-standalone: [2] structure of the exported tree"
[ ! -e "$tree/.git" ] || fail "the export carries a .git"
for f in agent/Cargo.toml agent/Cargo.lock agent/build.rs ci/RUST_VERSION scripts/ci/agent-tests.sh ci/baselines/test-floor.txt; do
  [ -f "$tree/$f" ] || fail "the export has no $f (the allow-list or the overlay does not carry it)"
done
# every .proto the agent build script names must be in the tree (the path is relative to agent/)
protos=$(grep -o '"\.\./proto/[^"]*\.proto"' "$tree/agent/build.rs" | tr -d '"' || true)
[ -n "$protos" ] || fail "agent/build.rs names no ../proto/*.proto file (this check reads it)"
for p in $protos; do
  [ -f "$tree/agent/$p" ] || fail "agent/build.rs names $p, which is not in the export (allow-list: proto/**)"
done

# the exported floor file: agent lines only, the same numbers as the private file
floor_of() { awk -v tier="$2" '$1 == tier { n++; v = $2 } END { if (n == 1 && v ~ /^[0-9]+$/) { print v; exit 0 } exit 1 }' "$1"; }
leak=$(awk '!/^[[:space:]]*(#.*)?$/ && $1 != "agent" && $1 != "agent-windows-rdp" { print $1 }' "$tree/ci/baselines/test-floor.txt" | sort -u | tr '\n' ' ')
[ -z "$leak" ] || fail "the exported ci/baselines/test-floor.txt carries lines of other tiers (${leak}): the backend floors must not leave the private repository (overlay: ci/public-export/repo-files/test-floor.txt)"
for tier in agent agent-windows-rdp; do
  pub=$(floor_of "$tree/ci/baselines/test-floor.txt" "$tier") || fail "the exported floor file has no single '${tier} <number>' line"
  priv=$(floor_of "$private_floor" "$tier") || fail "the private floor file has no single '${tier} <number>' line"
  [ "$pub" = "$priv" ] || fail "floor drift: '${tier}' is ${pub} in ci/public-export/repo-files/test-floor.txt (exported) but ${priv} in ci/baselines/test-floor.txt: set both in the same commit"
done
if [ "$check_only" = 1 ]; then
  echo "export-standalone: OK (--check-only): ${files} files, structure and floors in step"
  exit 0
fi

# ---- 3. the tree's own self-tests (no network) ---------------------------------------------------------
echo "export-standalone: [3] self-tests of the exported tooling"
want=$(tr -d '[:space:]' <"$tree/ci/RUST_VERSION")
have=$(rustc --version | awk '{ print $2 }')
[ "$have" = "$want" ] || fail "rustc is ${have}, the export pins ${want} (ci/RUST_VERSION): install the pinned toolchain first"
(cd "$tree" && bash scripts/ci/check-toolchain-pin.sh) || fail "check-toolchain-pin.sh failed inside the export"
for t in scripts/ci/test-verify-action-pins.sh scripts/public-export/test-licences.sh scripts/public-export/test-public-workflows.sh; do
  [ -f "$tree/$t" ] || fail "the export has no $t"
  (cd "$tree" && bash "$t") >"$work/self-test.log" 2>&1 || { tail -20 "$work/self-test.log" >&2; fail "$t failed inside the export"; }
  echo "export-standalone:     ok  $t"
done

# ---- 4. build and test, in the tree only --------------------------------------------------------------
echo "export-standalone: [4] cargo build --locked and the agent tests, in the export only (no protoc, nothing of the private tree)"
mkdir -p "$work/noprotoc"
printf '#!/bin/sh\necho "export-standalone: a system protoc was used: agent/build.rs must bring its own (protoc-bin-vendored)" >&2\nexit 99\n' >"$work/noprotoc/protoc"
chmod +x "$work/noprotoc/protoc"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$root/agent/target}"
unset PROTOC
build_started=$SECONDS
(cd "$tree/agent" && PATH="$work/noprotoc:$PATH" timeout --kill-after=15 1500 cargo build --locked) || fail "cargo build --locked failed in the export"
echo "export-standalone: build ok in $((SECONDS - build_started)) s"
test_started=$SECONDS
if ! (cd "$tree" && PATH="$work/noprotoc:$PATH" bash scripts/ci/agent-tests.sh) >"$work/agent-tests.log" 2>&1; then
  tail -40 "$work/agent-tests.log" >&2
  fail "the agent tests of the export are not green (the tail of the run is above)"
fi
grep -q '^agent-tests: OK: ' "$work/agent-tests.log" || fail "agent-tests.sh exited 0 without its OK line"
echo "export-standalone: $(grep '^agent-tests: OK: ' "$work/agent-tests.log") in $((SECONDS - test_started)) s"
echo "export-standalone: OK: ${files} files; built and tested standalone."
