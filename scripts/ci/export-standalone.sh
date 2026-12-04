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
#   --manifest FILE     golden list of the exported files (default ci/public-export/expected-files.txt)
#   --update-manifest   regenerate the golden list from the export of --rev and stop (no checks, no cargo):
#                         bash scripts/ci/export-standalone.sh --update-manifest
#                       review the diff: every added or removed line is a file that starts or stops being PUBLISHED
#
# What it does, in this order (the first failure stops it, exit 1; usage and setup errors exit 2):
#   1. export.sh --no-identities --allow-unfilled-denylist TREE   (export + overlay + the secret/identity scan + the
#      workflow validator; the owner WARN findings do not fail, FAIL findings do)
#   2. structure of the tree: no .git, agent/Cargo.lock + agent/build.rs + every .proto build.rs names are there,
#      ci/baselines/test-floor.txt carries ONLY `agent N` and `agent-windows-<set> N` lines (VEZHA-26 R1: one per set of
#      ci/windows-test-sets.txt) and they equal the private ones, a line only one copy has included (a drift of the two copies
#      fails), and (VEZHA-59 QA Q2/Q4) the exported FILE LIST equals the golden
#      list ci/public-export/expected-files.txt: a file the allow-list or the overlay starts to publish, and a file that
#      disappears (also one that neither the build nor a test reads: clippy.toml, deny.toml, the Dockerfiles ...), turns
#      this red until the golden list is edited in the same commit: that edit is the review point of the publication.
#      Step 3 also checks the toolchain on PATH against ci/RUST_VERSION.
#   3. the self-tests of the exported tooling that run without a network (verify-action-pins, licences, workflows)
#   4. in TREE only: `cargo build --locked` and scripts/ci/agent-tests.sh (the agent tests with their floor).
#      PROTOC is unset and a `protoc` that fails is put first on PATH: the build has to bring its own protoc.
#      Then (QA Q4) fmt-gate.sh agent and clippy-gate.sh agent of the export: the gates the public workflow runs.
# TARGET DIRECTORY (VEZHA-59 QA Q1): step 4 builds into a FRESH per-run directory (mktemp -d, removed by the exit
# trap) and ignores a CARGO_TARGET_DIR of the caller. The export is made by `git archive`, so every exported file carries
# the COMMIT time as mtime, and cargo's freshness check compares mtimes: a target directory that outlives the run can
# make the next run reuse a stale build script or crate (false green, or a false red) whatever the exported tree says.
# The cargo registry may be shared (CARGO_HOME, cached by CI); compiled artefacts of the exported workspace never are.
# Consequence: every run compiles the agent and all its dependencies cold (10-15 minutes on a hosted 2-4 vCPU runner);
# the CI job allows 40 minutes. Measured numbers are in rust-backend/TESTING.md ("QA-fix batch").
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
manifest="$root/ci/public-export/expected-files.txt"
update_manifest=0

die() { echo "export-standalone: $*" >&2; exit 2; }
fail() { echo "export-standalone: FAIL: $*" >&2; exit 1; }
# show_log FILE EXIT-CODE : what a failed step printed, for a reader who has only the CI page. A hosted run once failed in
# test-public-workflows.sh with nothing but `ok` lines in the last 20 lines of its log (the script died silently under set -e),
# so the cause was invisible: a short log is printed whole, a long one as every line that says FAIL / not ok / bad / error /
# fatal plus its last 120 lines, and always the exit code and the line count. It only prints: the caller still fails closed.
show_log() {
  local f=$1 rc=$2 n
  n=$(wc -l <"$f" | tr -d '[:space:]')
  {
    echo "export-standalone: ---- log of the failed step (exit code ${rc}, ${n} lines) ----"
    if [ "$n" -le 300 ]; then
      cat "$f"
    else
      echo "export-standalone: ---- lines that say FAIL / not ok / bad / error / fatal ----"
      grep -nE 'FAIL|not ok|bad|error|fatal' "$f" || echo "(none)"
      echo "export-standalone: ---- the last 120 lines ----"
      tail -n 120 "$f"
    fi
    echo "export-standalone: ---- end of the log ----"
  } >&2
}

while [ $# -gt 0 ]; do
  case "$1" in
    --rev) shift; [ $# -gt 0 ] || die "--rev needs a revision"; rev=$1 ;;
    --keep) shift; [ $# -gt 0 ] || die "--keep needs a directory"; keep=$1 ;;
    --check-only) check_only=1 ;;
    --allowlist) shift; [ $# -gt 0 ] || die "--allowlist needs a file"; allowlist=$1 ;;
    --overlay) shift; [ $# -gt 0 ] || die "--overlay needs a file"; overlay=$1 ;;
    --private-floor) shift; [ $# -gt 0 ] || die "--private-floor needs a file"; private_floor=$1 ;;
    --manifest) shift; [ $# -gt 0 ] || die "--manifest needs a file"; manifest=$1 ;;
    --update-manifest) update_manifest=1 ;;
    -h | --help) sed -n '2,/^# Needs bash/p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2 ;;
    *) die "unknown argument: $1" ;;
  esac
  shift
done
[ -f "$private_floor" ] || die "no private floor file: $private_floor"

work=$(mktemp -d)
target_dir=$(mktemp -d)
cleanup() { rm -rf "$work" "$target_dir"; }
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
exported_list() { (cd "$tree" && find . -type f | sed 's#^\./##' | LC_ALL=C sort); }

if [ "$update_manifest" = 1 ]; then
  {
    cat <<'HDR'
# Golden list of the files the public export publishes (VEZHA-59 QA Q2/Q4): one path per line, sorted (LC_ALL=C).
# scripts/ci/export-standalone.sh compares the file list of the export (allow-list + overlay) with this file in step 2
# and fails on ANY difference. A file that starts to be published, or stops being published, therefore needs an edit of
# THIS file in the same commit: that edit is the review point of what leaves the private repository.
#
# CODEOWNERS-style: changes to this file need the review of the repository owner (the publication decision).
# Regenerate (never edit by hand, never to make a red check green without reading the diff):
#   bash scripts/ci/export-standalone.sh --update-manifest
HDR
    exported_list
  } >"$manifest"
  echo "export-standalone: wrote ${files} paths to ${manifest}"
  exit 0
fi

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
leak=$(awk '!/^[[:space:]]*(#.*)?$/ && $1 != "agent" && $1 !~ /^agent-windows-[a-z0-9]+(-[a-z0-9]+)*$/ { print $1 }' "$tree/ci/baselines/test-floor.txt" | sort -u | tr '\n' ' ')
[ -z "$leak" ] || fail "the exported ci/baselines/test-floor.txt carries lines of other tiers (${leak}): the backend floors must not leave the private repository (overlay: ci/public-export/repo-files/test-floor.txt)"
# the tiers to compare: `agent` and every `agent-windows-<set>` line of EITHER copy (a set that only one copy has is a drift too)
tiers="agent $(awk '$1 ~ /^agent-windows-/ { print $1 }' "$tree/ci/baselines/test-floor.txt" "$private_floor" | sort -u | tr '\n' ' ')"
for tier in $tiers; do
  pub=$(floor_of "$tree/ci/baselines/test-floor.txt" "$tier") || fail "the exported floor file has no single '${tier} <number>' line"
  priv=$(floor_of "$private_floor" "$tier") || fail "the private floor file has no single '${tier} <number>' line"
  [ "$pub" = "$priv" ] || fail "floor drift: '${tier}' is ${pub} in ci/public-export/repo-files/test-floor.txt (exported) but ${priv} in ci/baselines/test-floor.txt: set both in the same commit"
done
# the exported file list equals the golden list (what the allow-list and the overlay publish is reviewed, not assumed)
[ -f "$manifest" ] || fail "no golden file list: $manifest (generate it with: bash scripts/ci/export-standalone.sh --update-manifest)"
exported_list >"$work/files.actual"
grep -vE '^[[:space:]]*(#.*)?$' "$manifest" | LC_ALL=C sort >"$work/files.expected" || true
if ! cmp -s "$work/files.expected" "$work/files.actual"; then
  echo "export-standalone: the exported file list differs from the golden list ${manifest}:" >&2
  LC_ALL=C comm -13 "$work/files.expected" "$work/files.actual" | sed 's/^/  + published, not in the golden list: /' >&2
  LC_ALL=C comm -23 "$work/files.expected" "$work/files.actual" | sed 's/^/  - in the golden list, not exported: /' >&2
  fail "the export publishes another file set than the reviewed one: if the change is intended, run 'bash scripts/ci/export-standalone.sh --update-manifest' and commit the golden list with it"
fi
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
  st_rc=0
  (cd "$tree" && bash "$t") >"$work/self-test.log" 2>&1 || st_rc=$?
  if [ "$st_rc" != 0 ]; then show_log "$work/self-test.log" "$st_rc"; fail "$t failed inside the export"; fi   # (the exit code and the log are printed by show_log just above; check-ci-guards.sh item 12 pins this text)
  echo "export-standalone:     ok  $t"
done

# ---- 4. build and test, in the tree only --------------------------------------------------------------
echo "export-standalone: [4] cargo build --locked and the agent tests, in the export only (no protoc, nothing of the private tree)"
mkdir -p "$work/noprotoc"
printf '#!/bin/sh\necho "export-standalone: a system protoc was used: agent/build.rs must bring its own (protoc-bin-vendored)" >&2\nexit 99\n' >"$work/noprotoc/protoc"
chmod +x "$work/noprotoc/protoc"
# a fresh per-run target directory, never the caller's (a stale artefact would decide the verdict, see the header)
export CARGO_TARGET_DIR="$target_dir"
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

# the lint gates the PUBLIC workflow runs, in the export (VEZHA-59 QA Q4): they read agent/clippy.toml, the baselines,
# clippy-gate.sh, fmt-gate.sh, baseline.py and baseline_guard.py, files that neither the build nor the tests touch.
# Measured: about 1 minute on a 24-core host, cold, in the same fresh target directory (the build above is shared).
lint_started=$SECONDS
(cd "$tree" && PATH="$work/noprotoc:$PATH" bash scripts/ci/fmt-gate.sh agent) >"$work/fmt-gate.log" 2>&1 || { tail -20 "$work/fmt-gate.log" >&2; fail "fmt-gate.sh agent failed in the export (the tail is above)"; }
(cd "$tree" && PATH="$work/noprotoc:$PATH" timeout --kill-after=15 1200 bash scripts/ci/clippy-gate.sh agent) >"$work/clippy-gate.log" 2>&1 || { tail -20 "$work/clippy-gate.log" >&2; fail "clippy-gate.sh agent failed in the export (the tail is above)"; }
echo "export-standalone: fmt-gate and clippy-gate of the export ok in $((SECONDS - lint_started)) s"
echo "export-standalone: OK: ${files} files; built and tested standalone."
