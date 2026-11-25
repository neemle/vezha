#!/usr/bin/env bash
# cargo audit gate against committed, owner-accepted baselines (VEZHA-50).
#
#   audit-gate.sh [--refresh] backend|agent|all     (default: all)
#
# Runs `cargo audit --json` in rust-backend/ and agent/ and reduces the result to
# '<RUSTSEC id> <crate>' pairs: vulnerabilities and, since a new unmaintained / unsound / yanked
# dependency is also worth a look, warnings (yanked crates have no id and show as YANKED).
# Fails on a pair that is not in ci/baselines/audit-<target>.txt; a pair that is gone (fixed) is
# tolerated and reported. The baseline files keep the WAIVER RECORD of each accepted advisory
# (rulebook 5.3.3: Waiver, Scope, Rationale, Risk, Controls, Expires, Approval, Record, Follow-up) as comment
# lines. A reported pair whose record is incomplete (a --refresh TODO included), whose Expires date
# is today or past or more than 180 days away (UTC), whose Approval is a placeholder or names no source,
# or whose Record is not a tracker comment id FAILS (the checks are in scripts/ci/baseline.py, with no
# date override here; scripts/ci/test-audit-gate.sh and test-audit-gate-qa.sh are the self-tests; the
# `Scope-targets` claim of each waiver is checked by scripts/ci/check-waiver-scope.sh). --refresh keeps
# the comment of every retained pair and adds a TODO for new ones.
#
# Before cargo audit, the lockfiles are checked against ci/baselines/banned-crates.txt (chrono):
# a banned crate fails the gate whether or not an advisory is open for it.
#
# cargo audit needs the RustSec advisory database (fetched from GitHub on every run): without
# network the gate FAILS rather than passing blind. cargo-audit is installed pinned if missing.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

CARGO_AUDIT_VERSION=0.23.0

refresh=0
if [ "${1:-}" = "--refresh" ]; then
  refresh=1
  shift
fi
target=${1:-all}
root=$(cd "$(dirname "$0")/../.." && pwd)
tool="$root/scripts/ci/baseline.py"

case "$target" in
  backend | agent) targets=("$target") ;;
  all) targets=(backend agent) ;;
  *) echo "usage: $0 [--refresh] backend|agent|all" >&2; exit 2 ;;
esac

# Banned crates (ci/baselines/banned-crates.txt): a lockfile that lists one fails the gate, with
# or without an open advisory (VEZHA-52 phase 3: chrono must not come back). It reads the
# lockfile only, so it also works without network; cargo audit still runs after it.
status=0
for t in "${targets[@]}"; do
  if [ "$t" = backend ]; then dir="$root/rust-backend"; else dir="$root/agent"; fi
  if ! python3 -I "$tool" check-banned "$root/ci/baselines/banned-crates.txt" "$dir/Cargo.lock" "audit-gate: ${t} banned crates"; then
    status=1
  fi
done

if ! cargo audit --version >/dev/null 2>&1; then
  echo "audit-gate: installing cargo-audit ${CARGO_AUDIT_VERSION}"
  cargo install cargo-audit --locked --version "=${CARGO_AUDIT_VERSION}"
fi
cargo audit --version

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

for t in "${targets[@]}"; do
  if [ "$t" = backend ]; then dir="$root/rust-backend"; else dir="$root/agent"; fi
  baseline="$root/ci/baselines/audit-${t}.txt"
  echo "audit-gate: ${t}: cargo audit"
  # cargo audit exits 1 when it finds vulnerabilities; that is the normal case with a baseline.
  # Anything that is not a parseable report (no network, broken lockfile) is a failure.
  rc=0
  (cd "$dir" && cargo audit --json >"$work/${t}.json" 2>"$work/${t}.err") || rc=$?
  if ! python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1], encoding="utf-8-sig")); sys.exit(0 if "vulnerabilities" in d else 1)' "$work/${t}.json" 2>/dev/null; then
    tail -n 30 "$work/${t}.err" >&2
    echo "audit-gate: ${t} FAIL: cargo audit (exit ${rc}) produced no report (no network / advisory db / lockfile?)." >&2
    status=1
    continue
  fi
  python3 -I "$tool" audit-summary <"$work/${t}.json" >"$work/${t}.tsv"
  hint="scripts/ci/audit-gate.sh --refresh ${t}"
  if [ "$refresh" -eq 1 ]; then
    python3 -I "$tool" refresh-audit "$baseline" "$work/${t}.tsv" \
      "# cargo audit baseline of ${t} (VEZHA-50): advisories accepted under a waiver (rulebook 5.3.3). One '<RUSTSEC id> <crate>'
# per entry, the waiver record (Waiver, Scope, Scope-targets, Rationale, Risk, Controls, Expires, Approval, Record, Follow-up)
# in the comment lines above it. CI fails on any pair that is NOT listed here, on an incomplete record, on an Expires date
# that is reached or more than 180 days away, on a placeholder Approval and on a Record that is not a comment id;
# an entry that is no longer reported can (and should) be deleted. Refresh: scripts/ci/audit-gate.sh --refresh ${t}"
  elif ! python3 -I "$tool" compare-audit "$baseline" "$work/${t}.tsv" "audit-gate: ${t}" "$hint"; then
    status=1
  fi
done
exit "$status"
