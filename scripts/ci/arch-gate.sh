#!/usr/bin/env bash
# architecture gate against a committed baseline (VEZHA-39, slice A1).
#
#   arch-gate.sh [--refresh]
#
# Builds tools/arch-check (its own Cargo.lock, `--locked`, no network needed once the crates are cached) and runs
# it on the repository with the committed layer map ci/arch/architecture.toml. The findings are reduced to
# '<count> <rule> <file>' (line numbers dropped, the grammar of ci/baselines/clippy-backend.txt) and compared
# with ci/arch/baseline.txt.
#
# Mode (ARCH_GATE_MODE): report (the default, slice A1: prints everything, exits 0), ratchet (fails on a NEW
# (rule, file) group or a larger count; armed by slice A2), strict (fails on any finding; slice A4).
# Raw SQL in test code is counted and printed but never part of the baseline (informational rules).
#
# --refresh rewrites ci/arch/baseline.txt from the current tree: review the diff and commit it.
# CARGO_TARGET_DIR is honoured (the binary is looked up there).
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

refresh=0
if [ "${1:-}" = "--refresh" ]; then
  refresh=1
  shift
fi
[ "$#" -eq 0 ] || { echo "usage: $0 [--refresh]" >&2; exit 2; }

mode=${ARCH_GATE_MODE:-report}
case "$mode" in
  report | ratchet | strict) ;;
  *) echo "arch-gate: ARCH_GATE_MODE must be report, ratchet or strict (got '$mode')" >&2; exit 2 ;;
esac

root=$(cd "$(dirname "$0")/../.." && pwd)
tool_dir="$root/tools/arch-check"
config="$root/ci/arch/architecture.toml"
baseline="$root/ci/arch/baseline.txt"
baseline_py="$root/scripts/ci/baseline.py"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cd "$tool_dir"
echo "arch-gate: cargo build --locked --release (tools/arch-check)"
started=$SECONDS
if ! cargo build --locked --release >"$work/build.log" 2>&1; then
  tail -n 40 "$work/build.log" >&2
  echo "arch-gate FAIL: tools/arch-check does not build (--locked: is its Cargo.lock current?)." >&2
  exit 1
fi
echo "arch-gate: built in $((SECONDS - started)) s"
bin="${CARGO_TARGET_DIR:-$tool_dir/target}/release/arch-check"
[ -x "$bin" ] || { echo "arch-gate FAIL: $bin was not produced" >&2; exit 1; }

args=(--root "$root" --config "$config" --emit "$work/current.txt")
if [ "$refresh" -eq 1 ]; then
  "$bin" "${args[@]}" --mode report >"$work/report.txt"
  tail -n 3 "$work/report.txt"
  python3 -I "$baseline_py" refresh-counted "$baseline" "$work/current.txt" \
    "# architecture baseline (VEZHA-39): '<count> <rule> <file>' = findings of tools/arch-check against ci/arch/architecture.toml.
# file-size counts the lines of the file; raw SQL in test code is informational and not listed.
# Refresh: scripts/ci/arch-gate.sh --refresh (see ci/README.md). Regenerated after a rebase, never hand-merged."
  exit 0
fi

if [ -f "$baseline" ]; then
  args+=(--baseline "$baseline")
elif [ "$mode" != "report" ]; then
  echo "arch-gate FAIL: $baseline is missing; create it with: scripts/ci/arch-gate.sh --refresh" >&2
  exit 1
fi
echo "arch-gate: mode=$mode"
"$bin" "${args[@]}" --mode "$mode"
