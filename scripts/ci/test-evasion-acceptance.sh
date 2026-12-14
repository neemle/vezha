#!/usr/bin/env bash
# The acceptance suite of the evasion campaigns (VEZHA-29 S-RAW-0c): by hand, in a worker (it compiles two generated crates).
#
#   test-evasion-acceptance.sh [WORKDIR]       WORKDIR must not exist (default: a mktemp directory; nothing is deleted)
#
# 1. tools/arch-check/qa/evasion.py and evasion2.py plant 456 shapes of raw SQL (279 + 177 ids) in throw-away trees and print which rule of
#    the text scan flagged each (the arch-check binary is built --release first, or ARCH_CHECK_BIN is used);
# 2. tools/arch-check/qa/evasion_compiler.py compiles every shape module ALONE against diesel / diesel-async / tokio-postgres under the
#    guard of check-sql-lint.sh (CLIPPY_CONF_DIR=ci/sql-lint, --force-warn of the disallowed-* lints and unsafe_code);
# 3. tools/arch-check/qa/acceptance.py requires every shape to be flagged by the COMPILER guard, flagged by the SCAN, real test code, a
#    negative control, or named under a documented limit. A shape with none of them is a HOLE and the script exits 1.
#
# Needs python3, cargo, clippy-driver and a warm registry (or network). CARGO_TARGET_DIR is honoured (default: inside WORKDIR).
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
work=${1:-$(mktemp -d)/evasion}
[ ! -e "$work" ] || { echo "test-evasion-acceptance: $work exists: give a NEW directory (nothing is deleted)" >&2; exit 2; }
mkdir -p "$work"
target=${CARGO_TARGET_DIR:-$work/target}
qa="$root/tools/arch-check/qa"

bin=${ARCH_CHECK_BIN:-}
if [ -z "$bin" ]; then
  (cd "$root/tools/arch-check" && CARGO_TARGET_DIR=$work/ac-target cargo build --locked --release >"$work/build.log" 2>&1) || { tail -n 20 "$work/build.log" >&2; exit 2; }
  bin=$work/ac-target/release/arch-check
fi
python3 -I "$qa/evasion.py" "$bin" "$work/tree1" >"$work/scan1.txt"
python3 -I "$qa/evasion2.py" "$bin" "$work/tree2" >"$work/scan2.txt"
python3 -I "$qa/evasion_compiler.py" "$work/tree1" "$work/comp1" "$root" "$target" >"$work/comp1.txt"
python3 -I "$qa/evasion_compiler.py" "$work/tree2" "$work/comp2" "$root" "$target" >"$work/comp2.txt"
python3 -I "$qa/acceptance.py" "$work/scan1.txt" "$work/scan2.txt" "$work/comp1.txt" "$work/comp2.txt"
