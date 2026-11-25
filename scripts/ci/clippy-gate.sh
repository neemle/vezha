#!/usr/bin/env bash
# clippy gate against a committed baseline (VEZHA-50).
#
#   clippy-gate.sh [--refresh] backend|agent
#
# Runs `cargo clippy --all-targets --locked` (backend: --workspace) and reduces the result to
# '<count> <lint> <file>' (unique warning locations, line numbers dropped so unrelated edits do
# not churn the baseline). Fails when a (lint, file) group is new or has MORE warnings than
# ci/baselines/clippy-<target>.txt; fewer is tolerated and reported. A compile error fails
# (cargo exits non-zero). The baseline is only valid for the toolchain in ci/RUST_VERSION.
#
# --refresh rewrites the baseline from the current tree: review the diff and commit it.
#
# Linux only: code under cfg(windows) / cfg(target_os = "macos") of the agent is not linted.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

refresh=0
if [ "${1:-}" = "--refresh" ]; then
  refresh=1
  shift
fi
target=${1:-}
root=$(cd "$(dirname "$0")/../.." && pwd)
tool="$root/scripts/ci/baseline.py"

case "$target" in
  backend)
    dir="$root/rust-backend"
    cargo_args=(--workspace --all-targets --locked)
    ;;
  agent)
    dir="$root/agent"
    cargo_args=(--all-targets --locked)
    if ! command -v protoc >/dev/null 2>&1 && [ -z "${PROTOC:-}" ]; then
      echo "clippy-gate: agent needs protoc (apt-get install protobuf-compiler); build.rs runs tonic-prost-build." >&2
      exit 1
    fi
    ;;
  *)
    echo "usage: $0 [--refresh] backend|agent" >&2
    exit 2
    ;;
esac

baseline="$root/ci/baselines/clippy-${target}.txt"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cd "$dir"
echo "clippy-gate: ${target}: cargo clippy ${cargo_args[*]}"
started=$SECONDS
if ! cargo clippy "${cargo_args[@]}" --message-format=json >"$work/clippy.json" 2>"$work/clippy.err"; then
  tail -n 60 "$work/clippy.err" >&2
  echo "clippy-gate: ${target} FAIL: cargo clippy exited non-zero (compile error?)." >&2
  exit 1
fi
echo "clippy-gate: ${target}: clippy finished in $((SECONDS - started)) s"
python3 -I "$tool" clippy-summary <"$work/clippy.json" >"$work/current.txt"

hint="scripts/ci/clippy-gate.sh --refresh ${target}   # then review 'git diff ci/baselines' and commit"
if [ "$refresh" -eq 1 ]; then
  python3 -I "$tool" refresh-counted "$baseline" "$work/current.txt" \
    "# clippy baseline of ${target} (VEZHA-50): '<count> <lint> <file>' = warnings of cargo clippy --all-targets.
# Toolchain: see ci/RUST_VERSION (linux). Refresh: scripts/ci/clippy-gate.sh --refresh ${target} (see ci/README.md)."
else
  python3 -I "$tool" compare-counted "$baseline" "$work/current.txt" "clippy-gate: ${target}" "$hint"
  # VEZHA-184 (F2, no slack): a group that got BETTER than the baseline fails too, so the baseline is
  # refreshed in the same change and the freed room cannot hide a later regression. The check is in
  # baseline_guard.py (baseline.py is not touched). BASELINE_NO_SLACK=0 turns it off (local runs).
  if [ "${BASELINE_NO_SLACK:-1}" != 0 ]; then
    python3 -I "$root/scripts/ci/baseline_guard.py" no-slack "$baseline" "$work/current.txt" "clippy-gate: ${target}" "$hint"
  fi
fi
