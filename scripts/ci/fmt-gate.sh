#!/usr/bin/env bash
# rustfmt gate (VEZHA-50).
#
#   fmt-gate.sh backend|agent
#
# backend: strict. `cargo fmt --all --check` must pass (the tree was formatted once in the
#          `style(backend): rustfmt baseline` commit).
# agent:   not formatted yet. Compared with ci/baselines/fmt-agent.txt (diff lines of
#          `cargo fmt --check` per file): fails when a file gets MORE diff lines than
#          recorded, or a file that was clean becomes unformatted; formatting more of it
#          is tolerated.
#          `fmt-gate.sh --refresh agent` rewrites the baseline. When the agent is
#          formatted, switch it to strict here.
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
    cd "$root/rust-backend"
    if cargo fmt --all --check; then
      echo "fmt-gate: backend OK (cargo fmt --all --check)."
    else
      echo "fmt-gate: backend FAIL: run 'cd rust-backend && cargo fmt --all' and commit the result." >&2
      exit 1
    fi
    ;;
  agent)
    baseline="$root/ci/baselines/fmt-agent.txt"
    cd "$root/agent"
    current=$(mktemp)
    trap 'rm -f "$current"' EXIT
    # `cargo fmt --check` exits 1 when anything differs; that is the expected case here.
    rc=0
    out=$(cargo fmt --check -- --color never 2>&1) || rc=$?
    if [ "$rc" -ne 0 ]; then
      # (`$'\n'` is bash ANSI-C quoting; this script requires bash, see the guard at the top)
      case "$out" in
        "Diff in "* | *$'\n'"Diff in "*) ;; # a formatting difference: the expected case
        *)
          # Not a formatting difference (e.g. a parse error): never read that as "clean".
          printf '%s\n' "$out" >&2
          echo "fmt-gate: agent FAIL: cargo fmt exited ${rc} without reporting any diff." >&2
          exit 1
          ;;
      esac
    fi
    printf '%s\n' "$out" | python3 -I "$tool" fmt-summary "$PWD" >"$current"
    hint="scripts/ci/fmt-gate.sh --refresh agent"
    if [ "$refresh" -eq 1 ]; then
      python3 -I "$tool" refresh-counted "$baseline" "$current" \
        "# rustfmt baseline of agent/ (VEZHA-50): '<diff lines> rustfmt <file>' per file that 'cargo fmt --check' flags.
# Toolchain: see ci/RUST_VERSION. Refresh: scripts/ci/fmt-gate.sh --refresh agent (see ci/README.md)."
    else
      python3 -I "$tool" compare-counted "$baseline" "$current" "fmt-gate: agent" "$hint"
      # VEZHA-184 (F2, no slack): formatting more of the agent must refresh the baseline in the same
      # change (see clippy-gate.sh); BASELINE_NO_SLACK=0 turns it off (local runs).
      if [ "${BASELINE_NO_SLACK:-1}" != 0 ]; then
        python3 -I "$root/scripts/ci/baseline_guard.py" no-slack "$baseline" "$current" "fmt-gate: agent" "$hint"
      fi
    fi
    ;;
  *)
    echo "usage: $0 [--refresh] backend|agent" >&2
    exit 2
    ;;
esac
