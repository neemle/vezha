#!/usr/bin/env bash
# The thread guard of the host agent, as clippy sees it (VEZHA-26 E-VIEW-7, E-VIEW-8).
#
#   check-agent-thread-lint.sh [CARGO CLIPPY ARGS...]      e.g.  --target x86_64-pc-windows-gnu
#
# On the windows-gnu build the heap of a thread that ends is never handed back to mimalloc, so every
# thread and every runtime of the agent has to be started through agent/src/thread_heap.rs. The rule is
# `disallowed-methods` in agent/clippy.toml, `disallowed_methods = "deny"` in agent/Cargo.toml
# ([lints.clippy]), and the only `#[allow]` of it is on the helpers of thread_heap.rs (a test of the
# agent pins the list). clippy resolves the path of every call, so a renamed import, a `use` list, a
# scope under another name or a line break cannot hide a raw `std::thread::spawn` from it.
#
# scripts/ci/clippy-gate.sh agent already runs it on Linux (it is `deny`, so a hit fails that gate
# outright and does not wait for the baseline). The code that only exists on Windows (the service, the RDP
# bridge, the wake lock) is not compiled by that run: this script runs the bins of the agent for the
# target it is given, looking at this one lint only (`-A clippy::all`: the other warnings of the agent are
# the baselines' business). Test code is not linted here (`--bins` compiles the binary without
# `cfg(test)`).
#
# TWO runs (E-VIEW-8, E7-QA-2):
#   1. `-D clippy::disallowed_methods`: a hit is an error. An `#[allow]` of the lint, or of a lint GROUP
#      (`#[allow(clippy::all)]`, `#![allow(clippy::style)]`, a `cfg_attr` of it), beats this `-D`, so a
#      raw spawn under one is not seen by it.
#   2. `--force-warn clippy::disallowed_methods`: the one level no attribute in the source can lower, the
#      helpers' own `#[allow]` included. Every call of a listed path is reported, and the script requires
#      that every report is in src/thread_heap.rs (the helpers). A group allow, or an allow in another
#      file, hides nothing from it. It also has to report SOMETHING (the helpers): a run that reports
#      nothing means the output changed or the config is not read, and is a failure, not a pass.
#
# The preconditions read the config as data, not as text that might be commented out: every path of
# REQUIRED_PATHS (the list of agent/clippy.toml, the canary tests/clippy_disallowed_canary.rs and this
# script's self-test keep the three copies equal) must be an entry of the `disallowed-methods` array, and
# the array holds no other entry; `disallowed_methods = "deny"` must be in the `[lints.clippy]` table.
#
# CI: the `Agent tests (Windows)` job runs it natively. Locally, in a Linux container with the target and
# mingw installed: `bash scripts/ci/check-agent-thread-lint.sh --target x86_64-pc-windows-gnu`.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

# the paths of the list of agent/clippy.toml, one per line (the self-test compares this block with the
# toml and with the canary)
REQUIRED_PATHS=(
  std::thread::spawn
  std::thread::Builder::spawn
  std::thread::Builder::spawn_scoped
  std::thread::Builder::spawn_unchecked
  std::thread::Scope::spawn
  tokio::runtime::Builder::new_current_thread
  tokio::runtime::Builder::new_multi_thread
  tokio::runtime::Runtime::new
  tokio::runtime::Builder::on_thread_stop
  libc::pthread_create
  winapi::um::processthreadsapi::CreateThread
  winapi::um::process::_beginthreadex
  winapi::um::process::_beginthread
)

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root/agent"

fail() { echo "check-agent-thread-lint: $*" >&2; exit 1; }

# the config must be there: without it the lint has nothing to deny and the run would be green for nothing
if ! tr -d '\r' <clippy.toml | grep -Eq '^disallowed-methods[[:space:]]*=[[:space:]]*\['; then
  fail "agent/clippy.toml has no 'disallowed-methods = [' list"
fi
# the entries of the array: the `{ path = "..."` lines from the opening line to the line that starts with `]`
# (a list closed on its opening line holds none)
listed=$(tr -d '\r' <clippy.toml | awk '
  inlist { if ($0 ~ /^\]/) exit; print; next }
  /^disallowed-methods[ \t]*=[ \t]*\[/ { if ($0 !~ /\]/) inlist = 1; else exit }
' | sed -n 's/^[[:space:]]*{[[:space:]]*path[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p')
for p in "${REQUIRED_PATHS[@]}"; do
  grep -Fxq -- "$p" <<<"$listed" || fail "agent/clippy.toml does not disallow $p (the list must hold every path this script requires)"
done
n_listed=$(grep -c . <<<"$listed" || true)
if [ "$n_listed" -ne "${#REQUIRED_PATHS[@]}" ]; then
  fail "agent/clippy.toml disallows $n_listed paths, this script requires exactly ${#REQUIRED_PATHS[@]} (a path was added or listed twice: update REQUIRED_PATHS and the canary)"
fi
# `disallowed_methods = "deny"` inside the [lints.clippy] table, not under another table
if ! tr -d '\r' <Cargo.toml | awk '
  /^\[/ { in_table = ($0 ~ /^\[lints\.clippy\][ \t]*(#.*)?$/); next }
  in_table && /^disallowed_methods[ \t]*=[ \t]*"deny"/ { ok = 1 }
  END { exit ok ? 0 : 1 }'; then
  fail "agent/Cargo.toml does not set disallowed_methods = \"deny\" under [lints.clippy]"
fi

echo "check-agent-thread-lint: cargo clippy --locked --bins $* (disallowed_methods only)"
if ! cargo clippy --locked --bins "$@" -- -A clippy::all -D clippy::disallowed_methods; then
  echo "check-agent-thread-lint: FAIL: a thread or a runtime of the agent is started outside src/thread_heap.rs" >&2
  echo "  (use thread_heap::spawn, spawn_named, spawn_scoped, runtime_builder or multi_thread_builder), or the build broke" >&2
  exit 1
fi

# the second run: nothing in the source can lower --force-warn, so every call of a listed path is reported
log=$(mktemp)
trap 'rm -f "$log"' EXIT
echo "check-agent-thread-lint: cargo clippy --locked --bins $* (--force-warn: every call, whatever allow stands over it)"
if ! cargo clippy --locked --color never --message-format=short --bins "$@" -- -A clippy::all --force-warn clippy::disallowed_methods 2>&1 | tee "$log"; then
  fail "FAIL: the --force-warn run broke the build"
fi
hits=$(grep -E ': warning: use of a disallowed' "$log" || true)
if [ -z "$hits" ]; then
  fail "FAIL: the --force-warn run reported no call at all (the helpers of src/thread_heap.rs are listed calls): the output changed or the config is not read"
fi
elsewhere=$(printf '%s\n' "$hits" | grep -Ev '^src[/\\]thread_heap\.rs:[0-9]+:[0-9]+: warning: use of a disallowed' || true)
if [ -n "$elsewhere" ]; then
  echo "check-agent-thread-lint: FAIL: a thread or a runtime is started outside src/thread_heap.rs, under an allow that hid it from the -D run:" >&2
  printf '%s\n' "$elsewhere" | sed 's/^/  /' >&2
  echo "  (an #[allow] of clippy::disallowed_methods or of a lint group over a raw spawn: use thread_heap::spawn, spawn_named, spawn_scoped, runtime_builder or multi_thread_builder)" >&2
  exit 1
fi
echo "check-agent-thread-lint: OK"
