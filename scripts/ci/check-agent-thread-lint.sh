#!/usr/bin/env bash
# The thread guard of the host agent, as clippy sees it (VEZHA-26 E-VIEW-7).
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
# target it is given, looking at this one lint only (`-A clippy::all -D clippy::disallowed_methods`: the
# other warnings of the agent are the baselines' business). Test code is not linted here (`--bins`
# compiles the binary without `cfg(test)`).
#
# CI: the `Agent tests (Windows)` job runs it natively. Locally, in a Linux container with the target and
# mingw installed: `bash scripts/ci/check-agent-thread-lint.sh --target x86_64-pc-windows-gnu`.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root/agent"

# the config must be there: without it the lint has nothing to deny and the run would be green for nothing
if ! tr -d '\r' <clippy.toml | grep -Eq '^disallowed-methods[[:space:]]*=[[:space:]]*\['; then
  echo "check-agent-thread-lint: agent/clippy.toml has no 'disallowed-methods = [' list" >&2
  exit 1
fi
if ! tr -d '\r' <Cargo.toml | grep -Eq '^disallowed_methods[[:space:]]*=[[:space:]]*"deny"'; then
  echo "check-agent-thread-lint: agent/Cargo.toml does not set disallowed_methods = \"deny\" under [lints.clippy]" >&2
  exit 1
fi

echo "check-agent-thread-lint: cargo clippy --locked --bins $* (disallowed_methods only)"
if ! cargo clippy --locked --bins "$@" -- -A clippy::all -D clippy::disallowed_methods; then
  echo "check-agent-thread-lint: FAIL: a thread or a runtime of the agent is started outside src/thread_heap.rs" >&2
  echo "  (use thread_heap::spawn, spawn_named, spawn_scoped, runtime_builder or multi_thread_builder), or the build broke" >&2
  exit 1
fi
echo "check-agent-thread-lint: OK"
