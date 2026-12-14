#!/usr/bin/env bash
# The compiler-resolved raw-SQL guard of the backend (VEZHA-29 S-RAW-0c; owner decision 2026-12-13: NO RAW SQL).
#
#   check-sql-lint.sh [--refresh]
#
# The arch gate (tools/arch-check) is a text / syntax scan, and two adversarial QA rounds showed that a scan cannot be the PROOF of
# zero: an alias, a glob import, a `mod` in a function body, a macro, a renamed binding macro, a verb of the driver that the list did
# not name. This guard is the PRIMARY one and is resolved by the compiler, the way the thread guard of the agent is
# (scripts/ci/check-agent-thread-lint.sh, E-VIEW-7 / E-VIEW-8): clippy's `disallowed-methods`, `disallowed-types` and
# `disallowed-macros` over the paths of ci/sql-lint/clippy.toml. clippy resolves the PATH of every call through the type system, so a
# renamed import, a `use` list, a glob, UFCS, a trait-qualified call, a method on a generic `G: GenericClient`, a function used as a
# value and a macro expansion all end at the same definition. The text scan stays as the backstop for what a compiler run cannot see.
#
# WHAT IT RUNS (rust-backend, `--locked`, CLIPPY_CONF_DIR=ci/sql-lint so that the baseline of the ordinary clippy gate, which reads
# rust-backend/clippy.toml, does not change by one warning):
#   0. preconditions that read the setup as data: no `.cargo/config` entry and no environment variable that can lower, redirect or
#      swallow a lint; the config is EXACTLY the required lists (sql_lint.py check-config); the pinned inventory of the public
#      entry points of tokio-postgres / diesel / diesel-async / postgres-protocol that take SQL text equals what the pinned sources
#      of Cargo.lock hold (a version bump cannot add a channel unseen).
#   1. the CANARY: ci/sql-lint/canary-*.rs.in are copied to crates/*/tests/zz_sql_lint_canary.rs (and removed again) and compiled by
#      clippy with `--force-warn`; every path of the config must be REPORTED from them. A path deleted from the config, a path that
#      no longer resolves (an upgrade renamed it), a config clippy does not read: each leaves a path unreported and fails here.
#   2. the PRODUCTION run: `cargo clippy --workspace --lib --bins` with `--force-warn clippy::disallowed_{methods,types,macros}`.
#      `--force-warn` is the one level no attribute of the source can lower, so a source `#[allow(clippy::disallowed_methods)]`, an
#      `#![allow(clippy::all)]` or a `cfg_attr` of one hides nothing from it. Every report is reduced to `<count> <path> <file>` and
#      compared with ci/baselines/sql-lint.txt, the PIN of the places that may still hold such a call: a new (path, file) group or a
#      higher count FAILS, and (no slack) so does a lower one that the baseline does not record yet. The legacy places are DEBT, each
#      removed by the S-RAW slice that owns the file (ci/README.md); the production sources carry NO `#[allow]` for it.
#      ONE exemption (S-RAW-0d): the typed-binding macros (`define_sql_function!`, the operator macros) of the files of
#      `settings.sql_library_files` in ci/arch/architecture.toml, the typed function library of the Postgres adapter, are counted as
#      zero. A typed binding is a Rust signature, no string reaches the store (D7); it is allowed THERE BY CONFIG and a macro anywhere
#      else is a site of the pin. A library file is exempt only while `sql_lint.py library` says it holds declarations only (exists,
#      tracked, a binding module, no free function with a body, no `impl QueryFragment`, no string literal or macro but the typed
#      declarations, every `sql_name` a plain identifier off the deny-list, every operator text on the closed list); the run stops
#      otherwise, so the exemption cannot outlive the file it was granted to. Only the MACRO reports are subtracted: a call, a type or
#      an `unsafe` in a library file is a site like any other.
#   3. the ALL-TARGETS run: every tracked `.rs` file of the workspace must be compiled by some target (the dep-info of the run lists
#      every source rustc read), or be named in ci/sql-lint/uncompiled-allow.txt; a non-.rs file that a production target compiles in
#      (include_str!, include!, #[path]) must be named in ci/sql-lint/compiled-data-allow.txt. A file the compiler never reads is a
#      file this guard cannot judge, so it is a finding (this replaces the reachability reasoning of the scan for compiled code).
#
# FAILS CLOSED: a cargo run that did not finish, output that is not JSON, a build that compiled nothing, a report that is not a use of
# a listed item (a config problem), a missing source, a missing dep-info: exit non-zero. An EMPTY production report is a pass only
# because the canary just proved that the same configuration reports (a guard that reports nothing is a guard that is not running).
#
# Timing: the canary runs and the production run share the target directory with the ordinary clippy gate's crates (dependencies are
# not rebuilt; only the workspace members are checked again under the new configuration). See rust-backend/TESTING.md `S-RAW-0c`.
#
# NOT COVERED (also in ci/README.md): code that a Linux build does not compile (`cfg(windows)`, `cfg(not(unix))`), a macro defined in
# ANOTHER crate (clippy does not lint external-macro expansions: arch-check rule `exported-macro` refuses `#[macro_export]` and a
# proc-macro crate), a call through `dyn` text that is not a listed path (a different driver: the dependency-graph check), the agent
# (no database access, no database crate in agent/Cargo.lock: judged by the graph check), test code (informational: counted below).
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

refresh=0
if [ "${1:-}" = "--refresh" ]; then
  refresh=1
  shift
fi
[ "$#" -eq 0 ] || { echo "usage: $0 [--refresh]" >&2; exit 2; }

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
tool="$root/scripts/ci/sql_lint.py"
conf="$root/ci/sql-lint"
baseline="$root/ci/baselines/sql-lint.txt"
ws=rust-backend
fail() { echo "check-sql-lint: FAIL: $*" >&2; exit 1; }
lint() { python3 -I "$tool" "$@"; }

work=$(mktemp -d)
canary_backend="$root/$ws/crates/vezha-backend/tests/zz_sql_lint_canary.rs"
canary_adapter="$root/$ws/crates/vezha-adapter-postgres/tests/zz_sql_lint_canary.rs"
made_dirs=()
cleanup() {
  rm -f "$canary_backend" "$canary_adapter"
  for d in ${made_dirs[@]+"${made_dirs[@]}"}; do rmdir "$d" 2>/dev/null || true; done
  rm -r "$work"
}
trap cleanup EXIT

FLAGS=(-A clippy::all --force-warn clippy::disallowed_methods --force-warn clippy::disallowed_types --force-warn clippy::disallowed_macros --force-warn unsafe_code)

# 0. preconditions. The environment is read BEFORE anything is exported: a RUSTFLAGS / wrapper of the caller is a refusal, not
# something this script silently unsets (a CI step that sets one has changed what the guard measures).
echo "check-sql-lint: 0. preconditions"
lint cargo-config "$root"
lint check-config "$conf/clippy.toml"
# S-RAW-0d: the typed function library (settings.sql_library_files of the arch map) holds declarations only; the typed-binding macros of
# those files are counted as zero below, and only while this check passes
arch_map="$root/ci/arch/architecture.toml"
lint library "$root" "$arch_map"
export CARGO_TERM_COLOR=never CLIPPY_CONF_DIR="$conf"
for f in "$canary_backend" "$canary_adapter"; do
  [ ! -e "$f" ] || fail "$f exists before the run (a leftover of an interrupted run, or a file of that name that someone committed): remove it"
done
(cd "$ws" && cargo fetch --locked >/dev/null 2>&1) || fail "cargo fetch --locked failed in $ws: the pinned sources cannot be read, so the inventory cannot be checked"
cargo_home=${CARGO_HOME:-$HOME/.cargo}
lint inventory "$ws/Cargo.lock" "$cargo_home/registry/src" "$conf/inventory.txt" "$conf/clippy.toml"

run_clippy() { # run_clippy OUT-JSON CARGO-ARGS...
  local out=$1
  shift
  local started=$SECONDS
  if ! (cd "$ws" && cargo clippy --locked "$@" --message-format=json -- "${FLAGS[@]}") >"$out" 2>"$work/cargo.err"; then
    tail -n 40 "$work/cargo.err" >&2
    fail "cargo clippy $* did not finish (a compile error, or the toolchain is not the pinned one)"
  fi
  echo "check-sql-lint:    cargo clippy $* finished in $((SECONDS - started)) s"
}

# 1. the canary
echo "check-sql-lint: 1. canary (every listed path must be reported)"
for d in "$root/$ws/crates/vezha-backend/tests" "$root/$ws/crates/vezha-adapter-postgres/tests"; do
  if [ ! -d "$d" ]; then
    mkdir "$d"
    made_dirs+=("$d")
  fi
done
cp "$conf/canary-backend.rs.in" "$canary_backend"
cp "$conf/canary-adapter.rs.in" "$canary_adapter"
run_clippy "$work/canary-backend.json" -p vezha-backend --test zz_sql_lint_canary
run_clippy "$work/canary-adapter.json" -p vezha-adapter-postgres --test zz_sql_lint_canary
rm -f "$canary_backend" "$canary_adapter"
lint canary "$conf/clippy.toml" "$work/canary-backend.json" "$work/canary-adapter.json"

# 2. the production run against the pin
echo "check-sql-lint: 2. production targets (--workspace --lib --bins) against ci/baselines/sql-lint.txt"
run_clippy "$work/prod.json" --workspace --lib --bins
lint sites "$root" "$ws" "$arch_map" "$work/prod.json" >"$work/current.txt"
hint="scripts/ci/check-sql-lint.sh --refresh   # then review 'git diff ci/baselines/sql-lint.txt'; the baseline may only SHRINK (the PR guard refuses a rise)"
if [ "$refresh" -eq 1 ]; then
  python3 -I "$root/scripts/ci/baseline.py" refresh-counted "$baseline" "$work/current.txt" \
    "# raw-SQL sites of production code that clippy resolves (VEZHA-29 S-RAW-0c): '<count> <disallowed path> <file>' = reports of
# scripts/ci/check-sql-lint.sh (clippy --force-warn of the paths of ci/sql-lint/clippy.toml, --workspace --lib --bins).
# This is the PIN of the places that may still hold raw SQL: each line is DEBT removed by the S-RAW slice that owns the file.
# It may only shrink (a new group or a higher count fails the gate and the PR guard). Refresh: scripts/ci/check-sql-lint.sh --refresh."
else
  python3 -I "$root/scripts/ci/baseline.py" compare-counted "$baseline" "$work/current.txt" "check-sql-lint" "$hint"
  if [ "${BASELINE_NO_SLACK:-1}" != 0 ]; then
    python3 -I "$root/scripts/ci/baseline_guard.py" no-slack "$baseline" "$work/current.txt" "check-sql-lint" "$hint"
  fi
fi

# 3. the all-targets run: the compiled set
echo "check-sql-lint: 3. all targets (--workspace --all-targets): every tracked .rs file is compiled, or named"
run_clippy "$work/all.json" --workspace --all-targets
lint compiled "$root" "$ws" "$conf/uncompiled-allow.txt" "$conf/compiled-data-allow.txt" "$work/prod.json" "$work/all.json" ci/sql-lint/clippy.toml
lint test-sites "$root" "$ws" "$work/prod.json" "$work/all.json"
echo "check-sql-lint: OK"
