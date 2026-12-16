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
#   2. the PRODUCTION runs: `cargo clippy --workspace --lib --bins` with `--force-warn clippy::disallowed_{methods,types,macros}`, in SIX
#      configurations (S-RAW-0e): {dev, release} x {glibc x86_64, musl x86_64, musl aarch64} (PROD_RUNS below; production is
#      `--release` on the musl targets, Dockerfile.production). A site is a (path, file, line, invocation) reported in ANY of them, counted
#      once; the union is what the pin is compared with.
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
#      S-RAW-0e: a hit INSIDE a macro expansion is ignored only when the macro that the SOURCE invoked (the outermost level of the expansion
#      chain, named by its definition) is on the closed list DIESEL_OUTER_ALLOW of sql_lint.py (`table!`, the typed-binding macros, the
#      operator macros), and the ignored invocations are PINNED per (macro, file) in ci/baselines/sql-macros.txt; diesel's hidden operator
#      macros (`__diesel_infix_operator!` ..) are listed in clippy.toml, so a direct use is a site. The typed library is pinned BY BINDING
#      NAME in ci/baselines/sql-library.txt (every binding module: library files, tx.rs, channels.rs): `sql_lint.py library` compares what
#      the files declare with the pin for equality, and the PR guard refuses a new or changed line without the owner's label.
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
# NOT COVERED (also in ci/README.md, section "NOT PROVEN"): code under a cfg that none of the six configurations satisfies (`cfg(windows)`,
# a macOS target, a feature: the arch scan gives a raw-SQL finding there a twin finding `raw-sql-under-uncompiled-cfg`; for the readers
# that leave an answer unread (S-RAW-12c / 12d) the plain-tier text scan tests/get_result_on_writes.rs is the second judge), a call through
# `dyn` text that is not a listed path (a different driver: the dependency-graph check), the agent (no database access, no database crate in
# agent/Cargo.lock: judged by the graph check), test code (informational: counted below).
# A macro defined in ANOTHER crate IS linted (S-RAW-12d, QF-4 of the S-RAW-12c QA: measured, a `macro_rules!` of another workspace crate and
# a function-like proc macro of another crate that expand to `get_result` are both REPORTED, at the call site in the linted crate: clippy
# lints the tokens that the call site's crate compiles); the arch-check rule `exported-macro` (it refuses `#[macro_export]` and a
# proc-macro crate) stays as the twin.
#
# 1b. THE CORPUS (S-RAW-12d): ci/sql-lint/corpus-adapter.rs.in, one block per evasion shape of the readers that leave an answer unread, is
# compiled in the same run as the adapter canary, and `sql_lint.py corpus` holds every block against ci/sql-lint/corpus.txt (the path that
# clippy must report for it, or nothing for a control). The plain-tier scan reads the same two files for its own column.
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
macros_pin="$root/ci/baselines/sql-macros.txt"
library_pin="$root/ci/baselines/sql-library.txt"
ws=rust-backend
# S-RAW-0e: the configurations of the production runs (name|cargo flags): {dev, release} x {glibc x86_64, musl x86_64, musl aarch64}
PROD_RUNS=(
  "dev-gnu|"
  "release-gnu|--release"
  "dev-musl-x86_64|--target x86_64-unknown-linux-musl"
  "release-musl-x86_64|--release --target x86_64-unknown-linux-musl"
  "dev-musl-aarch64|--target aarch64-unknown-linux-musl"
  "release-musl-aarch64|--release --target aarch64-unknown-linux-musl"
)
fail() { echo "check-sql-lint: FAIL: $*" >&2; exit 1; }
lint() { python3 -I "$tool" "$@"; }

work=$(mktemp -d)
canary_backend="$root/$ws/crates/vezha-backend/tests/zz_sql_lint_canary.rs"
canary_adapter="$root/$ws/crates/vezha-adapter-postgres/tests/zz_sql_lint_canary.rs"
corpus_adapter="$root/$ws/crates/vezha-adapter-postgres/tests/zz_sql_lint_corpus.rs"
made_dirs=()
cleanup() {
  rm -f "$canary_backend" "$canary_adapter" "$corpus_adapter"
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
if [ "$refresh" -eq 1 ]; then
  lint library "$root" "$arch_map"  # the pin by binding name is rewritten below, from the files
else
  # S-RAW-0e: and the bindings of every binding module equal ci/baselines/sql-library.txt (the library is pinned BY NAME, not by a blocklist)
  lint library "$root" "$arch_map" "$library_pin"
fi
export CARGO_TERM_COLOR=never CLIPPY_CONF_DIR="$conf"
# S-RAW-0e: the C compilers of the build scripts of the musl runs (ring), and the std of the two targets, are part of the setup
export CC_x86_64_unknown_linux_musl=${CC_x86_64_unknown_linux_musl:-musl-gcc}
export CC_aarch64_unknown_linux_musl=${CC_aarch64_unknown_linux_musl:-aarch64-linux-gnu-gcc}
sysroot=$(rustc --print sysroot) || fail "rustc --print sysroot failed"
for target in x86_64-unknown-linux-musl aarch64-unknown-linux-musl; do
  [ -d "$sysroot/lib/rustlib/$target" ] || fail "the std of $target is not installed (rustup target add $target): the production configurations cannot be type-checked, so the guard would say nothing about them"
done
for f in "$canary_backend" "$canary_adapter" "$corpus_adapter"; do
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
cp "$conf/corpus-adapter.rs.in" "$corpus_adapter"
run_clippy "$work/canary-backend.json" -p vezha-backend --test zz_sql_lint_canary
# S-RAW-12d: the evasion corpus is compiled by the same run as the adapter canary (one more test target, the same flags)
run_clippy "$work/canary-adapter.json" -p vezha-adapter-postgres --test zz_sql_lint_canary --test zz_sql_lint_corpus
rm -f "$canary_backend" "$canary_adapter" "$corpus_adapter"
lint canary "$conf/clippy.toml" "$work/canary-backend.json" "$work/canary-adapter.json"
# ... and every shape of it answers what ci/sql-lint/corpus.txt says (a reader that no layer saw is a hole, not a pass)
lint corpus "$conf/corpus.txt" "$conf/corpus-adapter.rs.in" "$work/canary-adapter.json"

# 2. the production runs against the pin. S-RAW-0e (QA finding 1 of round 3): the guard compiled ONE configuration (dev profile, glibc,
# x86_64, default features); production is `cargo build --release --target <x86_64|aarch64>-unknown-linux-musl` (Dockerfile.production), so a
# block under `cfg(not(debug_assertions))`, `cfg(target_env = "musl")` or `cfg(target_arch = "aarch64")` inside a file the dev run reads was
# never type-checked, and a raw call in it passed. The SAME `--workspace --lib --bins` run is now made for the whole product
# {dev, release} x {glibc x86_64, musl x86_64, musl aarch64}; a site is a (path, file, line) reported in ANY of them, and the union is
# compared with the pin. clippy only type-checks (no link), so the musl runs need the C compiler of the build scripts of the C dependencies
# (ring) and nothing else: musl-gcc for x86_64, aarch64-linux-gnu-gcc for aarch64, and `rustup target add` for the std of both.
echo "check-sql-lint: 2. production targets (--workspace --lib --bins) in ${#PROD_RUNS[@]} configurations against ci/baselines/sql-lint.txt"
prod_jsons=()
for spec in "${PROD_RUNS[@]}"; do
  rname=${spec%%|*}
  rargs=${spec#*|}
  # shellcheck disable=SC2086
  run_clippy "$work/prod-$rname.json" $rargs --workspace --lib --bins
  prod_jsons+=("$work/prod-$rname.json")
done
lint sites "$root" "$ws" "$arch_map" "$work/macros.txt" "${prod_jsons[@]}" >"$work/current.txt"
hint="scripts/ci/check-sql-lint.sh --refresh   # then review 'git diff ci/baselines'; the baselines may only SHRINK (the PR guard refuses a rise)"
if [ "$refresh" -eq 1 ]; then
  python3 -I "$root/scripts/ci/baseline.py" refresh-counted "$baseline" "$work/current.txt" \
    "# raw-SQL sites of production code that clippy resolves (VEZHA-29 S-RAW-0c): '<count> <disallowed path> <file>' = reports of
# scripts/ci/check-sql-lint.sh (clippy --force-warn of the paths of ci/sql-lint/clippy.toml, --workspace --lib --bins, in every configuration
# of PROD_RUNS: dev and release, glibc x86_64 and the two musl targets; a site is counted once).
# This is the PIN of the places that may still hold raw SQL: each line is DEBT removed by the S-RAW slice that owns the file.
# It may only shrink (a new group or a higher count fails the gate and the PR guard). Refresh: scripts/ci/check-sql-lint.sh --refresh."
  python3 -I "$root/scripts/ci/baseline.py" refresh-counted "$macros_pin" "$work/macros.txt" \
    "# the invocations of diesel's own macros whose expansion the compiler guard IGNORES (VEZHA-29 S-RAW-0e): '<invocations> <definition> <file>'.
# A hit inside an expansion is ignored only when the macro the SOURCE invoked is on the closed list DIESEL_OUTER_ALLOW of
# scripts/ci/sql_lint.py (table!, the typed-binding macros, the operator macros). This pins how many times each is invoked, per file: a new file,
# one more invocation or a new macro is a diff that the PR guard refuses without the owner's label. Refresh: scripts/ci/check-sql-lint.sh --refresh."
  lint library "$root" "$arch_map" "$library_pin" --write
else
  python3 -I "$root/scripts/ci/baseline.py" compare-counted "$baseline" "$work/current.txt" "check-sql-lint" "$hint"
  python3 -I "$root/scripts/ci/baseline.py" compare-counted "$macros_pin" "$work/macros.txt" "check-sql-lint (ignored diesel macros)" "$hint"
  if [ "${BASELINE_NO_SLACK:-1}" != 0 ]; then
    python3 -I "$root/scripts/ci/baseline_guard.py" no-slack "$baseline" "$work/current.txt" "check-sql-lint" "$hint"
    python3 -I "$root/scripts/ci/baseline_guard.py" no-slack "$macros_pin" "$work/macros.txt" "check-sql-lint (ignored diesel macros)" "$hint"
  fi
fi

# 3. the all-targets run: the compiled set
echo "check-sql-lint: 3. all targets (--workspace --all-targets): every tracked .rs file is compiled, or named"
run_clippy "$work/all.json" --workspace --all-targets
lint compiled "$root" "$ws" "$conf/uncompiled-allow.txt" "$conf/compiled-data-allow.txt" "$(IFS=:; echo "${prod_jsons[*]}")" "$work/all.json" ci/sql-lint/clippy.toml
lint test-sites "$root" "$ws" "$(IFS=:; echo "${prod_jsons[*]}")" "$work/all.json"
echo "check-sql-lint: OK"
