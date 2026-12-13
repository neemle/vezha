#!/usr/bin/env bash
# Self-test of scripts/ci/check-sql-lint.sh, the compiler-resolved raw-SQL guard (VEZHA-29 S-RAW-0c).
#
#   test-check-sql-lint.sh
#
# The guard is clippy's `disallowed-*` over ci/sql-lint/clippy.toml, run under `--force-warn`, a canary, a pin
# (ci/baselines/sql-lint.txt), the compiled-set check and the inventory of the SQL crates' entry points. It had nothing that failed
# when someone weakened it (an `|| true`, a dropped `--force-warn`, a path deleted from the config, an empty output read as a pass).
# This test runs the REAL scripts (check-sql-lint.sh, sql_lint.py, baseline.py, baseline_guard.py) against a FAKE `cargo` that prints
# fabricated `--message-format=json` output (scripts/ci/test_sql_lint_fake.py; no compile), in a mktemp copy with its own git
# repository and a fake registry built from ci/sql-lint/inventory.txt. Each PLANTED case changes ONE thing and must make the guard FAIL
# for the reason it names; PASS cases show that the allowed states go through. The real clippy behaviour (resolution of paths, the
# canary against the real crates, the force-warn level) cannot be faked: it is measured by running the script itself in the worker
# (rust-backend/TESTING.md, `## VEZHA-29 S-RAW-0c`, and the CI step of job lint-rust). The mutants of the guard itself are run by
# scripts/ci/test-check-sql-lint-mutants.sh against this file.
#
# Needs bash, git, python3 (>= 3.11), sed, awk, grep. Exit 0 when every case behaves as expected.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=${SQL_LINT_TEST_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

failures=0
cases=0
planted=0
rc=0
out=""

check() { # check NAME EXPECTED-RC PATTERN
  local name=$1 want=$2 pattern=${3:-}
  cases=$((cases + 1))
  if [ "$rc" -ne "$want" ]; then
    failures=$((failures + 1))
    echo "FAIL: $name: exit $rc, expected $want"
    printf '%s\n' "$out" | tail -n 25 | sed 's/^/    | /'
  elif [ -n "$pattern" ] && ! printf '%s\n' "$out" | grep -Eq -- "$pattern"; then
    failures=$((failures + 1))
    echo "FAIL: $name: exit $rc as expected, but the output does not match /$pattern/"
    printf '%s\n' "$out" | tail -n 25 | sed 's/^/    | /'
  elif [ "$want" -ne 0 ]; then
    planted=$((planted + 1))
    echo "ok (red as planted, exit $rc): $name"
  else
    echo "ok (exit 0): $name"
  fi
}

# ---------------------------------------------------------------------------------------------------- the fake cargo
mkdir -p "$tmp/bin"
cat >"$tmp/bin/cargo" <<'FAKE'
#!/usr/bin/env bash
printf '%s | CLIPPY_CONF_DIR=%s\n' "$*" "${CLIPPY_CONF_DIR:-}" >>"$FAKE_CARGO_LOG"
case "${1:-}" in
  fetch) exit "${FAKE_FETCH_RC:-0}" ;;
  clippy) ;;
  *) exit 0 ;;
esac
mode=
case " $* " in
  *" -p vezha-backend --test zz_sql_lint_canary "*) mode=canary-backend ;;
  *" -p vezha-adapter-postgres --test zz_sql_lint_canary "*) mode=canary-adapter ;;
  *" --workspace --lib --bins "*) mode=prod ;;
  *" --workspace --all-targets "*) mode=all ;;
esac
[ -n "$mode" ] || { echo "fake cargo: an invocation the guard is not expected to make: $*" >&2; exit 97; }
if [ -n "${FAKE_RC_MODE:-}" ] && { [ "$FAKE_RC_MODE" = "$mode" ] || { [ "$FAKE_RC_MODE" = canary ] && [ "${mode#canary}" != "$mode" ]; }; }; then
  echo "error: could not compile (fake cargo)" >&2
  exit "${FAKE_RC:-101}"
fi
exec python3 -I "$FAKE_HELPER" "$mode" "$FAKE_REPO" "$FAKE_TARGET"
FAKE
chmod +x "$tmp/bin/cargo"

# the tree of the guard: its scripts, its configuration, a fake workspace of three crates, a git repository around them
build_tree() {
  rm -rf "$tmp/t" "$tmp/target" "$tmp/cargo-home"
  mkdir -p "$tmp/t/scripts/ci" "$tmp/t/ci/baselines" "$tmp/t/rust-backend/.cargo"
  for f in check-sql-lint.sh sql_lint.py baseline.py baseline_guard.py; do cp "$root/scripts/ci/$f" "$tmp/t/scripts/ci/"; done
  cp -R "$root/ci/sql-lint" "$tmp/t/ci/sql-lint"
  cp "$root/ci/baselines/sql-lint.txt" "$tmp/t/ci/baselines/"
  cp "$root/rust-backend/Cargo.lock" "$tmp/t/rust-backend/Cargo.lock"
  cp "$root/rust-backend/.cargo/config.toml" "$tmp/t/rust-backend/.cargo/config.toml"
  for f in crates/vezha-backend/src/main.rs crates/vezha-adapter-postgres/src/lib.rs crates/a/src/lib.rs crates/a/tests/t.rs; do
    mkdir -p "$(dirname "$tmp/t/rust-backend/$f")"
    echo "fn main() {}" >"$tmp/t/rust-backend/$f"
  done
  echo "{}" >"$tmp/t/rust-backend/crates/vezha-backend/src/swagger.json"
  # the fake registry: one source tree per inventory package, holding exactly the functions ci/sql-lint/inventory.txt pins
  awk '$1 !~ /^#/ && NF >= 3 { print $1, $2 }' "$tmp/t/ci/sql-lint/inventory.txt" | sort -u >"$tmp/inventory.pairs"
  for pkg in tokio-postgres diesel diesel-async postgres-protocol; do
    ver=$(awk -v p="$pkg" '/^name = /{ n = $3; gsub(/"/, "", n) } /^version = / && n == p { v = $3; gsub(/"/, "", v); print v; exit }' "$tmp/t/rust-backend/Cargo.lock")
    [ -n "$ver" ] || { echo "test-check-sql-lint: $pkg is not in rust-backend/Cargo.lock"; exit 2; }
    dir="$tmp/cargo-home/registry/src/index-fake/$pkg-$ver/src"
    mkdir -p "$dir"
    awk -v p="$pkg" '$1 == p { printf "pub fn %s(sql: &str) {}\n", $2 }' "$tmp/inventory.pairs" >"$dir/lib.rs"
  done
  (
    cd "$tmp/t"
    git init -q -b main
    git config user.name tester
    git config user.email tester@example.invalid
    git config core.autocrlf false
    git add -A
    git commit -qm base
  )
  : >"$tmp/cargo.log"
}

run() { # run [ENV=VALUE...]: the guard of the copy, the fake cargo first on the PATH
  rc=0
  : >"$tmp/cargo.log"
  out=$(cd "$tmp/t" && env PATH="$tmp/bin:$PATH" CARGO_HOME="$tmp/cargo-home" FAKE_CARGO_LOG="$tmp/cargo.log" FAKE_HELPER="$here/test_sql_lint_fake.py" \
    FAKE_REPO="$tmp/t" FAKE_TARGET="$tmp/target" BASELINE_NO_SLACK= "$@" bash scripts/ci/check-sql-lint.sh 2>&1) || rc=$?
}
tedit() { # tedit FILE-IN-THE-COPY SED-EXPRESSION: must change the file
  local f="$tmp/t/$1" before after
  before=$(cat "$f")
  sed -i -E "$2" "$f"
  after=$(cat "$f")
  if [ "$before" = "$after" ]; then
    echo "FAIL: the test edit '$2' changed nothing in $1"
    exit 2
  fi
}
no_canary_left() { # a run, passed or failed, leaves no generated canary and no tests directory it made
  [ ! -e "$tmp/t/rust-backend/crates/vezha-backend/tests/zz_sql_lint_canary.rs" ] && [ ! -e "$tmp/t/rust-backend/crates/vezha-adapter-postgres/tests/zz_sql_lint_canary.rs" ]
}

# the three paths of the real config used by the cases
P1=tokio_postgres::Client::query_one_scalar
GROUP_PATH=$(awk '$1 ~ /^[0-9]+$/ && $1 > 1 { print $2; exit }' "$root/ci/baselines/sql-lint.txt")
GROUP_FILE=$(awk '$1 ~ /^[0-9]+$/ && $1 > 1 { print $3; exit }' "$root/ci/baselines/sql-lint.txt")
GROUP_N=$(awk '$1 ~ /^[0-9]+$/ && $1 > 1 { print $1; exit }' "$root/ci/baselines/sql-lint.txt")
[ -n "$GROUP_PATH" ] || { echo "test-check-sql-lint: ci/baselines/sql-lint.txt has no group above 1: fix the test"; exit 2; }

# ------------------------------------------------------------------------------------------------------------------ PASS
build_tree
run
check "PASS the real config, the real pin, a fake cargo that reports what the pin says" 0 'check-sql-lint: OK'
if [ "$(grep -c '^clippy ' "$tmp/cargo.log")" = 4 ] && [ "$(grep -c '^fetch ' "$tmp/cargo.log")" = 1 ]; then
  cases=$((cases + 1)); echo "ok: one cargo fetch and four clippy runs (two canaries, production, all targets)"
else
  failures=$((failures + 1)); cases=$((cases + 1)); echo "FAIL: the cargo calls are not one fetch and four clippy runs:"; sed 's/^/    | /' "$tmp/cargo.log"
fi
FORCE='-- -A clippy::all --force-warn clippy::disallowed_methods --force-warn clippy::disallowed_types --force-warn clippy::disallowed_macros --force-warn unsafe_code'
if [ "$(grep -c -F -e "$FORCE" "$tmp/cargo.log")" = 4 ] && [ "$(grep -c -e '^clippy --locked ' "$tmp/cargo.log")" = 4 ]; then
  cases=$((cases + 1)); echo "ok: every clippy run is --locked and carries the three --force-warn flags (no allow in the source can lower them)"
else
  failures=$((failures + 1)); cases=$((cases + 1)); echo "FAIL: a clippy run lacks --locked or a --force-warn flag:"; sed 's/^/    | /' "$tmp/cargo.log"
fi
if grep -q -e '--workspace --lib --bins --message-format=json' "$tmp/cargo.log" && grep -q -e '--workspace --all-targets --message-format=json' "$tmp/cargo.log"; then
  cases=$((cases + 1)); echo "ok: the production run is --workspace --lib --bins, the compiled-set run --workspace --all-targets"
else
  failures=$((failures + 1)); cases=$((cases + 1)); echo "FAIL: the production or the all-targets run is not as pinned:"; sed 's/^/    | /' "$tmp/cargo.log"
fi
if [ "$(grep -c "CLIPPY_CONF_DIR=$tmp/t/ci/sql-lint\$" "$tmp/cargo.log")" = 5 ]; then
  cases=$((cases + 1)); echo "ok: every cargo call sees CLIPPY_CONF_DIR=ci/sql-lint (the ordinary gate's rust-backend/clippy.toml is not what is read)"
else
  failures=$((failures + 1)); cases=$((cases + 1)); echo "FAIL: a cargo call did not get CLIPPY_CONF_DIR=ci/sql-lint:"; sed 's/^/    | /' "$tmp/cargo.log"
fi
no_canary_left && { cases=$((cases + 1)); echo "ok: the generated canaries are removed again"; } || { failures=$((failures + 1)); cases=$((cases + 1)); echo "FAIL: a canary file was left behind"; }

build_tree
printf '%s\n' "# empty pin" >"$tmp/t/ci/baselines/sql-lint.txt"
run
check "PASS an EMPTY pin and a production run with no site (the zero the program aims at; the canary proved the config reports)" 0 'check-sql-lint: OK'

build_tree
run FAKE_DIESEL_EXPANSION=1 FAKE_ONLY=prod
check "PASS a hit inside diesel's own table! expansion is not a call of the code (ignored, counted in the summary line)" 0 'hits inside diesel.s own macros ignored'

build_tree
# (--refresh is an argument of the script, not an env assignment: `run` cannot pass it)
rc=0
out=$(cd "$tmp/t" && env PATH="$tmp/bin:$PATH" CARGO_HOME="$tmp/cargo-home" FAKE_CARGO_LOG="$tmp/cargo.log" FAKE_HELPER="$here/test_sql_lint_fake.py" FAKE_REPO="$tmp/t" FAKE_TARGET="$tmp/target" bash scripts/ci/check-sql-lint.sh --refresh 2>&1) || rc=$?
check "PASS --refresh rewrites the pin from the production run" 0 'wrote .*sql-lint.txt'
if diff <(grep -v '^#' "$tmp/t/ci/baselines/sql-lint.txt" | sort) <(grep -v '^#' "$root/ci/baselines/sql-lint.txt" | sort) >/dev/null; then
  cases=$((cases + 1)); echo "ok: the refreshed pin equals the committed one (the fake reported the pin)"
else
  failures=$((failures + 1)); cases=$((cases + 1)); echo "FAIL: --refresh changed the pin although the run reported the pin"
fi

# ------------------------------------------------------------------------------------------- PLANTED: the configuration
build_tree
tedit ci/sql-lint/clippy.toml "/path = \"$P1\"/d"
run
check "PLANTED a path is removed from ci/sql-lint/clippy.toml (mutant: the compiler stops reporting $P1)" 1 "disallowed-methods does not list $P1"

build_tree
tedit ci/sql-lint/clippy.toml 's#^(disallowed-types = \[)$#\1\n    { path = "diesel::an_extra_type", allow-invalid = true, reason = "x" },#'
run
check "PLANTED a path that the script does not require is added (the three copies of the list must stay equal)" 1 "lists diesel::an_extra_type, which this script does not require"

build_tree
tedit ci/sql-lint/clippy.toml "s#(path = \"$P1\"), allow-invalid = true,#\\1,#"
run
check "PLANTED allow-invalid = true is dropped from an entry" 1 "$P1: allow-invalid = true is required"

build_tree
printf 'avoid-breaking-exported-api = false\n' >>"$tmp/t/ci/sql-lint/clippy.toml"
run
check "PLANTED a setting the guard does not know is added to the config" 1 'keys that the guard does not know'

build_tree
: >"$tmp/t/ci/sql-lint/clippy.toml"
run
check "PLANTED the config is emptied" 1 'disallowed-methods is missing or empty'

# ----------------------------------------------------------------------------------------------- PLANTED: the canary
build_tree
run FAKE_OMIT_PATH=tokio_postgres::Client::query FAKE_ONLY=canary
check "PLANTED the canary run does not report a listed path (a config clippy does not read, a path that no longer resolves)" 1 'did not report tokio_postgres::Client::query:'
no_canary_left && { cases=$((cases + 1)); echo "ok: a failed run leaves no canary behind"; } || { failures=$((failures + 1)); cases=$((cases + 1)); echo "FAIL: a canary file was left after a failed run"; }

build_tree
run FAKE_NO_UNSAFE=1 FAKE_ONLY=canary
check "PLANTED the canary run does not report unsafe_code (--force-warn unsafe_code dropped: an extern block or a foreign call would pass)" 1 'did not report rustc::unsafe_code'

build_tree
run FAKE_NO_FINISH=1 FAKE_ONLY=canary
check "PLANTED a canary stream without build-finished (a cut run) fails closed" 2 'no .build-finished. with success=true'

build_tree
run FAKE_GARBAGE=1 FAKE_ONLY=canary
check "PLANTED a canary stream with a line that is not JSON fails closed" 2 'not JSON'

build_tree
run FAKE_CONFIG_REPORT=1 FAKE_ONLY=canary
check "PLANTED a disallowed-* report that is not a use of a listed item (a config problem) fails" 2 'not a use of a disallowed item'

build_tree
run FAKE_ERROR=1 FAKE_ONLY=canary
check "PLANTED the canary build reports a compile error" 2 'the compile reported errors'

build_tree
run FAKE_RC_MODE=canary FAKE_RC=101
check "PLANTED cargo exits non-zero on a canary run" 1 'did not finish'

build_tree
run FAKE_NO_ARTIFACT=1 FAKE_ONLY=canary
check "PLANTED a canary run that compiled nothing fails" 2 'compiled nothing'

# ------------------------------------------------------------------------------------ PLANTED: the production run, the pin
build_tree
run FAKE_EXTRA_SITE="tokio_postgres::Client::query rust-backend/crates/vezha-backend/src/new_module.rs" FAKE_ONLY=prod
check "PLANTED a raw call in a NEW file (a (path, file) group the pin does not hold)" 1 'new_module.rs'

build_tree
run FAKE_EXTRA_SITE="$GROUP_PATH $GROUP_FILE" FAKE_ONLY=prod
check "PLANTED one more call in a pinned group ($GROUP_N -> $((GROUP_N + 1)): a pinned file may not grow)" 1 "$GROUP_FILE"

build_tree
run FAKE_EXTRA_SITE="diesel::sql_query rust-backend/crates/vezha-adapter-postgres/src/clients.rs" FAKE_ONLY=prod
check "PLANTED diesel::sql_query in the adapter (the blind spot of the old rules)" 1 'diesel::sql_query'

build_tree
run FAKE_DROP_SITE="$GROUP_PATH $GROUP_FILE" FAKE_ONLY=prod
check "PLANTED a pinned call that is gone while the pin still records it (no slack: the pin is refreshed in the same change)" 1 'better than the baseline records'

build_tree
run FAKE_EXPANSION=crates/vezha-backend/src/macro_user.rs FAKE_ONLY=prod
check "PLANTED a raw call inside a macro_rules! of the repository is a site (only diesel's own macros are ignored)" 1 'macro_user.rs'

build_tree
run FAKE_NO_FINISH=1 FAKE_ONLY=prod
check "PLANTED the production stream is cut (an empty output is not a pass)" 2 'no .build-finished. with success=true'

build_tree
run FAKE_FAILED=1 FAKE_ONLY=prod
check "PLANTED the production build did not succeed" 2 'no .build-finished. with success=true'

build_tree
run FAKE_GARBAGE=1 FAKE_ONLY=prod
check "PLANTED garbage in the production stream" 2 'not JSON'

build_tree
run FAKE_RC_MODE=prod
check "PLANTED cargo exits non-zero on the production run" 1 'did not finish'
no_canary_left && { cases=$((cases + 1)); echo "ok: a failure of a later step leaves no canary behind"; } || { failures=$((failures + 1)); cases=$((cases + 1)); echo "FAIL: a canary file was left after a failed run"; }

build_tree
rm "$tmp/t/ci/baselines/sql-lint.txt"
run
check "PLANTED the pin file is missing (fails closed, no silent zero)" 1 'cannot be read|No such file'

# ------------------------------------------------------------------------------------------- PLANTED: the compiled set
build_tree
run FAKE_UNCOMPILED=crates/a/tests/t.rs
check "PLANTED a tracked .rs file that no target compiles (hidden from the compiler guard)" 1 'crates/a/tests/t.rs: a tracked .rs file that no target'

build_tree
printf 'rust-backend/crates/a/tests/t.rs\n' >>"$tmp/t/ci/sql-lint/uncompiled-allow.txt"
run
check "PLANTED an allow-list line for a file that IS compiled" 1 'which IS compiled'

build_tree
printf 'rust-backend/crates/a/tests/t.rs\n' >>"$tmp/t/ci/sql-lint/uncompiled-allow.txt"
run FAKE_UNCOMPILED=crates/a/tests/t.rs
check "PASS the same file named in uncompiled-allow.txt (an explicit, reviewed exception)" 0 'check-sql-lint: OK'

build_tree
run FAKE_DATA=crates/vezha-backend/src/queries.sql FAKE_ONLY=prod
check "PLANTED a .sql file compiled into production (include_str!) that no list names" 1 'queries.sql: a file that is not a .rs and that a PRODUCTION target compiles in'

build_tree
run FAKE_OUTSIDE=agent/src/x.rs FAKE_ONLY=all
check "PLANTED a target compiles in a Rust file from OUTSIDE the workspace directory (#[path] into agent/: linted, but on no tracked list)" 1 'agent/src/x.rs: a Rust file outside rust-backend/'

build_tree
run FAKE_CONFIG_UNREAD=1 FAKE_ONLY=prod
check "PLANTED the dep-info of the production run does not list ci/sql-lint/clippy.toml (clippy did not read the configuration)" 1 'did not read the configuration'

build_tree
printf 'rust-backend/crates/a/src/gone.json\n' >>"$tmp/t/ci/sql-lint/compiled-data-allow.txt"
run
check "PLANTED an allow-list line for a data file that no production target compiles in" 1 'gone.json, which no production target compiles in'

# -------------------------------------------------------------------------------- PLANTED: what could hide or redirect a lint
build_tree
printf '\n[build]\nrustflags = ["--cap-lints=allow"]\n' >>"$tmp/t/rust-backend/.cargo/config.toml"
(cd "$tmp/t" && git add -A && git commit -qm c)
run
check "PLANTED rust-backend/.cargo/config.toml sets build rustflags (a cap that can lower a lint)" 1 'can lower, redirect or swallow the lint'

build_tree
printf '\n[env]\nCLIPPY_CONF_DIR = { value = "x", force = true }\n' >>"$tmp/t/rust-backend/.cargo/config.toml"
run
check "PLANTED a cargo [env] that forces another CLIPPY_CONF_DIR" 1 'can lower, redirect or swallow the lint'

build_tree
run RUSTFLAGS=-Awarnings
check "PLANTED RUSTFLAGS=-Awarnings in the environment of the guard" 1 'RUSTFLAGS is set in the environment'

build_tree
run RUSTC_WORKSPACE_WRAPPER=/bin/true
check "PLANTED a rustc workspace wrapper in the environment (clippy would not run)" 1 'RUSTC_WORKSPACE_WRAPPER is set'

build_tree
mkdir -p "$tmp/t/rust-backend/crates/vezha-backend/tests"
echo "fn main() {}" >"$tmp/t/rust-backend/crates/vezha-backend/tests/zz_sql_lint_canary.rs"
run
check "PLANTED a canary file that exists before the run (a committed file of that name would shadow the generated one)" 1 'exists before the run'

# ---------------------------------------------------------------------------------------- PLANTED: the inventory of the crates
build_tree
d=$(ls -d "$tmp"/cargo-home/registry/src/index-fake/tokio-postgres-*/src)
echo 'pub fn execute_scalar_typed(sql: &str) {}' >>"$d/lib.rs"
run
check "PLANTED a new entry point appears in a pinned source (a version bump that adds one more execute_typed)" 1 'execute_scalar_typed. takes text that may be SQL and is NOT in ci/sql-lint/inventory.txt'

build_tree
d=$(ls -d "$tmp"/cargo-home/registry/src/index-fake/diesel-[0-9]*/src)
grep -v 'fn sql_query' "$d/lib.rs" >"$d/lib.rs.new" && mv "$d/lib.rs.new" "$d/lib.rs"
run
check "PLANTED the inventory pins an entry point that the pinned source no longer has" 1 'pins .sql_query., which the source no longer has'

build_tree
rm -rf "$tmp"/cargo-home/registry/src/index-fake/tokio-postgres-*
run
check "PLANTED the source of a pinned version is not in the registry (the inventory cannot be read: exit 2, fail closed)" 2 'is not in .*run cargo fetch first'

build_tree
run FAKE_FETCH_RC=1
check "PLANTED cargo fetch fails (the pinned sources cannot be read)" 1 'cargo fetch --locked failed'

echo
echo "test-check-sql-lint: $cases cases, $planted planted failures went red as expected, $failures unexpected"
if [ "$failures" -ne 0 ]; then
  echo "test-check-sql-lint: FAILED" >&2
  exit 1
fi
echo "test-check-sql-lint: OK"
