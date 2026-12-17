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
  clippy) printf '%s %s\n' "${CC_x86_64_unknown_linux_musl:-}" "${CC_aarch64_unknown_linux_musl:-}" >>"$FAKE_CARGO_LOG.cc" ;;
  *) exit 0 ;;
esac
case " $* " in
  # S-RAW-12d: cargo would refuse a test target that is not a file of the crate
  *" --test zz_sql_lint_corpus "*)
    [ -f "$FAKE_REPO/rust-backend/crates/vezha-adapter-postgres/tests/zz_sql_lint_corpus.rs" ] || { echo "error: no test target named \`zz_sql_lint_corpus\` (fake cargo)" >&2; exit 101; }
    ;;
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
if [ -n "${FAKE_RC_RUN:-}" ] && [ "$mode" = prod ]; then
  # S-RAW-0e: one configuration of the production runs fails (the name is the one of PROD_RUNS in check-sql-lint.sh)
  run=dev
  case " $* " in *" --release "*) run=release ;; esac
  case " $* " in
    *" --target x86_64-unknown-linux-musl "*) run="$run-musl-x86_64" ;;
    *" --target aarch64-unknown-linux-musl "*) run="$run-musl-aarch64" ;;
    *) run="$run-gnu" ;;
  esac
  if [ "$run" = "$FAKE_RC_RUN" ]; then
    echo "error: could not compile (fake cargo, run $run)" >&2
    exit "${FAKE_RC:-101}"
  fi
fi
FAKE_CARGO_ARGS="$*" exec python3 -I "$FAKE_HELPER" "$mode" "$FAKE_REPO" "$FAKE_TARGET"
FAKE
chmod +x "$tmp/bin/cargo"
# S-RAW-0e: the guard asks rustc where the std of the musl targets is (`rustc --print sysroot`); the fake sysroot holds both, or not
cat >"$tmp/bin/rustc" <<'FAKE'
#!/usr/bin/env bash
if [ "${1:-}" = "--print" ] && [ "${2:-}" = "sysroot" ]; then
  echo "$FAKE_SYSROOT"
  exit 0
fi
echo "fake rustc: an invocation the guard is not expected to make: $*" >&2
exit 97
FAKE
chmod +x "$tmp/bin/rustc"

HIDDEN_MACROS="__diesel_operator_body __diesel_operator_to_sql __diesel_impl_allow_in_same_group_by_clause __diesel_with_dollar_sign
  __diesel_generate_ops_impls_if_numeric __diesel_generate_ops_impls_if_date_time __diesel_generate_ops_impls_if_network diesel_infix_operator
  diesel_postfix_operator diesel_prefix_operator no_arg_sql_function_body no_arg_sql_function_body_except_to_sql"
ADAPTER_SRC=rust-backend/crates/vezha-adapter-postgres/src
LIBFILE=$ADAPTER_SRC/functions.rs
# the tree of the guard: its scripts, its configuration, a fake workspace of three crates, a git repository around them
build_tree() {
  rm -rf "$tmp/t" "$tmp/target" "$tmp/cargo-home"
  mkdir -p "$tmp/t/scripts/ci" "$tmp/t/ci/baselines" "$tmp/t/rust-backend/.cargo"
  for f in check-sql-lint.sh sql_lint.py baseline.py baseline_guard.py test-get-result-scan-mutants.sh test-get-result-external-macros.sh; do cp "$root/scripts/ci/$f" "$tmp/t/scripts/ci/"; done
  cp -R "$root/ci/sql-lint" "$tmp/t/ci/sql-lint"
  cp "$root/ci/baselines/sql-lint.txt" "$root/ci/baselines/sql-macros.txt" "$root/ci/baselines/sql-library.txt" "$tmp/t/ci/baselines/"
  mkdir -p "$tmp/sysroot/lib/rustlib/x86_64-unknown-linux-gnu" "$tmp/sysroot/lib/rustlib/x86_64-unknown-linux-musl" "$tmp/sysroot/lib/rustlib/aarch64-unknown-linux-musl"
  cp "$root/rust-backend/Cargo.lock" "$tmp/t/rust-backend/Cargo.lock"
  cp "$root/rust-backend/.cargo/config.toml" "$tmp/t/rust-backend/.cargo/config.toml"
  # S-RAW-0d: the arch map (settings.sql_library_files is read from it) and the two files of the typed function library
  mkdir -p "$tmp/t/ci/arch" "$tmp/t/$ADAPTER_SRC"
  cp "$root/ci/arch/architecture.toml" "$tmp/t/ci/arch/architecture.toml"
  for f in functions.rs catalog.rs tx.rs channels.rs; do cp "$root/$ADAPTER_SRC/$f" "$tmp/t/$ADAPTER_SRC/$f"; done
  for f in crates/vezha-backend/src/main.rs crates/vezha-adapter-postgres/src/lib.rs crates/a/src/lib.rs crates/a/tests/t.rs; do
    mkdir -p "$(dirname "$tmp/t/rust-backend/$f")"
    echo "fn main() {}" >"$tmp/t/rust-backend/$f"
  done
  echo "{}" >"$tmp/t/rust-backend/crates/vezha-backend/src/swagger.json"
  # S-RAW-0f: the embedded migration files that the allow list names (the fake production run lists them in its dep-info, like embed_migrations!)
  grep '^rust-backend/crates/vezha-adapter-postgres/migrations/' "$root/ci/sql-lint/compiled-data-allow.txt" | while read -r mig; do
    mkdir -p "$(dirname "$tmp/t/$mig")"
    echo "-- migration" >"$tmp/t/$mig"
  done
  # the fake registry: one source tree per inventory package, holding exactly the functions ci/sql-lint/inventory.txt pins
  awk '$1 !~ /^#/ && NF >= 3 { print $1, $2 }' "$tmp/t/ci/sql-lint/inventory.txt" | sort -u >"$tmp/inventory.pairs"
  for pkg in tokio-postgres diesel diesel-async postgres-protocol; do
    ver=$(awk -v p="$pkg" '/^name = /{ n = $3; gsub(/"/, "", n) } /^version = / && n == p { v = $3; gsub(/"/, "", v); print v; exit }' "$tmp/t/rust-backend/Cargo.lock")
    [ -n "$ver" ] || { echo "test-check-sql-lint: $pkg is not in rust-backend/Cargo.lock"; exit 2; }
    dir="$tmp/cargo-home/registry/src/index-fake/$pkg-$ver/src"
    mkdir -p "$dir"
    awk -v p="$pkg" '$1 == p { printf "pub fn %s(sql: &str) {}\n", $2 }' "$tmp/inventory.pairs" >"$dir/lib.rs"
    if [ "$pkg" = diesel ]; then
      # S-RAW-0e: the hidden macros of clippy.toml that `inventory` checks for in the source of diesel (HIDDEN_DIESEL_MACROS of sql_lint.py)
      for m in $HIDDEN_MACROS; do printf 'macro_rules! %s { () => {} }\n' "$m" >>"$dir/lib.rs"; done
    fi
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
  : >"$tmp/cargo.log.cc"
  out=$(cd "$tmp/t" && env PATH="$tmp/bin:$PATH" CARGO_HOME="$tmp/cargo-home" FAKE_CARGO_LOG="$tmp/cargo.log" FAKE_HELPER="$here/test_sql_lint_fake.py" \
    FAKE_REPO="$tmp/t" FAKE_TARGET="$tmp/target" FAKE_SYSROOT="$tmp/sysroot" BASELINE_NO_SLACK= "$@" bash scripts/ci/check-sql-lint.sh 2>&1) || rc=$?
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
  [ ! -e "$tmp/t/rust-backend/crates/vezha-backend/tests/zz_sql_lint_canary.rs" ] && [ ! -e "$tmp/t/rust-backend/crates/vezha-adapter-postgres/tests/zz_sql_lint_canary.rs" ] \
    && [ ! -e "$tmp/t/rust-backend/crates/vezha-adapter-postgres/tests/zz_sql_lint_corpus.rs" ]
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
if [ "$(grep -c '^clippy ' "$tmp/cargo.log")" = 9 ] && [ "$(grep -c '^fetch ' "$tmp/cargo.log")" = 1 ]; then
  cases=$((cases + 1)); echo "ok: one cargo fetch and nine clippy runs (two canaries, six production configurations, all targets)"
else
  failures=$((failures + 1)); cases=$((cases + 1)); echo "FAIL: the cargo calls are not one fetch and nine clippy runs:"; sed 's/^/    | /' "$tmp/cargo.log"
fi
# S-RAW-0e (QA finding 1 of round 3): the production run is made for {dev, release} x {glibc x86_64, musl x86_64, musl aarch64}
prod_missing=""
for flags in "" "--release " "--target x86_64-unknown-linux-musl " "--release --target x86_64-unknown-linux-musl " \
             "--target aarch64-unknown-linux-musl " "--release --target aarch64-unknown-linux-musl "; do
  grep -q -F -e "clippy --locked ${flags}--workspace --lib --bins --message-format=json" "$tmp/cargo.log" || prod_missing="$prod_missing [${flags:-dev glibc}]"
done
if [ -z "$prod_missing" ]; then
  cases=$((cases + 1)); echo "ok: the production run is made in all six configurations (dev and release, glibc x86_64, musl x86_64, musl aarch64)"
else
  failures=$((failures + 1)); cases=$((cases + 1)); echo "FAIL: production configuration(s) not run:$prod_missing"; sed 's/^/    | /' "$tmp/cargo.log"
fi
FORCE='-- -A clippy::all --force-warn clippy::disallowed_methods --force-warn clippy::disallowed_types --force-warn clippy::disallowed_macros --force-warn unsafe_code'
if [ "$(grep -c -F -e "$FORCE" "$tmp/cargo.log")" = 9 ] && [ "$(grep -c -e '^clippy --locked ' "$tmp/cargo.log")" = 9 ]; then
  cases=$((cases + 1)); echo "ok: every clippy run is --locked and carries the three --force-warn flags (no allow in the source can lower them)"
else
  failures=$((failures + 1)); cases=$((cases + 1)); echo "FAIL: a clippy run lacks --locked or a --force-warn flag:"; sed 's/^/    | /' "$tmp/cargo.log"
fi
if grep -q -e '--workspace --lib --bins --message-format=json' "$tmp/cargo.log" && grep -q -e '--workspace --all-targets --message-format=json' "$tmp/cargo.log"; then
  cases=$((cases + 1)); echo "ok: the production run is --workspace --lib --bins, the compiled-set run --workspace --all-targets"
else
  failures=$((failures + 1)); cases=$((cases + 1)); echo "FAIL: the production or the all-targets run is not as pinned:"; sed 's/^/    | /' "$tmp/cargo.log"
fi
if [ "$(grep -c "CLIPPY_CONF_DIR=$tmp/t/ci/sql-lint\$" "$tmp/cargo.log")" = 10 ]; then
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
out=$(cd "$tmp/t" && env PATH="$tmp/bin:$PATH" CARGO_HOME="$tmp/cargo-home" FAKE_CARGO_LOG="$tmp/cargo.log" FAKE_HELPER="$here/test_sql_lint_fake.py" FAKE_REPO="$tmp/t" FAKE_TARGET="$tmp/target" FAKE_SYSROOT="$tmp/sysroot" bash scripts/ci/check-sql-lint.sh --refresh 2>&1) || rc=$?
check "PASS --refresh rewrites the pin from the production run" 0 'wrote .*sql-lint.txt'
if diff <(grep -v '^#' "$tmp/t/ci/baselines/sql-lint.txt" | sort) <(grep -v '^#' "$root/ci/baselines/sql-lint.txt" | sort) >/dev/null; then
  cases=$((cases + 1)); echo "ok: the refreshed pin equals the committed one (the fake reported the pin)"
else
  failures=$((failures + 1)); cases=$((cases + 1)); echo "FAIL: --refresh changed the pin although the run reported the pin"
fi

# ------------------------------------------------------------------------------- S-RAW-0d: the typed function library
# The typed-binding macros (`define_sql_function!`, the operator macros) of the files of settings.sql_library_files (ci/arch/architecture.toml)
# are counted as zero, and only while the file holds declarations only; the same macro anywhere else is a site of the pin.
build_tree
run
check "PASS the real arch map: the library files hold declarations only" 0 'library OK: 2 file\(s\) hold typed declarations only'

build_tree
run FAKE_EXTRA_SITE="diesel::define_sql_function $LIBFILE" FAKE_ONLY=prod
check "PASS a define_sql_function! of the typed library is counted as zero (the pin does not rise for the library)" 0 'check-sql-lint: OK'
printf '%s\n' "$out" | grep -q '1 typed bindings of 1 library file(s) counted as zero (define_sql_function 1)' \
  && { cases=$((cases + 1)); echo "ok: the summary line says how many bindings were counted as zero"; } \
  || { failures=$((failures + 1)); cases=$((cases + 1)); echo "FAIL: the summary line does not say what was counted as zero"; }

build_tree
run FAKE_EXTRA_SITE="diesel::infix_operator $ADAPTER_SRC/catalog.rs" FAKE_ONLY=prod
check "PASS an operator macro of the second library file is counted as zero too" 0 'check-sql-lint: OK'

build_tree
# the reader of the library files is a lexer, not a regular expression: characters with escaped quotes, lifetimes, comments that hold quotes
# and a nested block comment are not strings and not unbalanced groups (a lex failure would be a refusal of a good file)
{
  printf '%s\n' "pub const QUOTE: char = '\\'';" "pub const SLASH: char = '\\\\';" "pub const PLAIN: char = 'x';"
  printf '%s\n' "pub struct Borrowed<'a>(pub &'a [u8]);" '// a "quote" in a line comment' '/* a "quote" /* nested " */ in a block comment */'
} >>"$tmp/t/$LIBFILE"
run
check "PASS characters with escaped quotes, lifetimes and quotes in comments in a library file are no strings (the reader is a lexer)" 0 'library OK: 2 file\(s\) hold typed declarations only'

build_tree
run FAKE_EXTRA_SITE="diesel::define_sql_function $ADAPTER_SRC/other.rs" FAKE_ONLY=prod
check "PLANTED a define_sql_function! anywhere else is a site of the pin (the library is the ONE home)" 1 'other.rs'

build_tree
run FAKE_EXTRA_SITE="diesel::define_sql_function $ADAPTER_SRC/tx.rs" FAKE_ONLY=prod
check "PLANTED a second binding in tx.rs (a binding module that is NOT a library file stays in the pin)" 1 'tx.rs'

build_tree
run FAKE_EXTRA_SITE="diesel::sql_query $LIBFILE" FAKE_ONLY=prod
check "PLANTED a diesel::sql_query in a library file (only the typed-binding MACROS are exempt there)" 1 'diesel::sql_query'

build_tree
run FAKE_EXTRA_SITE="tokio_postgres::Client::batch_execute $LIBFILE" FAKE_ONLY=prod
check "PLANTED a driver call in a library file" 1 'batch_execute'

build_tree
tedit ci/arch/architecture.toml 's#^(sql_library_files = \[)$#\1\n  "rust-backend/crates/vezha-adapter-postgres/src/ghost.rs",#'
run
check "PLANTED the library list is widened to a file that does not exist (no pre-authorisation of a file someone creates later)" 1 'ghost.rs: settings.sql_library_files names a file that does not exist'

build_tree
tedit ci/arch/architecture.toml 's#^(sql_library_files = \[)$#\1\n  "rust-backend/crates/vezha-adapter-postgres/src/tx.rs",#'
run
check "PLANTED the library list is widened to a binding module that is not a library file (tx.rs holds real code)" 1 'tx.rs: line [0-9]+: a (free function|string literal)'

build_tree
tedit ci/arch/architecture.toml 's#^(sql_library_files = \[)$#\1\n  "rust-backend/crates/vezha-adapter-postgres/src/other.rs",#'
printf 'pub struct Other;\n' >"$tmp/t/$ADAPTER_SRC/other.rs"
(cd "$tmp/t" && git add -A && git commit -qm other)
run
check "PLANTED a library file that sql_binding_globs does not name (a library file is a binding module first)" 1 'other.rs: not named by settings.sql_binding_globs'

build_tree
tedit ci/arch/architecture.toml 's#^(sql_library_files = \[)$#\1\n  "rust-backend/crates/vezha-adapter-postgres/src/untracked.rs",#'
tedit ci/arch/architecture.toml 's#^(sql_binding_globs = \[)$#\1\n  "rust-backend/crates/vezha-adapter-postgres/src/untracked.rs",#'
printf 'pub struct Untracked;\n' >"$tmp/t/$ADAPTER_SRC/untracked.rs"
run
check "PLANTED a library file that git does not track" 1 'untracked.rs: settings.sql_library_files names a file that git does not track'

build_tree
tedit ci/arch/architecture.toml 's#^(sql_library_files = \[)$#\1\n  "rust-backend/crates/vezha-adapter-postgres/src/functions.rs",#'
run
check "PLANTED a library file listed twice" 1 'lists .*functions.rs twice'

build_tree
tedit ci/arch/architecture.toml 's#^(sql_library_files = \[)$#\1\n  "rust-backend/crates/vezha-adapter-postgres/src/*.rs",#'
run
check "PLANTED a glob in the library list" 1 'a library file is a concrete relative path'

build_tree
tedit ci/arch/architecture.toml '/^sql_library_files = \[/,/^\]/d'
run FAKE_EXTRA_SITE="diesel::define_sql_function $LIBFILE" FAKE_ONLY=prod
check "PLANTED the library list is emptied: nothing is exempt any more (the same binding is a site of the pin again)" 1 'functions.rs'

for plant in \
  'pub fn helper() -> i32 { 1 }|a free function with a body' \
  'fn main() {}|a free function with a body' \
  'pub const Q: &str = "SELECT id FROM users WHERE id = 1";|a string literal outside the typed declarations' \
  'pub const Q: &str = "hello";|a string literal outside the typed declarations' \
  'pub const Q: &[u8] = b"hello";|a string literal outside the typed declarations' \
  'impl QueryFragment<Pg> for Raw { fn walk_ast(&self) -> i32 { 1 } }|impl QueryFragment' \
  'pub trait Fmt { fn q(&self) -> String { format!("{}", 1) } }|macro `format!`' \
  'pub const Q: &str = include_str!("q.txt");|macro `include_str!`' \
  'macro_rules! sneaky { () => {} }|macro_rules!' \
  'pub mod inner { pub struct S; }|a `mod`' \
  'mod elsewhere;|a `mod`' \
  'pub static S: i32 = 1;|a `static`' \
  'extern "C" { pub fn f(); }|an `extern` item' \
  'pub unsafe fn danger() {}|`unsafe`' \
  'pub trait Danger { fn f(&self) { unsafe { } } }|`unsafe`' \
  'pub trait Nest { fn f(&self) { fn inner() {} } }|nested in a body' \
  'diesel::define_sql_function! { #[sql_name = "pg_sleep"] fn nap(a: Text) -> Text; }|settings.sql_dangerous_functions' \
  'diesel::define_sql_function! { fn lo_import(a: Text) -> Text; }|settings.sql_dangerous_functions' \
  'diesel::define_sql_function! { #[sql_name = "1) OR (true"] fn evil(a: Text) -> Text; }|not a plain \(schema-qualified\)' \
  'diesel::infix_operator!(Eq, " = ", backend: Pg);|not one of settings.sql_operator_tokens' \
  'diesel::postfix_operator!(Cast, "::text", Text, backend: Pg);|not one of settings.sql_operator_tokens' \
  'diesel::infix_operator!(Two, " ~ ", " = ", backend: Pg);|a second string literal'; do
  text=${plant%%|*}
  why=${plant#*|}
  build_tree
  printf '%s\n' "$text" >>"$tmp/t/$LIBFILE"
  run
  check "PLANTED in a library file: $text" 1 "functions.rs: line [0-9]+: .*($why)"
done

build_tree
printf '%s\n' 'diesel::define_sql_function! { #[sql_name = "pg_sleep"] fn nap(a: Text) -> Text; }' >>"$tmp/t/$LIBFILE"
run
check "PLANTED the exemption is void when the library is not declarations only: the run stops, it does not fall back to the pin" 1 'the exemption of the typed bindings from the pin is void'

build_tree
printf '%s\n' 'pub const BROKEN: &str = "unterminated;' >>"$tmp/t/$LIBFILE"
run
check "PLANTED a library file that cannot be read as Rust is not exempt (fails closed)" 1 'cannot be read as Rust'

build_tree
tedit ci/arch/architecture.toml 's#, "::jsonb"\]#]#'
run
check "PLANTED the cast token leaves the whitelist: the postfix_operator of the library has no allowed text any more" 1 'the operator text .::jsonb. is not one of settings.sql_operator_tokens'

# the integration of S-RAW-1 adds migrator.rs and diesel_migrations: they were not in the tree of S-RAW-0d, so they were not listed (the arch checker
# stops on a place that names no file and on an allowance for a crate the manifest does not name: s0d8, s0d8b, s0d8c of test-arch-gate.sh). The pin
# below makes the integration add what it must: once migrator.rs exists the config must carry the `diesel_migrations` allowance, and until then
# it must not. S-RAW-0f: migrator.rs is NOT a binding module (it holds no `define_sql_function!`: every declaration is in the library, one per
# SQL name), so it must NOT be listed in sql_binding_globs, and no binding macro may stand in it.
MIGRATOR=$ADAPTER_SRC/migrator.rs
listed_binding=$(grep -c "^ *\"$MIGRATOR\"," "$root/ci/arch/architecture.toml" || true)
listed_crate=$(awk '/^\[\[/ { insec = ($0 == "[[db_crate_allow]]"); adapter = 0 }
  insec && /^manifest = .*vezha-adapter-postgres\/Cargo.toml/ { adapter = 1 }
  insec && adapter && /^crates = / && /"diesel_migrations"/ { n++ }
  END { print n + 0 }' "$root/ci/arch/architecture.toml")
cases=$((cases + 1))
if [ -e "$root/$MIGRATOR" ]; then
  holds_binding=$(grep -cE '^[[:space:]]*(diesel::)?(define_sql_function|sql_function|infix_operator|prefix_operator|postfix_operator)!' "$root/$MIGRATOR" || true)
  if [ "$listed_binding" = 0 ] && [ "$listed_crate" -ge 1 ] && [ "$holds_binding" = 0 ]; then
    echo "ok: migrator.rs exists, holds no binding macro and is not a binding module, and the arch map allows diesel_migrations in [[db_crate_allow]] (S-RAW-0f)"
  else
    failures=$((failures + 1)); echo "FAIL: $MIGRATOR exists: ci/arch/architecture.toml must allow diesel_migrations in the [[db_crate_allow]] of the adapter (found $listed_crate), must not list it in settings.sql_binding_globs (found $listed_binding) and it must hold no binding macro (found $holds_binding): its declarations belong to the typed library"
  fi
else
  if [ "$listed_binding" = 0 ] && [ "$listed_crate" = 0 ]; then
    echo "ok: $MIGRATOR is not in the tree and is not listed (the integration that adds the file adds the diesel_migrations allowance)"
  else
    failures=$((failures + 1)); echo "FAIL: ci/arch/architecture.toml lists migrator.rs / diesel_migrations although $MIGRATOR is not in the tree (a place that does not exist is not authorised in advance)"
  fi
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

# -------------------------------------------------------------------------- S-RAW-12c: the readers that leave an answer unread
# diesel-async's `get_result` takes the first row and DROPS the stream, so the COMMIT of an autocommit write that the server refuses afterwards
# is never read (rust-backend/TESTING.md S-RAW-12 QA F-1, S-RAW-12b, S-RAW-7b, S-RAW-12c). The paths of that class are in the config like every
# other, canaried, and PINNED at ZERO sites in ci/baselines/sql-lint.txt: a new call anywhere is a new line, which the PR guard refuses.
S12C_PATHS="diesel_async::RunQueryDsl::get_result diesel_async::RunQueryDsl::load_stream diesel_async::SaveChangesDsl::save_changes diesel_async::UpdateAndFetchResults::update_and_fetch diesel::RunQueryDsl::get_result diesel::RunQueryDsl::load_iter diesel::SaveChangesDsl::save_changes diesel::query_dsl::UpdateAndFetchResults::update_and_fetch diesel_async::AsyncConnectionCore::load diesel::connection::LoadConnection::load diesel_async::methods::LoadQuery::internal_load diesel::query_dsl::LoadQuery::internal_load"
for p in $S12C_PATHS; do
  build_tree
  tedit ci/sql-lint/clippy.toml "/path = \"$p\"/d"
  run
  check "PLANTED S-RAW-12c: $p is removed from the config (the trap could come back unseen)" 1 "disallowed-methods does not list $p"
  build_tree
  run FAKE_OMIT_PATH="$p" FAKE_ONLY=canary
  check "PLANTED S-RAW-12c: the canary run does not report $p (a config clippy does not read, a path that no longer resolves)" 1 "did not report $p:"
done
build_tree
run FAKE_EXTRA_SITE="diesel_async::RunQueryDsl::get_result rust-backend/crates/vezha-adapter-postgres/src/new_reader.rs" FAKE_ONLY=prod
check "PLANTED S-RAW-12c: a NEW get_result in a NEW file (a (path, file) group the pin does not hold: the PR guard refuses the line)" 1 'new_reader.rs'
build_tree
run FAKE_EXTRA_SITE="diesel_async::RunQueryDsl::get_result rust-backend/crates/vezha-adapter-postgres/src/mcp_store.rs" FAKE_ONLY=prod
check "PLANTED S-RAW-12c: the trap put back in a file that holds none today (the audit row of an MCP call)" 1 'mcp_store.rs'
build_tree
run FAKE_EXTRA_SITE="diesel::RunQueryDsl::get_result rust-backend/crates/vezha-adapter-postgres/src/migrator.rs" FAKE_ONLY=prod
check "PLANTED S-RAW-12c: the blocking get_result (the migrator's connection wrapper) put back" 1 'migrator.rs'
# the committed pin holds NO site of the class, and the canary names every path of it (a canary line deleted would leave the path unreported only
# in the real run, which this fake cannot do: so the text of the canary is read here)
s12c_in_pin=$(grep -c -E 'RunQueryDsl::(get_result|load_stream|load_iter)|SaveChangesDsl::save_changes|UpdateAndFetchResults::update_and_fetch|AsyncConnectionCore::load|LoadQuery::internal_load|LoadConnection::load' "$root/ci/baselines/sql-lint.txt" || true)
if [ "$s12c_in_pin" = 0 ]; then
  cases=$((cases + 1)); echo "ok: the pin holds no get_result / load_stream / load_iter / save_changes / update_and_fetch site (S-RAW-12c: every reader is first_row)"
else
  failures=$((failures + 1)); cases=$((cases + 1)); echo "FAIL: ci/baselines/sql-lint.txt holds $s12c_in_pin site(s) of the S-RAW-12c class: convert them to FirstRow::first_row (the pin only shrinks)"
fi
s12c_uncanaried=""
for p in $S12C_PATHS; do
  rx=$(printf '%s' "$p" | sed -E 's/^(.*)::([a-z_]+)$/\1(<[^;]*>)?::\2([^a-z_]|$)/')
  grep -q -E -- "$rx" "$root/ci/sql-lint/canary-adapter.rs.in" || s12c_uncanaried="$s12c_uncanaried $p"
done
if [ -z "$s12c_uncanaried" ]; then
  cases=$((cases + 1)); echo "ok: the adapter canary uses every path of the S-RAW-12c class"
else
  failures=$((failures + 1)); cases=$((cases + 1)); echo "FAIL: the adapter canary does not use:$s12c_uncanaried"
fi

# -------------------------------------------------------------------------- S-RAW-12d: the evasion corpus (ci/sql-lint/corpus*.{txt,rs.in})
# One block per evasion shape of the readers that leave an answer unread, compiled by the run of the adapter canary and held against a table
# (the path clippy must report in the block, or nothing for a control). The fake cargo reports every shape as the table says; each case changes ONE
# thing. The table itself is guard code (the PR guard names an edit of it), and the checks below read it as data: the shapes this slice exists for
# are required rows, and no shape may be caught by neither layer.
build_tree
run
check "PASS S-RAW-12d: the corpus run answers every row of the table (the shapes compiled, reported or quiet as the table says)" 0 'sql-lint: corpus OK: [0-9]+ shapes compiled, [0-9]+ reported as the table says, [0-9]+ quiet as the table says'
for shape in s22 s22b s29 s01 s20 s34 s35 s06; do
  build_tree
  run FAKE_CORPUS_OMIT="$shape" FAKE_ONLY=canary
  check "PLANTED S-RAW-12d: the compiler stops reporting the corpus shape $shape (a hole in the ban, QF-1 of the S-RAW-12c QA was exactly this)" 1 "$shape \\(lines [0-9]+-[0-9]+\\): the compiler layer reports nothing"
done
for shape in s16 s19b c01 c03 c07; do
  build_tree
  run FAKE_CORPUS_EXTRA="$shape" FAKE_ONLY=canary
  check "PLANTED S-RAW-12d: the corpus shape $shape (a control, or a shape that this run does not compile) is reported" 1 "$shape \\(lines [0-9]+-[0-9]+\\): the compiler layer reports \\['diesel_async::RunQueryDsl::get_result'\\], the table says nothing"
done
build_tree
run FAKE_CORPUS_WRONG=s22 FAKE_ONLY=canary
check "PLANTED S-RAW-12d: a corpus shape is reported under ANOTHER path of the class (the ban of internal_load is the wrong path)" 1 's22 \(lines [0-9]+-[0-9]+\): the compiler layer reports'
build_tree
run FAKE_CORPUS_STRAY=1 FAKE_ONLY=canary
check "PLANTED S-RAW-12d: a reader is reported outside every block of the corpus" 1 'outside every block of the corpus'
build_tree
run FAKE_CORPUS_FILE=zz_other_file.rs FAKE_ONLY=canary
check "PLANTED S-RAW-12d: the corpus is not compiled at all (no report comes from its file): every shape that must be reported is missing" 1 'the compiler layer reports nothing'
build_tree
tedit ci/sql-lint/corpus.txt '/^s22b /d'
run
check "PLANTED S-RAW-12d: a block of the corpus source has no row in the table" 1 's22b: a block of the corpus source has no row in the table'
build_tree
printf 'zz99 - quiet\n' >>"$tmp/t/ci/sql-lint/corpus.txt"
run
check "PLANTED S-RAW-12d: a row of the table has no block in the corpus source" 1 'zz99: a row of the table has no block in the corpus source'
build_tree
tedit ci/sql-lint/corpus.txt 's#^(s20 +)([^ ]+)#\1manual:\2@scripts/ci/test-get-result-external-macros.sh#'
run
check "PLANTED S-RAW-12d QA: a manual: row names a shape that HAS a block in the corpus source (QA mutant 203: a hand-measured claim would hide a shape the run compiles)" 1 's20: a `manual:` row has a block in the corpus source'
build_tree
tedit ci/sql-lint/corpus-adapter.rs.in 's#^// SHAPE s29 #// SHAPE s29x #'
run
check "PLANTED S-RAW-12d: a marker is renamed (its row has no block, its block has no row)" 1 's29: a row of the table has no block in the corpus source'
build_tree
tedit ci/sql-lint/corpus-adapter.rs.in 's#^// SHAPE s29 #// SHAPE s22b #'
run
check "PLANTED S-RAW-12d QA: the same marker is in the corpus source twice (QA mutant 202: the duplicate check was never exercised)" 1 'the marker `// SHAPE s22b` is in the corpus source twice'
build_tree
tedit ci/sql-lint/corpus.txt 's#^(s22 +)[^ ]+ +named#\1- quiet#'
run
check "PLANTED S-RAW-12d: a shape is recorded as caught by NEITHER layer (a hole written into the table is not a pass)" 1 's22: NEITHER layer catches this shape'
build_tree
tedit ci/sql-lint/corpus.txt 's#^(c07 +)- +named#\1- quiet#'
run
check "PLANTED S-RAW-12d: the helper-builder shape under an uncompiled cfg is recorded as quiet in the text layer too" 1 'c07: NEITHER layer catches this shape'
build_tree
tedit ci/sql-lint/corpus.txt 's#^(c01 +)- +named#\1cfg:diesel_async::RunQueryDsl::get_result quiet#'
run
check "PLANTED S-RAW-12d QA: a shape behind a cfg that this run does not compile (a cfg: row) is recorded as quiet in the text layer (the NEITHER rule must read cfg rows too; QA mutant 201)" 1 'c01: NEITHER layer catches this shape'
build_tree
tedit ci/sql-lint/corpus.txt 's#^(s22 +)[^ ]+#\1diesel_async::RunQueryDsl::get_resul#'
run
check "PLANTED S-RAW-12d: a row names a path that is not in the reader class of the config" 2 'is not a path of the reader class of the config'
build_tree
tedit ci/sql-lint/corpus.txt 's#^(s01 +[^ ]+ +)named#\1maybe#'
run
check "PLANTED S-RAW-12d QA: the text column of a row is none of named, quiet, control (QA mutant 205: an unknown word would be read as quiet or named by the text layer)" 2 'the text column is `named`, `quiet` or `control`'
build_tree
tedit ci/sql-lint/corpus.txt 's#^(s17 +)- +control#\1diesel_async::RunQueryDsl::get_result control#'
run
check "PLANTED S-RAW-12d: a control row that names a compiler path" 2 'a `control` row has `-` in the compiler column'
build_tree
rm "$tmp/t/ci/sql-lint/corpus-adapter.rs.in"
run
check "PLANTED S-RAW-12d: the corpus source is gone (the guard stops, it does not compile nothing)" 1 'corpus-adapter.rs.in'
# S-RAW-12e (QF-5 of the S-RAW-12d QA): a trap cannot be recorded as a control, a `manual:` row names a proof that exists, the text column says what the block holds
build_tree
tedit ci/sql-lint/corpus.txt 's#^(s01 +)[^ ]+ +named#\1- control#'
run FAKE_ONLY=canary
check "PLANTED S-RAW-12e QF-5: a shape that names a reader (s01) is recorded as a CONTROL (the QA's c07 - control)" 1 's01: recorded as a control, and its block holds the reader word `get_result`'
build_tree
printf '\n// SHAPE zz2 a hidden trap recorded as a control\npub async fn zz2_hidden(c: &mut AsyncPgConnection) -> QueryResult<i64> {\n    w!().r#get_result::<i64>(c).await\n}\n' >>"$tmp/t/ci/sql-lint/corpus-adapter.rs.in"
printf 'zz2 - control\n' >>"$tmp/t/ci/sql-lint/corpus.txt"
run FAKE_ONLY=canary
check "PLANTED S-RAW-12e QF-5: a hidden shape behind a raw identifier is recorded as a control (the QA's zz2)" 1 'zz2: recorded as a control, and its block holds the reader word `get_result`'
build_tree
printf '\n// SHAPE zz3 a control whose block names a reader only in a comment\n// the old call was w!().get_result::<i64>(c)\npub async fn zz3_control(c: &mut AsyncPgConnection) -> QueryResult<usize> {\n    w!().execute(c).await\n}\n' >>"$tmp/t/ci/sql-lint/corpus-adapter.rs.in"
printf 'zz3 - control\n' >>"$tmp/t/ci/sql-lint/corpus.txt"
run FAKE_ONLY=canary
check "PLANTED S-RAW-12e QF-5 (QA-style mutant 182): a control block that holds the reader word only in a COMMENT is refused (the strict reading)" 1 'zz3: recorded as a control, and its block holds the reader word `get_result` \(even in a comment\)'
build_tree
tedit ci/sql-lint/corpus.txt 's#^(s17 +)- +control#\1- named#'
run FAKE_ONLY=canary
check "PLANTED S-RAW-12e QF-5: the table says the text scan names a block that holds no reader word" 1 's17: the table says the text scan names it, and its block holds no reader word in code'
build_tree
tedit ci/sql-lint/corpus.txt 's#^(s01 +[^ ]+ +)named#\1quiet#'
run FAKE_ONLY=canary
check "PLANTED S-RAW-12e QF-5: the table says the text scan leaves quiet a block that holds a reader word" 1 's01: the table says the text scan leaves it quiet, and its block holds the reader word `get_result`'
build_tree
tedit ci/sql-lint/corpus.txt 's#^(c06 +test:[^ ]+ +)named#\1quiet#'
run FAKE_ONLY=canary
check "PLANTED S-RAW-12e QF-5: a test: shape (compiled by a test target only) is recorded as quiet in the text layer: no production layer sees it" 1 'c06: NEITHER layer catches this shape'
build_tree
printf 'z99 manual:diesel_async::RunQueryDsl::get_result named\n' >>"$tmp/t/ci/sql-lint/corpus.txt"
run FAKE_ONLY=canary
check "PLANTED S-RAW-12e QF-5: a manual: row without a proof (the QA's made-up z99)" 2 'a `manual:` row names its proof'
build_tree
printf 'z99 manual:diesel_async::RunQueryDsl::get_result@scripts/ci/check-sql-lint.sh quiet\n' >>"$tmp/t/ci/sql-lint/corpus.txt"
run FAKE_ONLY=canary
check "PLANTED S-RAW-12e QF-5: a manual: row whose proof is not a script of the guarded family test-get-result-*" 2 'a `manual:` row names its proof'
build_tree
printf 'z99 manual:diesel_async::RunQueryDsl::get_result@scripts/ci/test-get-result-nothing.sh quiet\n' >>"$tmp/t/ci/sql-lint/corpus.txt"
run FAKE_ONLY=canary
check "PLANTED S-RAW-12e QF-5: a manual: row whose proof script does not exist" 1 'z99: the proof scripts/ci/test-get-result-nothing.sh of this `manual:` row does not exist'
build_tree
printf 'z99 manual:diesel_async::RunQueryDsl::get_result@scripts/ci/test-get-result-scan-mutants.sh quiet\n' >>"$tmp/t/ci/sql-lint/corpus.txt"
run FAKE_ONLY=canary
check "PLANTED S-RAW-12e QF-5: a manual: row whose proof script exists and says nothing about the shape" 1 'z99: the proof scripts/ci/test-get-result-scan-mutants.sh of this `manual:` row does not name the shape'
build_tree
rm "$tmp/t/scripts/ci/test-get-result-external-macros.sh"
run FAKE_ONLY=canary
check "PLANTED S-RAW-12e QF-5: the proof script of the real rows x01 and x02 is gone" 1 'x01: the proof scripts/ci/test-get-result-external-macros.sh of this `manual:` row does not exist'
build_tree
printf '%s\n' '#!/usr/bin/env bash' 'exit 0' >"$tmp/t/scripts/ci/test-get-result-external-macros.sh"
run FAKE_ONLY=canary
check "PLANTED S-RAW-12e QF-5: the proof script is gutted so that it no longer names x01 (the row is a claim nobody runs)" 1 'x01: the proof scripts/ci/test-get-result-external-macros.sh of this `manual:` row does not name the shape'
# the words of the corpus check are the words of the text scan (the two lists are kept by hand: this case compares them)
words_rc=0
cat >"$tmp/words.py" <<'PY'
import importlib.util
import re
import sys

root = sys.argv[1]
spec = importlib.util.spec_from_file_location("sql_lint", root + "/scripts/ci/sql_lint.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
source = open(root + "/rust-backend/crates/vezha-adapter-postgres/tests/get_result_on_writes.rs", encoding="utf-8").read()


def rust_list(name):
    body = re.search(rf"const {name}: &\[&str\] = &\[(.*?)\];", source, re.S).group(1)
    return re.findall(r'"([A-Za-z_]+)"', body)


rust = sorted(rust_list("READERS") + rust_list("READER_TRAITS"))
python = sorted(module.CORPUS_TEXT_WORDS)
if rust != python:
    sys.exit(f"the words differ: the text scan has {rust}, sql_lint.py has {python}")
print("same words:", rust)
PY
words_out=$(python3 -I "$tmp/words.py" "$root" 2>&1) || words_rc=$?
cases=$((cases + 1))
if [ "$words_rc" = 0 ]; then
  echo "ok: CORPUS_TEXT_WORDS of sql_lint.py are the READERS and READER_TRAITS of the text scan"
else
  failures=$((failures + 1)); echo "FAIL: $words_out"
fi
# the table, read as data: the shapes of this slice are rows, the three internal_load rows name the path, the controls are controls
s12d_rows_ok=1
for id in s22 s22b s22c s29 s35 s36 s06 s07 t01 t02 c07 x01 x02; do
  grep -q -E "^$id +" "$root/ci/sql-lint/corpus.txt" || { s12d_rows_ok=0; echo "FAIL: corpus.txt has no row for $id"; }
done
grep -q -E '^s22 +diesel_async::methods::LoadQuery::internal_load +named' "$root/ci/sql-lint/corpus.txt" || s12d_rows_ok=0
grep -q -E '^s22b +diesel_async::methods::LoadQuery::internal_load +named' "$root/ci/sql-lint/corpus.txt" || s12d_rows_ok=0
grep -q -E '^s29 +diesel::query_dsl::LoadQuery::internal_load +named' "$root/ci/sql-lint/corpus.txt" || s12d_rows_ok=0
for id in s17 s18 s18b s19 s19b; do
  grep -q -E "^$id +- +control" "$root/ci/sql-lint/corpus.txt" || s12d_rows_ok=0
done
# S-RAW-12e: the shapes of QF-1 are rows (the compiled ones `n`, their copies under a cfg that no configuration compiles `w`), a `w` row is `- named`, the residual is a row
for id in n23 n24 n25 n26 n27 n28 n29 n30 n31 n32 n33 n34 w23 w24 w25 w26 w27 w28 w29 w33 w34 w35 r01; do
  grep -q -E "^$id +" "$root/ci/sql-lint/corpus.txt" || { s12d_rows_ok=0; echo "FAIL: corpus.txt has no row for $id"; }
done
if [ "$(grep -c -E '^w[0-9]+ +- +named' "$root/ci/sql-lint/corpus.txt")" -lt 13 ]; then s12d_rows_ok=0; echo "FAIL: corpus.txt has fewer than 13 rows of uncompiled-cfg copies (w, - named)"; fi
if [ "$s12d_rows_ok" = 1 ]; then
  cases=$((cases + 1)); echo "ok: corpus.txt holds the rows of S-RAW-12d (the internal_load shapes name their path, the controls are controls)"
else
  failures=$((failures + 1)); cases=$((cases + 1)); echo "FAIL: corpus.txt lost a row that S-RAW-12d requires"
fi
s12d_shapes=$(grep -c -E '^// SHAPE ' "$root/ci/sql-lint/corpus-adapter.rs.in")
if [ "$s12d_shapes" -ge 92 ]; then
  cases=$((cases + 1)); echo "ok: the corpus source holds $s12d_shapes shapes (50 at S-RAW-12d, 92 at S-RAW-12e: the 42 shapes of the QF-1 of the S-RAW-12d QA, the uncompiled-cfg copies among them)"
else
  failures=$((failures + 1)); cases=$((cases + 1)); echo "FAIL: the corpus source holds $s12d_shapes shapes, fewer than the 92 of S-RAW-12e (a shape was deleted from the permanent suite)"
fi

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

build_tree
mkdir -p "$tmp/t/rust-backend/crates/vezha-adapter-postgres/tests"
echo "fn main() {}" >"$tmp/t/rust-backend/crates/vezha-adapter-postgres/tests/zz_sql_lint_corpus.rs"
run
check "PLANTED S-RAW-12d: a corpus file that exists before the run (a committed file of that name would shadow the generated one)" 1 'exists before the run'
build_tree
run FAKE_RC_MODE=canary
check "PLANTED S-RAW-12d: a canary run that fails leaves no corpus file behind" 1 'did not finish'
no_canary_left && { cases=$((cases + 1)); echo "ok: a failed canary run leaves no corpus file behind"; } || { failures=$((failures + 1)); cases=$((cases + 1)); echo "FAIL: the corpus file was left after a failed canary run"; }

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

# =================================================================================================================== S-RAW-0e
# The third QA round (rust-backend/TESTING.md `## VEZHA-29 S-RAW-0d QA`) found raw SQL past both gates; the guard now closes what a gate can close.
# Each case below is the plant of a finding (or of a mutant that the first 93 cases left alive) turned into a case that must be red.

# ----------------------------------------------------------------------------------- finding 1: the production configurations
EXTRA_NEW="tokio_postgres::Client::query rust-backend/crates/vezha-backend/src/new_module.rs"
for cfg in dev-gnu release-gnu dev-musl-x86_64 release-musl-x86_64 dev-musl-aarch64 release-musl-aarch64; do
  build_tree
  run FAKE_EXTRA_SITE="$EXTRA_NEW" FAKE_EXTRA_SITE_RUN="$cfg" FAKE_ONLY=prod
  check "PLANTED a raw call that only the $cfg run reports (cfg(not(debug_assertions)) / cfg(target_env = \"musl\") / cfg(target_arch = \"aarch64\") code)" 1 'new_module.rs'
done

build_tree
run FAKE_SITE_ONLY_IN=release-musl-aarch64 FAKE_ONLY=prod
check "PASS the sites of the pin reported by ONE configuration only (the union of the six runs is compared, a site is counted once)" 0 'check-sql-lint: OK'

build_tree
run FAKE_RC_RUN=release-musl-aarch64
check "PLANTED the last production configuration does not compile (a cross toolchain that is not there): fails closed" 1 'did not finish'
no_canary_left && { cases=$((cases + 1)); echo "ok: a failure of a cross run leaves no canary behind"; } || { failures=$((failures + 1)); cases=$((cases + 1)); echo "FAIL: a canary file was left after a failed cross run"; }

build_tree
rmdir "$tmp/sysroot/lib/rustlib/aarch64-unknown-linux-musl"
run
check "PLANTED the std of aarch64-unknown-linux-musl is not installed (the configuration would not be checked at all)" 1 'std of aarch64-unknown-linux-musl is not installed'
build_tree
rmdir "$tmp/sysroot/lib/rustlib/x86_64-unknown-linux-musl"
run
check "PLANTED the std of x86_64-unknown-linux-musl is not installed" 1 'std of x86_64-unknown-linux-musl is not installed'

build_tree
run
if [ "$(sort -u "$tmp/cargo.log.cc")" = "musl-gcc aarch64-linux-gnu-gcc" ]; then
  cases=$((cases + 1)); echo "ok: the C compilers of the musl build scripts default to musl-gcc and aarch64-linux-gnu-gcc"
else
  failures=$((failures + 1)); cases=$((cases + 1)); echo "FAIL: the cargo calls did not see CC_x86_64_unknown_linux_musl=musl-gcc CC_aarch64_unknown_linux_musl=aarch64-linux-gnu-gcc:"; sed 's/^/    | /' "$tmp/cargo.log.cc"
fi
build_tree
run CC_aarch64_unknown_linux_musl=zig-cc-aarch64 CC_x86_64_unknown_linux_musl=zig-cc-x86
if [ "$(sort -u "$tmp/cargo.log.cc")" = "zig-cc-x86 zig-cc-aarch64" ]; then
  cases=$((cases + 1)); echo "ok: a C compiler chosen by the caller is kept"
else
  failures=$((failures + 1)); cases=$((cases + 1)); echo "FAIL: the caller's CC_* was not kept:"; sed 's/^/    | /' "$tmp/cargo.log.cc"
fi

build_tree
run FAKE_EXPANSION=crates/vezha-backend/src/macro_user.rs FAKE_EXPANSION_SITES=3 FAKE_ONLY=prod
check "PLANTED a macro_rules! with one raw call, INVOKED three times: three sites, not one (the span of every hit is the definition)" 1 "$(awk '!/^#/ && NF >= 3 { n += $1; g++ } END { printf "%d sites in %d", n + 3, g + 1 }' "$root/ci/baselines/sql-lint.txt")"

# --------------------------------------------------------------------------------- finding 2: diesel's hidden macros, the allow-list
build_tree
run FAKE_DATA=crates/vezha-backend/src/queries.sql FAKE_DATA_RUN=release-musl-aarch64 FAKE_ONLY=prod
check "PLANTED a .sql file that ONLY the release musl aarch64 run compiles in (include_str! under cfg(not(debug_assertions))): judged like any other" 1 'queries.sql: a file that is not a .rs and that a PRODUCTION target compiles in'

for mode in hidden user foreign inner-foreign renamed; do
  build_tree
  run FAKE_MACRO_OUTER="$mode" FAKE_ONLY=prod
  check "PLANTED a hit inside a diesel-defined expansion whose OUTERMOST macro is not on the closed list ($mode): a site of the pin, not ignored" 1 'AstPass::push_sql'
done

build_tree
run FAKE_DIESEL_EXPANSION=1 FAKE_ONLY=prod
check "PASS another hit inside an invocation of an allowed macro that the pin holds (ignored, no new invocation)" 0 'check-sql-lint: OK'

build_tree
run FAKE_MACRO_NESTED=1 FAKE_ONLY=prod
check "PASS a hit in the real nested chain of an operator macro (__diesel_operator_body! inside infix_operator!): the OUTERMOST macro is judged" 0 'check-sql-lint: OK'

build_tree
run FAKE_EXTRA_SITE="diesel::__diesel_infix_operator $LIBFILE" FAKE_ONLY=prod
check "PLANTED the hidden operator macro in the library file (the exemption of the library covers the typed-binding macros, not this one)" 1 '__diesel_infix_operator'

build_tree
run FAKE_MACRO_EXTRA="diesel_derives::table_proc rust-backend/crates/vezha-adapter-postgres/src/schema.rs" FAKE_ONLY=prod
check "PLANTED one more invocation of an allowed macro (table!) than ci/baselines/sql-macros.txt pins" 1 'ignored diesel macros'

build_tree
run FAKE_MACRO_EXTRA="diesel::infix_operator rust-backend/crates/vezha-backend/src/http/alerts.rs" FAKE_ONLY=prod
check "PLANTED an allowed macro invoked in a file the pin does not list" 1 'ignored diesel macros'

build_tree
run FAKE_MACRO_DROP="diesel_derives::table_proc rust-backend/crates/vezha-adapter-postgres/src/schema.rs" FAKE_ONLY=prod
check "PLANTED an invocation of an allowed macro is gone while the pin records it (no slack: refresh in the same change)" 1 'ignored diesel macros'

build_tree
rm "$tmp/t/ci/baselines/sql-macros.txt"
run
check "PLANTED the pin of the ignored macros is missing (fails closed)" 2 'cannot be read|No such file|no such'

build_tree
run FAKE_EXTERNAL_HIT=1 FAKE_ONLY=prod
check "PLANTED a report in a source outside the repository (a registry crate) stops the run" 2 'a hit in a source outside the repository'

build_tree
run FAKE_KIND_MISMATCH=1 FAKE_ONLY=prod
check "PLANTED a disallowed_types report that says it is a method" 2 'says .method.'

build_tree
run FAKE_CONFIG_FILE_REPORT=1 FAKE_ONLY=prod
check "PLANTED a report on ci/sql-lint/clippy.toml itself" 2 'reports on clippy.toml itself'

build_tree
tedit ci/sql-lint/clippy.toml '/path = "diesel::__diesel_infix_operator"/d'
run
check "PLANTED the hidden operator macro leaves the config (the compiler stops reporting a direct use)" 1 'disallowed-macros does not list diesel::__diesel_infix_operator'

build_tree
run FAKE_OMIT_PATH=diesel::__diesel_infix_operator FAKE_ONLY=canary
check "PLANTED the canary does not report the hidden operator macro" 1 'did not report diesel::__diesel_infix_operator'

build_tree
grep -v '__diesel_operator_body' "$(ls -d "$tmp"/cargo-home/registry/src/index-fake/diesel-[0-9]*/src)/lib.rs" >"$tmp/lib.rs.new"
cp "$tmp/lib.rs.new" "$(ls -d "$tmp"/cargo-home/registry/src/index-fake/diesel-[0-9]*/src)/lib.rs"
run
check "PLANTED a hidden macro of clippy.toml is no longer defined in the pinned diesel (an upgrade renamed it: the entry would guard nothing)" 1 'the hidden macro .__diesel_operator_body. listed in clippy.toml is no longer defined'

# ------------------------------------------------------------------- finding 4: the typed library is pinned BY BINDING NAME
build_tree
run
pinned_n=$(grep -vc '^#' "$root/ci/baselines/sql-library.txt")
printf '%s\n' "$out" | grep -q "library pin OK: $pinned_n bindings equal ci/baselines/sql-library.txt" \
  && { cases=$((cases + 1)); echo "ok: the $pinned_n declared bindings of the library (S-RAW-0f: every binding of the adapter, one per SQL name) equal the pin"; } \
  || { failures=$((failures + 1)); cases=$((cases + 1)); echo "FAIL: the library pin line ($pinned_n bindings) is missing from the output"; }

build_tree
printf '%s\n' 'diesel::define_sql_function! { fn pg_my_new_function(value: Text) -> Text; }' >>"$tmp/t/$LIBFILE"
run
check "PLANTED a NEW binding in the library file (a plain, harmless name): counted as zero by both gates, but not in the pin by name" 1 'not the pinned library'
build_tree
printf '%s\n' 'diesel::define_sql_function! { fn pg_my_new_function(value: Text) -> Text; }' >>"$tmp/t/$LIBFILE"
run
check "PLANTED the new binding is named in the output (+ line)" 1 '\+ .*functions.rs \| define_sql_function \| pg_my_new_function \| pg_my_new_function'

build_tree
tedit "$LIBFILE" 's/fn hashtext\(value: Text\) -> Integer;/fn hashtext(value: Text) -> BigInt;/'
run
check "PLANTED a binding whose RESULT type changed" 1 'not the pinned library'

build_tree
tedit "$LIBFILE" 's#(fn pg_advisory_lock\(key: BigInt\) -> Void;)#\1\n}\ndiesel::define_sql_function! {\n    fn pg_advisory_lock_shared(key: BigInt) -> Void;#'
run
check "PLANTED a binding added between two others" 1 'pg_advisory_lock_shared'

build_tree
printf '%s\n' 'diesel::define_sql_function! { fn pg_other_function() -> Bool; }' >>"$tmp/t/$ADAPTER_SRC/tx.rs"
run FAKE_EXTRA_SITE="diesel::define_sql_function $ADAPTER_SRC/tx.rs" FAKE_ONLY=prod
check "PLANTED a binding in tx.rs, which is no binding module since S-RAW-0f (the compiler guard counts it as a site of the pin)" 1 'diesel::define_sql_function .*src/tx.rs'
build_tree
tedit ci/arch/architecture.toml 's#^(sql_binding_globs = \[)$#\1\n  "rust-backend/crates/vezha-adapter-postgres/src/channels.rs",#'
printf '%s\n' 'diesel::define_sql_function! { fn pg_other_function() -> Bool; }' >>"$tmp/t/$ADAPTER_SRC/channels.rs"
run
check "PLANTED a binding in channels.rs after the map lists it as a binding module that is NOT a library file (the pin by name covers every binding module)" 1 'not the pinned library'

build_tree
printf '%s\n' 'x/y.rs | define_sql_function | ghost | ghost |  | ( ) - > Bool' >>"$tmp/t/ci/baselines/sql-library.txt"
run
check "PLANTED the pin names a binding that no file declares any more" 1 '\- x/y.rs \| define_sql_function \| ghost'

build_tree
rm "$tmp/t/ci/baselines/sql-library.txt"
run
check "PLANTED the library pin is missing (fails closed)" 1 'sql-library.txt cannot be read'

for fn in ts_stat setval pg_notify pg_advisory_unlock_all; do
  build_tree
  printf '%s\n' "diesel::define_sql_function! { fn $fn(value: Text) -> Text; }" >>"$tmp/t/$LIBFILE"
  run
  check "PLANTED a binding of $fn (QA finding 4 of round 3: it passed and was counted as zero)" 1 "$fn.*settings.sql_dangerous_functions"
done

# --refresh rewrites the three pins from the files
build_tree
rc=0
out=$(cd "$tmp/t" && env PATH="$tmp/bin:$PATH" CARGO_HOME="$tmp/cargo-home" FAKE_CARGO_LOG="$tmp/cargo.log" FAKE_HELPER="$here/test_sql_lint_fake.py" FAKE_REPO="$tmp/t" FAKE_TARGET="$tmp/target" FAKE_SYSROOT="$tmp/sysroot" bash scripts/ci/check-sql-lint.sh --refresh 2>&1) || rc=$?
check "PASS --refresh also rewrites the pin of the ignored macros and the library pin" 0 'wrote .*sql-library.txt'
for pin in sql-macros.txt sql-library.txt; do
  if diff <(grep -v '^#' "$tmp/t/ci/baselines/$pin" | sort) <(grep -v '^#' "$root/ci/baselines/$pin" | sort) >/dev/null; then
    cases=$((cases + 1)); echo "ok: the refreshed $pin equals the committed one"
  else
    failures=$((failures + 1)); cases=$((cases + 1)); echo "FAIL: --refresh changed $pin although the tree is the committed one"
  fi
done

build_tree
printf '%s\n' 'diesel::define_sql_function! { fn pg_my_new_function(value: Text) -> Text; }' >>"$tmp/t/$LIBFILE"
rc=0
out=$(cd "$tmp/t" && env PATH="$tmp/bin:$PATH" CARGO_HOME="$tmp/cargo-home" FAKE_CARGO_LOG="$tmp/cargo.log" FAKE_HELPER="$here/test_sql_lint_fake.py" FAKE_REPO="$tmp/t" FAKE_TARGET="$tmp/target" FAKE_SYSROOT="$tmp/sysroot" bash scripts/ci/check-sql-lint.sh --refresh 2>&1) || rc=$?
check "PASS --refresh takes a new binding into the pin (the diff of the file is what the owner reviews)" 0 'wrote .*sql-library.txt'
grep -q 'pg_my_new_function' "$tmp/t/ci/baselines/sql-library.txt" \
  && { cases=$((cases + 1)); echo "ok: the refreshed library pin holds the new binding"; } \
  || { failures=$((failures + 1)); cases=$((cases + 1)); echo "FAIL: the refreshed library pin lacks the new binding"; }

# ---------------------------------------------------------------- the reader of the library files (findings 6 and 9: shapes and mutants)
rc=0
out=$(python3 -I "$here/test_sql_lint_lexer.py" "$root/scripts/ci/sql_lint.py" "$root/ci/arch/architecture.toml" 2>&1) || rc=$?
check "the reader of the library files flags every shape of the third QA round (trailing line feed, const blocks, alias impl, macro_rules!, deny-list names) and passes the controls" 0 'cases, 0 unexpected'

# ------------------------------------------------------------- finding 9: what the 30 mutants of the QA left alive (one case each)
build_tree
run CARGO_ENCODED_RUSTFLAGS=--cap-lints=allow
check "PLANTED CARGO_ENCODED_RUSTFLAGS in the environment (the encoded form of RUSTFLAGS)" 1 'CARGO_ENCODED_RUSTFLAGS is set'

build_tree
tedit ci/arch/architecture.toml 's#"rust-backend/crates/vezha-adapter-postgres/src/functions.rs",#"rust-backend/crates/vezha-adapter-postgres/src/../src/functions.rs",#'
run
check "PLANTED a library path with a .. segment" 1 'a library file is a concrete relative path'

build_tree
printf '%s\n' 'diesel::define_sql_function! { #[sql_name = "pg_catalog.pg_sleep"] fn nap(a: Double) -> Void; }' >>"$tmp/t/$LIBFILE"
run
check "PLANTED the deny-list is applied to the part after the schema qualifier (pg_catalog.pg_sleep)" 1 'pg_catalog.pg_sleep.*sql_dangerous_functions'

build_tree
printf '%s\n' 'diesel::define_sql_function! { #[sql_name = "Now"] fn now_upper() -> Timestamptz; }' >>"$tmp/t/$LIBFILE"
run
check "PLANTED an upper-case sql_name" 1 'sql_name .Now. is not a plain'

build_tree
printf '%s\n' 'diesel::define_sql_function! { #[sql_name = r"pg_reload_conf' '"] fn rc() -> Bool; }' >>"$tmp/t/$LIBFILE"
run
check "PLANTED a raw-string sql_name with a trailing line feed (the QA finding 6a: the old reader took it for a plain name)" 1 'is not a plain'

build_tree
printf '%s\n' '#[doc = r#"one " quote"#]' 'pub struct Documented;' >>"$tmp/t/$LIBFILE"
run
check "PASS a raw string with quotes in a doc attribute (a raw string ends at its own hashes)" 0 'library OK'

build_tree
run FAKE_CANARY_FILE=other_file.rs FAKE_ONLY=canary
check "PLANTED the canary reports come from another file than the generated canary (a hit in real code is no proof the config reads)" 1 'did not report'

build_tree
printf '\n[[package]]\nname = "diesel"\nversion = "1.4.8"\n' >>"$tmp/t/rust-backend/Cargo.lock"
run
check "PLANTED two versions of an inventoried crate in the lock (the inventory reads one)" 1 'diesel: 2 versions in the lock'

build_tree
pair=$(awk '$1 !~ /^#/ && $3 ~ /^safe:/ { print $1 " " $2; exit }' "$tmp/t/ci/sql-lint/inventory.txt")
tedit ci/sql-lint/inventory.txt "s/^(${pair% *} ${pair#* } )safe:.*/\\1listed/"
run
check "PLANTED an inventory entry pinned listed that no path of the config ends in" 1 "pinned .listed. but no path of clippy.toml"

build_tree
tedit ci/sql-lint/clippy.toml "s#^( *\\{ path = \"$P1\".*)\$#\\1\\n\\1#"
run
check "PLANTED a path listed twice in the config" 1 "lists $P1 twice"

build_tree
run FAKE_DATA="crates/vezha-backend/src/with space.sql" FAKE_ONLY=prod
check "PLANTED a data file with a space in its path (rustc writes it as 'with\\ space' in the dep-info: one path, not two)" 1 'with space\.sql: a file that is not a .rs'

build_tree
python3 -I "$here/test_sql_lint_fake.py" canary-backend "$tmp/t" "$tmp/target" >"$tmp/cb.json"
python3 -I "$here/test_sql_lint_fake.py" canary-adapter "$tmp/t" "$tmp/target" >"$tmp/ca.json"
tedit ci/sql-lint/clippy.toml '/path = "nix::unistd::execv"/d'
rc=0
out=$(cd "$tmp/t" && python3 -I scripts/ci/sql_lint.py canary ci/sql-lint/clippy.toml "$tmp/cb.json" "$tmp/ca.json" 2>&1) || rc=$?
check "PLANTED NOT_CANARIED names a path the config no longer lists (a stale exemption of the canary)" 1 'NOT_CANARIED names nix::unistd::execv'

echo
echo "test-check-sql-lint: $cases cases, $planted planted failures went red as expected, $failures unexpected"
if [ "$failures" -ne 0 ]; then
  echo "test-check-sql-lint: FAILED" >&2
  exit 1
fi
echo "test-check-sql-lint: OK"
