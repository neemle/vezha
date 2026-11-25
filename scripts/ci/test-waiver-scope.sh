#!/usr/bin/env bash
# Self-test of scripts/ci/check-waiver-scope.sh and the scope-plan / scope-compare commands of scripts/ci/baseline.py
# (VEZHA-224 / VEZHA-191 QA-fix batch, finding F1: the scope claim of a waiver is not checked by the audit gate).
#
#   test-waiver-scope.sh
#
# Runs the REAL check-waiver-scope.sh in a copy of the script tree inside a mktemp directory (removed on exit) against a
# FAKE `cargo` that answers `cargo tree -i <crate>@<version> --target <triple>` from fixture files (no network, no
# compile), and checks that the script
#   - passes when the crate is in exactly the declared targets (and for `none`: in no target),
#   - FAILS on a wrong triple, on an extra target, on a stale declaration (declared target without the crate, the crate
#     gone from every declared target), on `none` with the crate present,
#   - FAILS on a waiver without Scope-targets, a malformed one, an unknown triple, a crate that is in the lockfile twice or
#     not at all, a failing `cargo tree` (not read as "absent"), and a workflow that names a target outside the list,
#   - calls cargo tree with --locked, --features, --target, -i crate@version and --manifest-path,
# and, last, that the COMMITTED ci/baselines/audit-agent.txt declares the claims of its prose (windows, linux, none) and
# passes against a fake cargo built from exactly those claims.
# Needs bash, python3, coreutils. Exit 0 when every case behaves as expected.
# shellcheck disable=SC2016
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
failures=0
pass() { echo "ok   $1"; }
fail() { echo "FAIL $1" >&2; failures=$((failures + 1)); }

WIN="x86_64-pc-windows-msvc, x86_64-pc-windows-gnu"
WIN_LIST="x86_64-pc-windows-msvc x86_64-pc-windows-gnu"

# The fake tool: `cargo tree ... --target T -i crate@ver ...` prints $FAKE_DIR/tree/<crate>.<T> when that file exists
# (the crate is in the graph), else "warning: nothing to print." on stderr (exit 0, like cargo); $FAKE_DIR/fail-<T> makes
# it exit 101. Every call is appended to $FAKE_DIR/calls.
mkdir -p "$tmp/bin"
cat >"$tmp/bin/cargo" <<'EOF'
#!/usr/bin/env bash
[ "${1:-}" = tree ] || { echo "fake cargo: unexpected $*" >&2; exit 99; }
echo "$*" >>"$FAKE_DIR/calls"
target="" spec=""
while [ $# -gt 0 ]; do
  case "$1" in
    --target) target=$2; shift ;;
    -i) spec=$2; shift ;;
  esac
  shift
done
crate=${spec%@*}
if [ -f "$FAKE_DIR/fail-$target" ]; then echo "error: fake cargo tree failure on $target" >&2; exit 101; fi
if [ -f "$FAKE_DIR/tree/$crate.$target" ]; then cat "$FAKE_DIR/tree/$crate.$target"; else echo "warning: nothing to print." >&2; fi
exit 0
EOF
chmod +x "$tmp/bin/cargo"

# fresh: a copy of the script and its helper, an agent lockfile with demo 1.0.0, a workflow naming one shipped target
fresh() {
  rm -rf "$tmp/t" "$tmp/fake"
  mkdir -p "$tmp/t/scripts/ci" "$tmp/t/ci/baselines" "$tmp/t/agent" "$tmp/t/.github/workflows" "$tmp/fake/tree"
  cp "$root/scripts/ci/check-waiver-scope.sh" "$root/scripts/ci/baseline.py" "$tmp/t/scripts/ci/"
  printf '[[package]]\nname = "demo"\nversion = "1.0.0"\n\n[[package]]\nname = "other"\nversion = "2.0.0"\n' >"$tmp/t/agent/Cargo.lock"
  printf '[package]\nname = "vezha-agent"\n' >"$tmp/t/agent/Cargo.toml"
  printf 'jobs:\n  build:\n    steps:\n      - run: cargo build --target x86_64-pc-windows-msvc\n' >"$tmp/t/.github/workflows/ci.yml"
}

# present CRATE VERSION TRIPLE...: the crate is in the dependency graph of these targets
present() {
  local crate=$1 version=$2 t
  shift 2
  for t in "$@"; do printf '%s v%s\n└── vezha-agent v0.8.35 (/work/agent)\n' "$crate" "$version" >"$tmp/fake/tree/$crate.$t"; done
}

# record SCOPE-TARGETS-VALUE: a waiver record; an empty value leaves the Scope-targets line out
record() {
  echo "# Waiver: W-SCOPE-1"
  echo "# Scope: text"
  [ -n "$1" ] && echo "# Scope-targets: $1"
  echo "# Rationale: text"
  echo "# Risk: text"
  echo "# Controls: text"
  echo "# Expires: 2099-01-01"
  echo "# Approval: owner standing delegation, see the Record comment"
  echo "# Record: 00000000-0000-4000-8000-000000000003"
  echo "# Follow-up: text"
}
setbase() { cat >"$tmp/t/ci/baselines/audit-agent.txt"; }

scope() { # scope EXPECT_RC LABEL [grep pattern of the output]
  local expect=$1 label=$2 pattern=${3:-} rc=0
  FAKE_DIR="$tmp/fake" PATH="$tmp/bin:$PATH" bash "$tmp/t/scripts/ci/check-waiver-scope.sh" >"$tmp/out" 2>&1 || rc=$?
  if [ "$rc" -ne "$expect" ]; then
    fail "$label (exit $rc, wanted $expect)"
    sed 's/^/     | /' "$tmp/out" >&2
  elif [ -n "$pattern" ] && ! grep -q -E -- "$pattern" "$tmp/out"; then
    fail "$label (exit ok, output lacks /$pattern/)"
    sed 's/^/     | /' "$tmp/out" >&2
  else
    pass "$label"
  fi
}

# ---------------------------------------------------------------- the claim matches cargo tree
fresh
{ record "$WIN; features=enigo"; echo "RUSTSEC-2026-0001 demo"; } | setbase
# shellcheck disable=SC2086
present demo 1.0.0 $WIN_LIST
scope 0 "declared targets = targets with the crate: passes" "OK: the scope of 1 waiver"

fresh
{ record "none"; echo "RUSTSEC-2026-0001 demo"; } | setbase
scope 0 "none, and the crate is in no target: passes" "OK: the scope of 1 waiver"

fresh
{ record "$WIN; features=enigo"; echo "RUSTSEC-2026-0001 demo"; echo "RUSTSEC-2026-0002 demo"; } | setbase
# shellcheck disable=SC2086
present demo 1.0.0 $WIN_LIST
scope 0 "two advisories of one crate under one record: passes (checked once)" "OK: the scope of 1 waiver"
if [ "$(grep -c -- '--target x86_64-pc-windows-msvc' "$tmp/fake/calls")" = 1 ]; then pass "  ... and cargo tree runs once per target, not once per advisory"; else fail "  ... cargo tree calls per target"; fi

# ---------------------------------------------------------------- the claim is wrong
fresh
{ record "x86_64-unknown-linux-gnu, x86_64-unknown-linux-musl"; echo "RUSTSEC-2026-0001 demo"; } | setbase
# shellcheck disable=SC2086
present demo 1.0.0 $WIN_LIST
scope 1 "WRONG triple (declares linux, the crate is on windows): fails, extra side" "IS in the dependency graph of x86_64-pc-windows-msvc"
if grep -q "NOT in its dependency graph" "$tmp/out"; then pass "  ... and the stale side is reported too"; else fail "  ... stale side missing"; fi

fresh
{ record "x86_64-pc-windows-msvc"; echo "RUSTSEC-2026-0001 demo"; } | setbase
# shellcheck disable=SC2086
present demo 1.0.0 $WIN_LIST
scope 1 "EXTRA target (crate also on windows-gnu, not declared): fails" "IS in the dependency graph of x86_64-pc-windows-gnu"

fresh
{ record "x86_64-pc-windows-msvc, x86_64-pc-windows-gnu"; echo "RUSTSEC-2026-0001 demo"; } | setbase
present demo 1.0.0 x86_64-pc-windows-msvc
scope 1 "STALE declaration (crate gone from windows-gnu): fails" "declares x86_64-pc-windows-gnu, but demo@1.0.0 is NOT in its dependency graph"

fresh
{ record "x86_64-pc-windows-msvc"; echo "RUSTSEC-2026-0001 demo"; } | setbase
scope 1 "crate VANISHED from every declared target: fails (stale waiver)" "NOT in its dependency graph"

fresh
{ record "none"; echo "RUSTSEC-2026-0001 demo"; } | setbase
present demo 1.0.0 aarch64-apple-darwin
scope 1 "declared none, but the crate shows up on macOS: fails" "IS in the dependency graph of aarch64-apple-darwin"

fresh
{ record "none"; echo "RUSTSEC-2026-0001 demo"; } | setbase
# a different version of the crate in a graph is not the locked one: only `demo v1.0.0` counts
printf 'demo v0.9.0\n' >"$tmp/fake/tree/demo.x86_64-apple-darwin"
scope 0 "a root line of another version is not the waiver's crate version: passes" "OK: the scope"

# ---------------------------------------------------------------- the declaration is unusable
fresh
{ record ""; echo "RUSTSEC-2026-0001 demo"; } | setbase
scope 1 "waiver without a Scope-targets line fails" "no '# Scope-targets:' field"

fresh
{ record "x86_64-pc-windows-msvc, riscv64gc-unknown-linux-gnu"; echo "RUSTSEC-2026-0001 demo"; } | setbase
scope 1 "a triple that is not a shipped target fails" "riscv64gc-unknown-linux-gnu, not a shipped target"

fresh
{ record "none, x86_64-pc-windows-msvc"; echo "RUSTSEC-2026-0001 demo"; } | setbase
scope 1 "'none' combined with a triple fails" "'none' cannot be combined"

fresh
{ record "x86_64-pc-windows-msvc; feature=enigo"; echo "RUSTSEC-2026-0001 demo"; } | setbase
scope 1 "an unknown option (feature= instead of features=) fails" "unknown Scope-targets option"

fresh
{ record "; features=enigo"; echo "RUSTSEC-2026-0001 demo"; } | setbase
scope 1 "an empty target list fails" "no target"

fresh
{ record "none"; echo "RUSTSEC-2026-0001 missing-crate"; } | setbase
scope 1 "a waiver crate that is not in Cargo.lock fails (stale entry)" "missing-crate is in .* 0 times"

fresh
printf '[[package]]\nname = "demo"\nversion = "1.0.0"\n\n[[package]]\nname = "demo"\nversion = "1.1.0"\n' >"$tmp/t/agent/Cargo.lock"
{ record "none"; echo "RUSTSEC-2026-0001 demo"; } | setbase
scope 1 "a crate in the lockfile in two versions fails (the claim is ambiguous)" "demo is in .* 2 times"

# ---------------------------------------------------------------- cargo fails: never read as "absent"
fresh
{ record "none"; echo "RUSTSEC-2026-0001 demo"; } | setbase
: >"$tmp/fake/fail-x86_64-apple-darwin"
scope 1 "cargo tree exits 101 on one target: fails closed" "exited 101"

# ---------------------------------------------------------------- the target list cannot drift away from the workflows
fresh
{ record "none"; echo "RUSTSEC-2026-0001 demo"; } | setbase
printf 'jobs:\n  b:\n    steps:\n      - run: cargo build --target i686-pc-windows-msvc\n' >"$tmp/t/.github/workflows/new.yml"
scope 1 "a workflow that builds a target outside the list fails" "i686-pc-windows-msvc, which is not in SHIPPED_TARGETS"

fresh
{ record "none"; echo "RUSTSEC-2026-0001 demo"; } | setbase
printf 'jobs:\n  b:\n    steps:\n      - run: cargo build --target aarch64-apple-darwin\n      - run: x86_64-linux-musl-gcc\n' >"$tmp/t/.github/workflows/new.yml"
scope 0 "workflows naming only listed targets (and a compiler name) pass" "OK: the scope"

# ---------------------------------------------------------------- how cargo is called
fresh
{ record "none; features=enigo"; echo "RUSTSEC-2026-0001 demo"; } | setbase
scope 0 "call-shape case" "OK"
if grep -q -- '^tree --locked -e no-dev --features enigo --target x86_64-unknown-linux-gnu -i demo@1.0.0 --manifest-path .*/agent/Cargo.toml$' "$tmp/fake/calls"; then
  pass "cargo tree is called with --locked -e no-dev --features enigo --target T -i demo@1.0.0 --manifest-path agent/Cargo.toml"
else
  fail "cargo tree call shape"; sed 's/^/     | /' "$tmp/fake/calls" >&2
fi
[ "$(wc -l <"$tmp/fake/calls" | tr -d ' ')" = 8 ] && pass "one cargo tree call per shipped target (8)" || fail "cargo tree call count: $(wc -l <"$tmp/fake/calls")"
fresh
{ record "none"; echo "RUSTSEC-2026-0001 demo"; } | setbase
scope 0 "no features declared" "OK"
if grep -q -- '--features' "$tmp/fake/calls"; then fail "--features passed although none is declared"; else pass "no --features when none is declared"; fi

# ---------------------------------------------------------------- the committed baseline and the real lockfile
tool="$root/scripts/ci/baseline.py"
targets="x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu x86_64-unknown-linux-musl aarch64-unknown-linux-musl x86_64-pc-windows-msvc x86_64-pc-windows-gnu x86_64-apple-darwin aarch64-apple-darwin"
rc=0
# shellcheck disable=SC2086
python3 -I "$tool" scope-plan "$root/ci/baselines/audit-agent.txt" "$root/agent/Cargo.lock" $targets >"$tmp/plan.tsv" 2>"$tmp/out" || rc=$?
if [ "$rc" != 0 ]; then
  fail "committed audit-agent.txt: every waiver has a usable Scope-targets"; sed 's/^/     | /' "$tmp/out" >&2
else
  pass "committed audit-agent.txt: every waiver has a usable Scope-targets ($(wc -l <"$tmp/plan.tsv" | tr -d ' ') waiver crates)"
  expect() { # expect WAIVER CRATE DECLARED
    if awk -F'\t' -v w="$1" -v c="$2" -v d="$3" '$1 == w && $2 == c && $4 == "enigo" && $5 == d { ok = 1 } END { exit !ok }' "$tmp/plan.tsv"; then
      pass "committed claim: $1 ($2) declares [$3] with features=enigo"
    else
      fail "committed claim of $1 ($2) is not [$3] with features=enigo"; sed 's/^/     | /' "$tmp/plan.tsv" >&2
    fi
  }
  expect W-VEZHA-224-HEAPLESS heapless "x86_64-pc-windows-gnu,x86_64-pc-windows-msvc"
  expect W-VEZHA-191-RSA rsa "x86_64-pc-windows-gnu,x86_64-pc-windows-msvc"
  expect W-VEZHA-191-MEMMAP2 memmap2 "aarch64-unknown-linux-gnu,aarch64-unknown-linux-musl,x86_64-unknown-linux-gnu,x86_64-unknown-linux-musl"
  expect W-VEZHA-191-PIN-UTILS pin-utils none
  expect W-VEZHA-191-ATOMIC-POLYFILL atomic-polyfill none
  # the script against the committed baseline and lockfile, with a fake cargo that shows each crate exactly where it is declared
  fresh
  cp "$root/ci/baselines/audit-agent.txt" "$tmp/t/ci/baselines/audit-agent.txt"
  cp "$root/agent/Cargo.lock" "$tmp/t/agent/Cargo.lock"
  while IFS=$'\t' read -r _ crate version _ declared; do
    [ "$declared" = none ] && continue
    # shellcheck disable=SC2046
    present "$crate" "$version" $(echo "$declared" | tr ',' ' ')
  done <"$tmp/plan.tsv"
  scope 0 "committed baseline + real Cargo.lock against a fake cargo that shows each crate where it is declared: passes" "OK: the scope of 5 waiver crate"
fi

if [ "$failures" -ne 0 ]; then
  echo "test-waiver-scope: $failures case(s) FAILED" >&2
  exit 1
fi
echo "test-waiver-scope: all cases passed"
