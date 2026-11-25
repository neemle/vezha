#!/usr/bin/env bash
# Self-test of the architecture gate (VEZHA-39, slice A1; rulebook 701 / 803.9: a guard is proven by planting
# the failure it must catch).
#
#   test-arch-gate.sh
#
# Uses the mini workspaces of tools/arch-check/fixtures:
#   ok/   clean, plus negative controls (prose, test-code SQL, an ignored false positive, an allowed
#         maintenance file, a proto package name, an oversize TEST file): strict mode must exit 0, empty output.
#   bad/  every rule planted; the emitted '<count> <rule> <file>' lines must equal bad/expected.txt EXACTLY.
# and then mutates copies of bad/ to prove the modes: report exits 0 on a violation, strict exits 1, ratchet
# passes on the baseline, fails on a NEW group, on a LARGER count and on a growing oversize file, tolerates an
# improvement and test-code SQL, and refuses a missing baseline, a cyclic edge list and a waiver without a reason.
#
# ARCH_CHECK_BIN=<path> skips the build (the CI step of slice A2 builds once for gate and self-test).
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
tool_dir="$root/tools/arch-check"
fixtures="$tool_dir/fixtures"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

failures=0
fail() {
  echo "FAIL: $*" >&2
  failures=$((failures + 1))
}
pass() { echo "ok:   $*"; }

if [ -n "${ARCH_CHECK_BIN:-}" ]; then
  bin=$ARCH_CHECK_BIN
else
  cd "$tool_dir"
  echo "test-arch-gate: cargo test + build --locked (tools/arch-check)"
  cargo test --locked >"$work/unit.log" 2>&1 || { tail -n 40 "$work/unit.log" >&2; echo "FAIL: unit tests of tools/arch-check" >&2; exit 1; }
  cargo build --locked --release >"$work/build.log" 2>&1 || { tail -n 40 "$work/build.log" >&2; echo "FAIL: build" >&2; exit 1; }
  bin="${CARGO_TARGET_DIR:-$tool_dir/target}/release/arch-check"
fi
[ -x "$bin" ] || { echo "FAIL: $bin is not executable" >&2; exit 1; }

out="" rc=0
# run <args...>: the tool's output in $out and its exit code in $rc; never aborts the script.
run() {
  set +e
  out=$("$bin" "$@" 2>&1)
  rc=$?
  set -e
}
expect_rc() { # expect_rc <code> <label>
  if [ "$rc" -eq "$1" ]; then pass "$2 (exit $rc)"; else fail "$2: expected exit $1, got $rc"; echo "$out" | tail -n 12 >&2; fi
}
expect_out() { # expect_out <egrep pattern> <label>
  if printf '%s\n' "$out" | grep -Eq -- "$1"; then pass "$2"; else fail "$2: output has no line matching /$1/"; printf '%s\n' "$out" | tail -n 12 >&2; fi
}
fresh() { # fresh <name>: a mutable copy of bad/ in $work/<name>
  mkdir -p "$work/$1"
  cp -R "$fixtures/bad/." "$work/$1/"
}
tool() { # tool <dir> <extra args...>
  local dir=$1
  shift
  run --root "$dir" --config "$dir/architecture.toml" "$@"
}

# ---- 1. ok fixture: strict exits 0, nothing emitted, the negative controls are visible only where intended
tool "$fixtures/ok" --emit "$work/ok.txt" --mode strict
expect_rc 0 "ok fixture, strict"
if [ -s "$work/ok.txt" ]; then fail "ok fixture emitted findings: $(cat "$work/ok.txt")"; else pass "ok fixture emits no finding"; fi
expect_out '^raw-sql-literal-test +1 +1 ' "test-code SQL literal is counted separately (informational)"
expect_out '^raw-sql-call-test +1 +1 ' "test-code database call is counted separately (informational)"
expect_out '1 finding\(s\) dropped by \[\[ignore\]\]' "the [[ignore]] waiver silenced exactly its false positive"

# ---- 2. bad fixture: every rule fires, with the exact counts
tool "$fixtures/bad" --emit "$work/bad.txt" --mode report
expect_rc 0 "bad fixture, report mode exits 0 on violations"
if diff -u "$fixtures/bad/expected.txt" "$work/bad.txt" >"$work/diff.txt"; then
  pass "bad fixture emits exactly bad/expected.txt"
else
  fail "bad fixture output differs from expected.txt"
  cat "$work/diff.txt" >&2
fi
for rule in crate-edge crate-cycle forbidden-crate banned-crate unmapped-file layer-edge forbidden-crate-use \
  banned-crate-use raw-sql-literal raw-sql-call sql-interpolated raw-sql-in-adapter db-handle-outside-adapter \
  orm-escape-hatch infra-literal-nats infra-literal-redis infra-literal-url file-size; do
  if grep -Eq "^[0-9]+ $rule " "$work/bad.txt"; then pass "rule $rule fires"; else fail "rule $rule did not fire on the bad fixture"; fi
done
tool "$fixtures/bad" --mode strict
expect_rc 1 "bad fixture, strict mode"

# ---- 3. ratchet: baseline = the current findings
fresh ratchet
cp "$fixtures/bad/expected.txt" "$work/baseline.txt"
tool "$work/ratchet" --mode ratchet --baseline "$work/baseline.txt"
expect_rc 0 "ratchet passes on its own baseline"
expect_out 'OK: nothing new relative to the baseline' "ratchet says nothing is new"

# a NEW (rule, file) group: raw SQL in a new file of the adapter
printf 'pub fn new_query(c: &C) { c.query("SELECT 2 FROM t", &[]); }\n' >"$work/ratchet/crates/core-adapter/src/extra.rs"
tool "$work/ratchet" --mode ratchet --baseline "$work/baseline.txt"
expect_rc 1 "ratchet fails on a new violation (a new file)"
expect_out '\+2  raw-sql-in-adapter  crates/core-adapter/src/extra.rs  \(0 -> 2\)' "ratchet names the new group"
rm -f "$work/ratchet/crates/core-adapter/src/extra.rs"

# a NEW group of another rule in a file that is clean so far
printf 'pub fn more(c: &C) { c.query("SELECT 3 FROM t", &[]); }\n' >>"$work/ratchet/crates/core-domain/src/pure.rs"
tool "$work/ratchet" --mode ratchet --baseline "$work/baseline.txt"
expect_rc 1 "ratchet fails on raw SQL planted in a clean domain file"
expect_out '\+1  raw-sql-literal  crates/core-domain/src/pure.rs  \(0 -> 1\)' "ratchet names the literal in pure.rs"
expect_out '\+1  raw-sql-call  crates/core-domain/src/pure.rs  \(0 -> 1\)' "ratchet names the call in pure.rs"
fresh ratchet2
printf 'pub fn more(c: &C) { c.query("SELECT 3 FROM t", &[]); }\n' >>"$work/ratchet2/crates/core-domain/src/leaky.rs"
tool "$work/ratchet2" --mode ratchet --baseline "$work/baseline.txt"
expect_rc 1 "ratchet fails on a LARGER count in an existing group"
expect_out '\+1  raw-sql-literal  crates/core-domain/src/leaky.rs  \(4 -> 5\)' "ratchet shows 4 -> 5"

# an oversize file that GROWS (file-size counts lines)
fresh ratchet3
printf 'pub fn f51() {}\npub fn f52() {}\n' >>"$work/ratchet3/crates/core-domain/src/big.rs"
tool "$work/ratchet3" --mode ratchet --baseline "$work/baseline.txt"
expect_rc 1 "ratchet fails when an oversize file grows"
expect_out '\+2  file-size  crates/core-domain/src/big.rs  \(50 -> 52\)' "ratchet shows 50 -> 52"

# raw SQL in TEST code never fails the ratchet (informational), a cfg(test) module included
fresh ratchet4
printf '#[cfg(test)]\nmod more_tests {\n    fn t(c: &C) { c.query("SELECT 4 FROM t", &[]); }\n}\n' >>"$work/ratchet4/crates/core-domain/src/pure.rs"
tool "$work/ratchet4" --mode ratchet --baseline "$work/baseline.txt"
expect_rc 0 "ratchet tolerates SQL in a #[cfg(test)] module"
expect_out '^raw-sql-literal-test +2 +2 ' "the test-code literals are counted (2 files)"

# an IMPROVEMENT is tolerated and reported
fresh ratchet5
grep -v '_url' "$work/ratchet5/crates/core-domain/src/leaky.rs" >"$work/leaky.rs"
cp "$work/leaky.rs" "$work/ratchet5/crates/core-domain/src/leaky.rs"
tool "$work/ratchet5" --mode ratchet --baseline "$work/baseline.txt"
expect_rc 0 "ratchet tolerates an improvement"
expect_out 'improved on the baseline' "the improvement is reported"
expect_out '-1  infra-literal-url  crates/core-domain/src/leaky.rs  \(1 -> 0\)' "the improvement is named"

# ---- 4. refusals (exit 2)
tool "$work/ratchet" --mode ratchet --baseline "$work/does-not-exist.txt"
expect_rc 2 "ratchet with a missing baseline file"
tool "$work/ratchet" --mode ratchet
expect_rc 2 "ratchet without --baseline"
tool "$work/ratchet" --mode nonsense
expect_rc 2 "an unknown mode"
printf 'not a baseline line\n' >"$work/garbled.txt"
tool "$work/ratchet" --mode ratchet --baseline "$work/garbled.txt"
expect_rc 2 "a garbled baseline"
printf '1 raw-sql-literal a.rs\n1 raw-sql-literal a.rs\n' >"$work/dup.txt"
tool "$work/ratchet" --mode ratchet --baseline "$work/dup.txt"
expect_rc 2 "a baseline with a duplicate entry"

fresh cyclic
printf '\n[[edge]]\nfrom = "domain"\nto = "backend"\n' >>"$work/cyclic/architecture.toml"
tool "$work/cyclic" --mode report
expect_rc 2 "a config whose edge list has a cycle"
expect_out 'cycle' "the cycle is named"

fresh waiver
printf '\n[[allow_sql]]\nfile = "crates/core-domain/src/leaky.rs"\njustification = ""\napproval = ""\n' >>"$work/waiver/architecture.toml"
tool "$work/waiver" --mode report
expect_rc 2 "an [[allow_sql]] without justification and approval"

fresh ignore
printf '\n[[ignore]]\nfile = "crates/core-domain/src/leaky.rs"\nrule = "raw-sql-call"\njustification = ""\n' >>"$work/ignore/architecture.toml"
tool "$work/ignore" --mode report
expect_rc 2 "an [[ignore]] without a justification"

# ---- 5. the two fail-closed rules the fixtures above do not plant
fresh ambiguous
printf '\n[[module]]\nglob = "crates/core-domain/src/pure.rs"\nlayer = "backend"\n' >>"$work/ambiguous/architecture.toml"
tool "$work/ambiguous" --emit "$work/ambiguous.txt" --mode report
expect_rc 0 "ambiguous map, report mode"
if grep -q '^1 ambiguous-layer crates/core-domain/src/pure.rs$' "$work/ambiguous.txt"; then pass "rule ambiguous-layer fires"; else fail "rule ambiguous-layer did not fire"; fi

fresh syntax
printf 'pub fn broken( {\n' >"$work/syntax/crates/core-domain/src/pure.rs"
tool "$work/syntax" --emit "$work/syntax.txt" --mode report
expect_rc 0 "unparsable file, report mode"
if grep -q '^1 parse-error crates/core-domain/src/pure.rs$' "$work/syntax.txt"; then pass "rule parse-error fires"; else fail "rule parse-error did not fire"; fi

# ---- 6. the real repository's configuration loads (a config typo must not hide until CI)
if [ -f "$root/ci/arch/architecture.toml" ] && [ -d "$root/rust-backend/crates" ]; then
  run --root "$root" --config "$root/ci/arch/architecture.toml" --mode report
  expect_rc 0 "ci/arch/architecture.toml parses and the repository scans in report mode"
  expect_out '^unmapped-file +0 +0 ' "every production file of the repository is in the layer map"
  expect_out '^parse-error +0 +0 ' "syn parses every file of the repository"
fi

if [ "$failures" -ne 0 ]; then
  echo "test-arch-gate: $failures check(s) FAILED" >&2
  exit 1
fi
echo "test-arch-gate: all checks passed"
