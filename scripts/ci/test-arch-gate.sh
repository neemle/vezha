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
# QA-fix batch: the same modes THROUGH scripts/ci/arch-gate.sh (report / ratchet / strict exit codes on the
# fixtures and on the real baseline), the --refresh guard against raising a count, the waiver rules (reason,
# owner, expiry, narrow globs), the same_layer / unmapped-crate / test-classification rules and the ratchet
# scenarios a refactor produces (a violation moved, a file renamed or split, a baseline edited by hand).
#
# ARCH_CHECK_BIN=<path> skips the build (the CI step of slice A2 builds once for gate and self-test).
# Hooks of scripts/ci/test-arch-gate-mutants.sh (a mutant of the tool or of the gate must turn this script red):
#   ARCH_GATE_SCRIPT=<path>   the arch-gate.sh under test (default: the one next to this script)
#   ARCH_TEST_SKIP_REAL=1     skip the checks that scan the real repository (20 s each)
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
tool_dir="$root/tools/arch-check"
fixtures="$tool_dir/fixtures"
gate=${ARCH_GATE_SCRIPT:-$root/scripts/ci/arch-gate.sh}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# the waiver dates of the fixtures are tied to this day (a waiver may expire at most 180 days ahead)
export ARCH_CHECK_TODAY=2026-06-01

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
# run_gate <env assignments...> -- <gate args...>: arch-gate.sh (on the same binary, no build) in $out / $rc
run_gate() {
  local envs=()
  while [ "$1" != "--" ]; do
    envs+=("$1")
    shift
  done
  shift
  set +e
  out=$(env ARCH_GATE_BIN="$bin" ${envs[@]+"${envs[@]}"} bash "$gate" "$@" 2>&1)
  rc=$?
  set -e
}
expect_rc() { # expect_rc <code> <label>
  if [ "$rc" -eq "$1" ]; then pass "$2 (exit $rc)"; else fail "$2: expected exit $1, got $rc"; echo "$out" | tail -n 12 >&2; fi
}
expect_out() { # expect_out <egrep pattern> <label>
  if printf '%s\n' "$out" | grep -Eq -- "$1"; then pass "$2"; else fail "$2: output has no line matching /$1/"; printf '%s\n' "$out" | tail -n 12 >&2; fi
}
expect_no_out() { # expect_no_out <egrep pattern> <label>
  if printf '%s\n' "$out" | grep -Eq -- "$1"; then fail "$2: output has a line matching /$1/"; printf '%s\n' "$out" | tail -n 12 >&2; else pass "$2"; fi
}
fresh() { # fresh <name> [ok]: a mutable copy of bad/ (or ok/) in $work/<name>
  mkdir -p "$work/$1"
  cp -R "$fixtures/${2:-bad}/." "$work/$1/"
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
expect_out '^raw-sql-literal-test +4 +4 ' "the test-code literals are counted (4 files: 3 test files of the fixture and the new module)"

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

# ---- 6. waivers ([[ignore]] / [[allow_sql]]): reason, owner, expiry, narrow globs (QA finding 4)
good_ignore='file = "crates/core-domain/src/leaky.rs"\nrule = "raw-sql-call"\nreason = "Job::execute(a, b) runs a job, not a query"\nowner = "team-core"\nexpires = "2026-08-01"\n'
waiver() { # waiver <name> <printf-body of one [[ignore]] table>: a bad copy whose config gets that waiver, report mode
  fresh "$1"
  # shellcheck disable=SC2059
  printf "\n[[ignore]]\n$2" >>"$work/$1/architecture.toml"
  tool "$work/$1" --emit "$work/$1.txt" --mode report
}
waiver w_ok "$good_ignore"
expect_rc 0 "a complete [[ignore]] waiver loads"
expect_out '2 finding\(s\) dropped by \[\[ignore\]\]' "the waiver drops the 2 raw-sql-call findings of leaky.rs"
waiver w_short 'file = "crates/core-domain/src/leaky.rs"\nrule = "raw-sql-call"\nreason = "too short"\nowner = "team-core"\nexpires = "2026-08-01"\n'
expect_rc 2 "an [[ignore]] with a reason under 20 characters"
waiver w_noowner 'file = "crates/core-domain/src/leaky.rs"\nrule = "raw-sql-call"\nreason = "Job::execute(a, b) runs a job, not a query"\nexpires = "2026-08-01"\n'
expect_rc 2 "an [[ignore]] without an owner"
waiver w_emptyowner 'file = "crates/core-domain/src/leaky.rs"\nrule = "raw-sql-call"\nreason = "Job::execute(a, b) runs a job, not a query"\nowner = "  "\nexpires = "2026-08-01"\n'
expect_rc 2 "an [[ignore]] with a blank owner"
waiver w_noexp 'file = "crates/core-domain/src/leaky.rs"\nrule = "raw-sql-call"\nreason = "Job::execute(a, b) runs a job, not a query"\nowner = "team-core"\n'
expect_rc 2 "an [[ignore]] without an expiry date"
waiver w_badexp 'file = "crates/core-domain/src/leaky.rs"\nrule = "raw-sql-call"\nreason = "Job::execute(a, b) runs a job, not a query"\nowner = "team-core"\nexpires = "soon"\n'
expect_rc 2 "an [[ignore]] with an expiry that is not a date"
waiver w_far 'file = "crates/core-domain/src/leaky.rs"\nrule = "raw-sql-call"\nreason = "Job::execute(a, b) runs a job, not a query"\nowner = "team-core"\nexpires = "2099-01-01"\n'
expect_rc 2 "an [[ignore]] that expires more than 180 days ahead"
expect_out '180 days' "the horizon is named"
waiver w_edge 'file = "crates/core-domain/src/leaky.rs"\nrule = "raw-sql-call"\nreason = "Job::execute(a, b) runs a job, not a query"\nowner = "team-core"\nexpires = "2026-11-28"\n'
expect_rc 0 "an [[ignore]] that expires exactly 180 days ahead"
waiver w_over 'file = "crates/core-domain/src/leaky.rs"\nrule = "raw-sql-call"\nreason = "Job::execute(a, b) runs a job, not a query"\nowner = "team-core"\nexpires = "2026-11-29"\n'
expect_rc 2 "an [[ignore]] that expires 181 days ahead"
waiver w_old 'file = "crates/core-domain/src/leaky.rs"\nrule = "raw-sql-call"\njustification = "Job::execute(a, b) runs a job, not a query"\nowner = "team-core"\nexpires = "2026-08-01"\n'
expect_rc 2 "an [[ignore]] with the retired field name justification"
waiver w_expired 'file = "crates/core-domain/src/leaky.rs"\nrule = "raw-sql-call"\nreason = "Job::execute(a, b) runs a job, not a query"\nowner = "team-core"\nexpires = "2026-05-31"\n'
expect_rc 0 "an expired [[ignore]], report mode"
if grep -q '^1 waiver-expired architecture.toml$' "$work/w_expired.txt"; then pass "rule waiver-expired fires"; else fail "rule waiver-expired did not fire"; cat "$work/w_expired.txt" >&2; fi
if grep -q '^2 raw-sql-call crates/core-domain/src/leaky.rs$' "$work/w_expired.txt"; then pass "an expired waiver no longer silences its findings"; else fail "the expired waiver still applies"; fi
waiver w_today 'file = "crates/core-domain/src/leaky.rs"\nrule = "raw-sql-call"\nreason = "Job::execute(a, b) runs a job, not a query"\nowner = "team-core"\nexpires = "2026-06-01"\n'
if grep -q 'waiver-expired' "$work/w_today.txt"; then fail "a waiver is expired on its last day"; else pass "a waiver still holds on its expiry date"; fi
tool "$work/w_expired" --mode ratchet --baseline "$work/baseline.txt"
expect_rc 1 "an expired waiver fails the ratchet (new waiver-expired group)"
waiver w_expired_rule 'file = "crates/core-domain/src/leaky.rs"\nrule = "waiver-expired"\nreason = "Job::execute(a, b) runs a job, not a query"\nowner = "team-core"\nexpires = "2026-08-01"\n'
expect_rc 2 "an [[ignore]] cannot waive waiver-expired"
for broad in '**' 'crates/**' '*.rs' 'leaky.rs' 'crates/core-domain/src/*.rs' 'crates/*/src/leaky.rs' '**/leaky.rs' 'crates/**/*.rs' 'crates/core-domain/**'; do
  waiver w_broad "file = \"$broad\"\nrule = \"raw-sql-call\"\nreason = \"Job::execute(a, b) runs a job, not a query\"\nowner = \"team-core\"\nexpires = \"2026-08-01\"\n"
  expect_rc 2 "an [[ignore]] glob '$broad' is too broad"
done
for narrow in 'crates/core-domain/src/leaky.rs' 'crates/core-domain/src/lea*y.rs' 'crates/core-domain/**/leaky.rs'; do
  waiver w_narrow "file = \"$narrow\"\nrule = \"raw-sql-call\"\nreason = \"Job::execute(a, b) runs a job, not a query\"\nowner = \"team-core\"\nexpires = \"2026-08-01\"\n"
  expect_rc 0 "an [[ignore]] glob '$narrow' is accepted"
done
allow() { # allow <name> <printf-body of one [[allow_sql]] table>
  fresh "$1"
  # shellcheck disable=SC2059
  printf "\n[[allow_sql]]\n$2" >>"$work/$1/architecture.toml"
  tool "$work/$1" --emit "$work/$1.txt" --mode report
}
allow a_ok 'file = "crates/core-domain/src/leaky.rs"\nreason = "maintenance statements without an ORM form"\napproval = "owner approval, VEZHA-29"\nowner = "team-core"\nexpires = "2026-08-01"\n'
expect_rc 0 "a complete [[allow_sql]] waiver loads"
if grep -q 'raw-sql.* crates/core-domain/src/leaky.rs$' "$work/a_ok.txt"; then fail "[[allow_sql]] did not silence the SQL of leaky.rs"; else pass "[[allow_sql]] silences the SQL of its file"; fi
allow a_noapproval 'file = "crates/core-domain/src/leaky.rs"\nreason = "maintenance statements without an ORM form"\napproval = ""\nowner = "team-core"\nexpires = "2026-08-01"\n'
expect_rc 2 "an [[allow_sql]] without an approval"
allow a_short 'file = "crates/core-domain/src/leaky.rs"\nreason = "maintenance"\napproval = "owner approval, VEZHA-29"\nowner = "team-core"\nexpires = "2026-08-01"\n'
expect_rc 2 "an [[allow_sql]] with a reason under 20 characters"
allow a_noowner 'file = "crates/core-domain/src/leaky.rs"\nreason = "maintenance statements without an ORM form"\napproval = "owner approval, VEZHA-29"\nexpires = "2026-08-01"\n'
expect_rc 2 "an [[allow_sql]] without an owner"
allow a_far 'file = "crates/core-domain/src/leaky.rs"\nreason = "maintenance statements without an ORM form"\napproval = "owner approval, VEZHA-29"\nowner = "team-core"\nexpires = "2099-01-01"\n'
expect_rc 2 "an [[allow_sql]] that expires more than 180 days ahead"
allow a_broad 'file = "crates/core-domain/**"\nreason = "maintenance statements without an ORM form"\napproval = "owner approval, VEZHA-29"\nowner = "team-core"\nexpires = "2026-08-01"\n'
expect_rc 2 "an [[allow_sql]] glob over a whole directory"
allow a_expired 'file = "crates/core-domain/src/leaky.rs"\nreason = "maintenance statements without an ORM form"\napproval = "owner approval, VEZHA-29"\nowner = "team-core"\nexpires = "2026-05-01"\n'
if grep -q '^1 waiver-expired architecture.toml$' "$work/a_expired.txt" && grep -q '^4 raw-sql-literal crates/core-domain/src/leaky.rs$' "$work/a_expired.txt"; then pass "an expired [[allow_sql]] is a finding and stops silencing"; else fail "an expired [[allow_sql]] still applies"; fi
# a garbled ARCH_CHECK_TODAY is refused, not ignored
ARCH_CHECK_TODAY=yesterday tool "$fixtures/ok" --mode strict
expect_rc 2 "ARCH_CHECK_TODAY that is not a date"
# a new file under an ignore glob is silenced by it (documented: the glob IS the waiver's scope, which is why a
# glob that spans more than a file name or one directory level is refused above)
fresh ign ok
sed -i 's#^file = "crates/core-domain/src/legacy.rs"#file = "crates/core-domain/src/leg*.rs"#' "$work/ign/architecture.toml"
printf 'pub fn run2(job: &Job) {\n    job.execute(3, 4);\n}\n' >"$work/ign/crates/core-domain/src/legacy_new.rs"
printf 'pub mod legacy_new;\n' >>"$work/ign/crates/core-domain/src/lib.rs"
tool "$work/ign" --mode strict
expect_rc 0 "a NEW file matching an [[ignore]] glob is silenced by it"
expect_out '2 finding\(s\) dropped by \[\[ignore\]\]' "the silenced findings are counted in the report"

# ---- 7. unmapped-crate: every workspace member must be a [[crate]] (QA finding 1)
fresh wsmember
mkdir -p "$work/wsmember/crates/extra/src"
printf '[package]\nname = "extra"\nversion = "0.0.0"\nedition = "2024"\n' >"$work/wsmember/crates/extra/Cargo.toml"
printf 'pub fn f() {}\n' >"$work/wsmember/crates/extra/src/lib.rs"
tool "$work/wsmember" --emit "$work/wsmember.txt" --mode report
expect_rc 0 "a workspace member missing from the map, report mode"
if grep -q '^1 unmapped-crate crates/extra/Cargo.toml$' "$work/wsmember.txt"; then pass "rule unmapped-crate fires"; else fail "rule unmapped-crate did not fire"; cat "$work/wsmember.txt" >&2; fi
tool "$work/wsmember" --mode ratchet --baseline "$work/baseline.txt"
expect_rc 1 "a new workspace member fails the ratchet"
fresh wsexclude
mkdir -p "$work/wsexclude/crates/extra/src"
printf '[package]\nname = "extra"\nversion = "0.0.0"\nedition = "2024"\n' >"$work/wsexclude/crates/extra/Cargo.toml"
printf '[workspace]\nmembers = ["crates/*"]\nexclude = ["crates/extra"]\n' >"$work/wsexclude/Cargo.toml"
tool "$work/wsexclude" --emit "$work/wsexclude.txt" --mode report
if grep -q 'unmapped-crate' "$work/wsexclude.txt"; then fail "an excluded workspace member was reported"; else pass "an excluded workspace member is not a member"; fi
fresh wslit
mkdir -p "$work/wslit/odd/src"
printf '[package]\nname = "odd"\nversion = "0.0.0"\nedition = "2024"\n' >"$work/wslit/odd/Cargo.toml"
printf '[workspace]\nmembers = ["crates/*", "odd"]\n' >"$work/wslit/Cargo.toml"
tool "$work/wslit" --emit "$work/wslit.txt" --mode report
if grep -q '^1 unmapped-crate odd/Cargo.toml$' "$work/wslit.txt"; then pass "a literal workspace member path is checked too"; else fail "a literal workspace member was not reported"; fi
fresh wsnone
rm -f "$work/wsnone/Cargo.toml"
tool "$work/wsnone" --mode report
expect_rc 2 "a missing workspace manifest stops the run (fail closed)"
fresh wsempty
printf '[package]\nname = "x"\nversion = "0.0.0"\n' >"$work/wsempty/Cargo.toml"
tool "$work/wsempty" --mode report
expect_rc 2 "a manifest without a [workspace] table stops the run"
fresh wsunset
sed -i '/^workspace_manifests/d' "$work/wsunset/architecture.toml"
tool "$work/wsunset" --mode report
expect_rc 2 "a config without settings.workspace_manifests is refused"
fresh wsghost
printf '[workspace]\nmembers = ["crates/*", "crates/ghost"]\n' >"$work/wsghost/Cargo.toml"
tool "$work/wsghost" --mode report
expect_rc 2 "a workspace member that matches no directory stops the run"

# ---- 8. same_layer = "deny" (QA finding 3)
if grep -q '^1 layer-edge crates/core-app/src/store2.rs$' "$work/bad.txt"; then pass "adapters -> adapters between two modules is a layer-edge"; else fail "same_layer deny did not fire on store2.rs"; fi
fresh sameallow
sed -i '/^same_layer = "deny"/d' "$work/sameallow/architecture.toml"
tool "$work/sameallow" --emit "$work/sameallow.txt" --mode report
if grep -q 'store2.rs' "$work/sameallow.txt"; then fail "without same_layer = deny the same-layer edge is still reported"; else pass "same_layer defaults to allow"; fi
fresh samebad
sed -i 's/^same_layer = "deny"/same_layer = "maybe"/' "$work/samebad/architecture.toml"
tool "$work/samebad" --mode report
expect_rc 2 "same_layer with an unknown value is refused"
fresh samecrate
mkdir -p "$work/samecrate/crates/core-adapter2/src"
printf '[package]\nname = "core-adapter2"\nversion = "0.0.0"\nedition = "2024"\n\n[dependencies]\ncore-adapter = { path = "../core-adapter" }\n' >"$work/samecrate/crates/core-adapter2/Cargo.toml"
printf 'pub fn f() {}\n' >"$work/samecrate/crates/core-adapter2/src/lib.rs"
printf '\n[[crate]]\nname = "core-adapter2"\npath = "crates/core-adapter2"\nlayer = "adapters"\n\n[[module]]\nglob = "crates/core-adapter2/src/**"\nlayer = "adapters"\n' >>"$work/samecrate/architecture.toml"
tool "$work/samecrate" --emit "$work/samecrate.txt" --mode report
if grep -q '^1 crate-edge crates/core-adapter2/Cargo.toml$' "$work/samecrate.txt"; then pass "an adapter crate depending on another adapter crate is a crate-edge"; else fail "same_layer deny did not fire between crates"; cat "$work/samecrate.txt" >&2; fi
fresh edgeself
printf '\n[[edge]]\nfrom = "adapters"\nto = "adapters"\n' >>"$work/edgeself/architecture.toml"
tool "$work/edgeself" --mode report
expect_rc 2 "an [[edge]] from a layer to itself is refused (use same_layer)"

# ---- 9. SQL / macro / test-classification details that expected.txt proves one by one are also kept honest by
# the QA suite (scripts/ci/test-arch-gate-qa.sh); here the cross-checks of the classification rules
if grep -q 'crates/core-domain/tests/it.rs' "$work/bad.txt"; then fail "the crate-level tests/ directory is counted as production"; else pass "the crate-level tests/ directory is test code"; fi
if grep -q 'orphan_tests.rs' "$work/bad.txt"; then fail "a test-only orphan file under [[test_glob]] is counted"; else pass "a test-only file under [[test_glob]] is test code"; fi
if grep -q '^1 unmapped-file crates/core-domain/src/orphan_mixed_tests.rs$' "$work/bad.txt"; then pass "a [[test_glob]] file with a plain function stays production"; else fail "orphan_mixed_tests.rs was taken for test code"; fi
if grep -q '^1 raw-sql-call crates/core-domain/src/billing_test.rs$' "$work/bad.txt"; then pass "a production module named *_test is production"; else fail "billing_test.rs was exempted by its name"; fi
fresh testglob
printf '\n[[test_glob]]\nglob = "**"\nreason = "everything is a test, says the author"\n' >>"$work/testglob/architecture.toml"
tool "$work/testglob" --mode report
expect_rc 2 "a [[test_glob]] over the whole tree is refused"

# ---- 10. arch-gate.sh itself: report / ratchet / strict exit codes on the fixtures (QA finding 7)
okroot="$fixtures/ok"
printf '# empty baseline\n' >"$work/empty-baseline.txt"
run_gate ARCH_GATE_ROOT="$okroot" ARCH_GATE_CONFIG="$okroot/architecture.toml" ARCH_GATE_BASELINE="$work/empty-baseline.txt" ARCH_GATE_MODE=report --
expect_rc 0 "arch-gate.sh report mode on the ok fixture"
run_gate ARCH_GATE_ROOT="$okroot" ARCH_GATE_CONFIG="$okroot/architecture.toml" ARCH_GATE_BASELINE="$work/empty-baseline.txt" ARCH_GATE_MODE=ratchet --
expect_rc 0 "arch-gate.sh ratchet mode on the ok fixture"
run_gate ARCH_GATE_ROOT="$okroot" ARCH_GATE_CONFIG="$okroot/architecture.toml" ARCH_GATE_BASELINE="$work/empty-baseline.txt" ARCH_GATE_MODE=strict --
expect_rc 0 "arch-gate.sh strict mode on the ok fixture"
badroot="$fixtures/bad"
run_gate ARCH_GATE_ROOT="$badroot" ARCH_GATE_CONFIG="$badroot/architecture.toml" ARCH_GATE_BASELINE="$work/baseline.txt" ARCH_GATE_MODE=report --
expect_rc 0 "arch-gate.sh report mode on the bad fixture exits 0"
run_gate ARCH_GATE_ROOT="$badroot" ARCH_GATE_CONFIG="$badroot/architecture.toml" ARCH_GATE_BASELINE="$work/baseline.txt" ARCH_GATE_MODE=ratchet --
expect_rc 0 "arch-gate.sh ratchet mode on the bad fixture against its own baseline"
run_gate ARCH_GATE_ROOT="$badroot" ARCH_GATE_CONFIG="$badroot/architecture.toml" ARCH_GATE_BASELINE="$work/empty-baseline.txt" ARCH_GATE_MODE=ratchet --
expect_rc 1 "arch-gate.sh ratchet mode on the bad fixture against an empty baseline"
run_gate ARCH_GATE_ROOT="$badroot" ARCH_GATE_CONFIG="$badroot/architecture.toml" ARCH_GATE_BASELINE="$work/baseline.txt" ARCH_GATE_MODE=strict --
expect_rc 1 "arch-gate.sh strict mode on the bad fixture"
run_gate ARCH_GATE_ROOT="$badroot" ARCH_GATE_CONFIG="$badroot/architecture.toml" ARCH_GATE_BASELINE="$work/no-such-baseline.txt" ARCH_GATE_MODE=ratchet --
expect_rc 1 "arch-gate.sh ratchet mode without a baseline file"
run_gate ARCH_GATE_ROOT="$badroot" ARCH_GATE_CONFIG="$badroot/architecture.toml" ARCH_GATE_BASELINE="$work/no-such-baseline.txt" ARCH_GATE_MODE=report --
expect_rc 0 "arch-gate.sh report mode without a baseline file"
run_gate ARCH_GATE_ROOT="$badroot" ARCH_GATE_CONFIG="$badroot/architecture.toml" ARCH_GATE_BASELINE="$work/baseline.txt" ARCH_GATE_MODE=nonsense --
expect_rc 2 "arch-gate.sh with an unknown ARCH_GATE_MODE"
run_gate ARCH_GATE_MODE=report -- --allow-increase
expect_rc 2 "arch-gate.sh --allow-increase without --refresh"
run_gate ARCH_GATE_MODE=report -- --nonsense
expect_rc 2 "arch-gate.sh with an unknown argument"
# the gate propagates a tool failure that is not a finding (a broken config exits 2 and must not become 0)
run_gate ARCH_GATE_ROOT="$work/cyclic" ARCH_GATE_CONFIG="$work/cyclic/architecture.toml" ARCH_GATE_BASELINE="$work/baseline.txt" ARCH_GATE_MODE=report --
expect_rc 2 "arch-gate.sh passes the exit code of a refused config through"
# the date of the waiver check is the real one: the gate unsets ARCH_CHECK_TODAY when it runs on the repository
if [ -z "${ARCH_TEST_SKIP_REAL:-}" ] && [ -f "$root/ci/arch/architecture.toml" ] && [ -d "$root/rust-backend/crates" ]; then
  run_gate ARCH_GATE_MODE=ratchet --
  expect_rc 0 "arch-gate.sh ratchet mode on the repository and its committed baseline"
  expect_out 'OK: nothing new relative to the baseline' "the committed baseline holds"
fi

# ---- 11. --refresh and the guard against raising a count
fresh refr
cp "$fixtures/bad/expected.txt" "$work/refr-baseline.txt"
cp "$work/refr-baseline.txt" "$work/refr-baseline.orig"
refr() { run_gate ARCH_GATE_ROOT="$work/refr" ARCH_GATE_CONFIG="$work/refr/architecture.toml" ARCH_GATE_BASELINE="$work/refr-baseline.txt" -- --refresh "$@"; }
refr
expect_rc 0 "--refresh on an unchanged tree"
if diff -q "$work/refr-baseline.orig" <(grep -v '^#' "$work/refr-baseline.txt") >/dev/null; then pass "--refresh rewrites the same counts"; else fail "--refresh changed the counts of an unchanged tree"; fi
printf 'pub fn more(c: &C) { c.query("SELECT 3 FROM t", &[]); }\n' >>"$work/refr/crates/core-domain/src/pure.rs"
refr
expect_rc 1 "--refresh refuses to raise a count (a new group)"
expect_out '\+1  raw-sql-literal  crates/core-domain/src/pure.rs' "the refused increase is printed"
if diff -q "$work/refr-baseline.orig" <(grep -v '^#' "$work/refr-baseline.txt") >/dev/null; then pass "the refused --refresh left the baseline alone"; else fail "the refused --refresh wrote the baseline"; fi
refr --allow-increase
expect_rc 0 "--refresh --allow-increase accepts the increase"
expect_out 'RAISED' "the accepted increase is announced"
expect_out '\+1  raw-sql-call  crates/core-domain/src/pure.rs' "the accepted increase is listed"
if grep -q '^1 raw-sql-literal crates/core-domain/src/pure.rs$' "$work/refr-baseline.txt"; then pass "the increase is in the baseline now"; else fail "--refresh --allow-increase did not write the increase"; fi
fresh refr2
cp "$fixtures/bad/expected.txt" "$work/refr2-baseline.txt"
grep -v '_url' "$work/refr2/crates/core-domain/src/leaky.rs" >"$work/leaky2.rs"
cp "$work/leaky2.rs" "$work/refr2/crates/core-domain/src/leaky.rs"
run_gate ARCH_GATE_ROOT="$work/refr2" ARCH_GATE_CONFIG="$work/refr2/architecture.toml" ARCH_GATE_BASELINE="$work/refr2-baseline.txt" -- --refresh
expect_rc 0 "--refresh locks in an improvement without a flag"
if grep -q 'infra-literal-url crates/core-domain/src/leaky.rs' "$work/refr2-baseline.txt"; then fail "the improvement is not in the baseline"; else pass "the improved group left the baseline"; fi
run_gate ARCH_GATE_ROOT="$work/refr" ARCH_GATE_CONFIG="$work/refr/architecture.toml" ARCH_GATE_BASELINE="$work/refr-new/baseline.txt" -- --refresh
expect_rc 0 "--refresh creates a missing baseline"
if [ -s "$work/refr-new/baseline.txt" ]; then pass "the created baseline is not empty"; else fail "no baseline was created"; fi

# ---- 12. ratchet scenarios a refactor produces
# (a) a violation MOVED from one file to another: the new group fails even though the total is unchanged
fresh mv
printf 'pub fn nested(_c: &C) {}\n' >"$work/mv/crates/core-domain/src/deep/inner.rs"
printf 'pub fn more(c: &C) { c.execute("DELETE FROM nested_t", &[]); }\n' >>"$work/mv/crates/core-domain/src/cfg_any.rs"
tool "$work/mv" --mode ratchet --baseline "$work/baseline.txt"
expect_rc 1 "ratchet: a violation moved to another file fails"
expect_out '\+1  raw-sql-call  crates/core-domain/src/cfg_any.rs  \(1 -> 2\)' "the larger group is named"
expect_out 'improved on the baseline' "the emptied file is reported as improved"
# (b) a file RENAMED (and its mod declaration): its findings are a new group until the baseline is refreshed
fresh rn
mv "$work/rn/crates/core-domain/src/deep/inner.rs" "$work/rn/crates/core-domain/src/deep/inner_renamed.rs"
printf 'pub mod inner_renamed;\n' >"$work/rn/crates/core-domain/src/deep/mod.rs"
tool "$work/rn" --mode ratchet --baseline "$work/baseline.txt"
expect_rc 1 "ratchet: a renamed file with violations fails until the baseline is refreshed"
expect_out '\+1  raw-sql-literal  crates/core-domain/src/deep/inner_renamed.rs  \(0 -> 1\)' "the renamed file is a new group"
expect_out '-1  raw-sql-literal  crates/core-domain/src/deep/inner.rs  \(1 -> 0\)' "the old name is reported as improved"
cp "$fixtures/bad/expected.txt" "$work/rn-baseline.txt"
run_gate ARCH_GATE_ROOT="$work/rn" ARCH_GATE_CONFIG="$work/rn/architecture.toml" ARCH_GATE_BASELINE="$work/rn-baseline.txt" -- --refresh
expect_rc 1 "--refresh without --allow-increase refuses a rename (the new name is an increase)"
run_gate ARCH_GATE_ROOT="$work/rn" ARCH_GATE_CONFIG="$work/rn/architecture.toml" ARCH_GATE_BASELINE="$work/rn-baseline.txt" -- --refresh --allow-increase
expect_rc 0 "--refresh --allow-increase records the rename"
run_gate ARCH_GATE_ROOT="$work/rn" ARCH_GATE_CONFIG="$work/rn/architecture.toml" ARCH_GATE_BASELINE="$work/rn-baseline.txt" ARCH_GATE_MODE=ratchet --
expect_rc 0 "ratchet passes after the rename is recorded"
# (c) a file SPLIT in two: the half that moved is a new group, the other half is smaller (one unit, two files)
fresh split
printf '// domain -> adapters (half of the old file)\nuse crate::store::get;\n\npub fn check() -> u32 {\n    get()\n}\n' >"$work/split/crates/core-app/src/rules.rs"
printf '// domain -> backend (the other half)\npub fn check_b() -> u32 {\n    crate::web::handle();\n    1\n}\n' >"$work/split/crates/core-app/src/rules_b.rs"
sed -i 's/^mod rules;/mod rules;\nmod rules_b;/' "$work/split/crates/core-app/src/main.rs"
printf '\n[[module]]\nglob = "crates/core-app/src/rules_b.rs"\nlayer = "domain"\n' >>"$work/split/architecture.toml"
tool "$work/split" --mode ratchet --baseline "$work/baseline.txt"
expect_rc 1 "ratchet: a file split in two fails (the new file is a new group) until the baseline is refreshed"
expect_out '\+1  layer-edge  crates/core-app/src/rules_b.rs  \(0 -> 1\)' "the new half is named"
expect_out '-1  layer-edge  crates/core-app/src/rules.rs  \(2 -> 1\)' "the old half is reported as improved"
# (d) the baseline edited by hand
fresh be
cp "$fixtures/bad/expected.txt" "$work/be-ok.txt"
sed -e 's/^\([0-9]*\) /  \1   /' -e 's/$/  /' "$work/be-ok.txt" >"$work/be-blanks.txt"
tool "$work/be" --mode ratchet --baseline "$work/be-blanks.txt"
expect_rc 0 "ratchet: padding blanks around the fields of a baseline is tolerated"
sed -e 's/ /\t/' "$work/be-ok.txt" >"$work/be-tabs.txt"
tool "$work/be" --mode ratchet --baseline "$work/be-tabs.txt"
expect_rc 0 "ratchet: a tab between the count and the rule is tolerated"
sed -e 's/$/\r/' "$work/be-ok.txt" >"$work/be-crlf.txt"
tool "$work/be" --mode ratchet --baseline "$work/be-crlf.txt"
expect_rc 0 "ratchet: CRLF line endings in the baseline are tolerated"
sed -e 's/raw-sql-literal/RAW-SQL-LITERAL/' "$work/be-ok.txt" >"$work/be-case.txt"
tool "$work/be" --mode ratchet --baseline "$work/be-case.txt"
expect_rc 2 "ratchet: an upper-cased rule name in the baseline is refused, not read as another rule"
expect_out "unknown rule 'RAW-SQL-LITERAL'" "the misspelled rule is named"
sed -e 's#crates/core-domain/src/leaky.rs#Crates/core-domain/src/leaky.rs#' "$work/be-ok.txt" >"$work/be-path.txt"
tool "$work/be" --mode ratchet --baseline "$work/be-path.txt"
expect_rc 1 "ratchet: a changed path case turns the groups into new ones (fails closed)"
sed -e 's/^4 raw-sql-literal/9 raw-sql-literal/' "$work/be-ok.txt" >"$work/be-high.txt"
tool "$work/be" --mode ratchet --baseline "$work/be-high.txt"
expect_rc 0 "ratchet: a hand-raised baseline passes (which is why --refresh guards the increases and review reads the diff)"
sed -e '/^1 unmapped-file/d' "$work/be-ok.txt" >"$work/be-drop.txt"
tool "$work/be" --mode ratchet --baseline "$work/be-drop.txt"
expect_rc 1 "ratchet: a group deleted from the baseline fails (it is new again)"
printf '1 raw-sql-literal\n' >"$work/be-nofile.txt"
tool "$work/be" --mode ratchet --baseline "$work/be-nofile.txt"
expect_rc 2 "ratchet: a baseline line without a file is refused"

# ---- 13. the real repository's configuration loads (a config typo must not hide until CI)
if [ -z "${ARCH_TEST_SKIP_REAL:-}" ] && [ -f "$root/ci/arch/architecture.toml" ] && [ -d "$root/rust-backend/crates" ]; then
  run --root "$root" --config "$root/ci/arch/architecture.toml" --mode report
  expect_rc 0 "ci/arch/architecture.toml parses and the repository scans in report mode"
  # A2: a module that lands before its [[module]] entry is a baseline group of the ratchet (the gate fails on a NEW
  # one), so this check does not insist on 0 any more: the scan may not hold MORE unmapped files than the baseline.
  unmapped_now=$(printf '%s\n' "$out" | awk '$1 == "unmapped-file" { print $2; exit }')
  unmapped_base=$(awk '$2 == "unmapped-file" { n += $1 } END { print n + 0 }' "$root/ci/arch/baseline.txt")
  if [ -n "$unmapped_now" ] && [ "$unmapped_now" -le "$unmapped_base" ]; then pass "the repository holds $unmapped_now unmapped file(s), the baseline allows $unmapped_base (map new modules in ci/arch/architecture.toml)"; else fail "unmapped files: scan '$unmapped_now' against baseline $unmapped_base"; fi
  expect_out '^unmapped-crate +0 +0 ' "every workspace member of the repository is a [[crate]] of the map"
  expect_out '^waiver-expired +0 +0 ' "no waiver of the repository is expired"
  expect_out '^parse-error +0 +0 ' "syn parses every file of the repository"
fi

# ---- 14. slice A2 (VEZHA-39 acceptance criteria 1 and 2): the gate AS CI RUNS IT (no ARCH_GATE_MODE, no flag) against
# the compliant fixture and against copies with ONE planted violation each; no slack; the allowlist needs its approval
a2() { # a2 <name>: arch-gate.sh in its default mode (CI) on $work/<name> with the empty baseline
  run_gate ARCH_GATE_MODE= ARCH_GATE_ROOT="$work/$1" ARCH_GATE_CONFIG="$work/$1/architecture.toml" ARCH_GATE_BASELINE="$work/empty-baseline.txt" --
}
fresh a2ok ok
a2 a2ok
expect_rc 0 "A2: the compliant tree is green in the default (CI) mode"
expect_out 'arch-gate: mode=ratchet' "A2: the default mode of the gate is ratchet"
expect_out 'OK: nothing new relative to the baseline' "A2: the compliant tree says nothing is new"
# (a) dependency-direction violations (criterion 1)
fresh a2a1 ok
printf 'core-adapter = { path = "../core-adapter" }\n' >>"$work/a2a1/crates/core-domain/Cargo.toml"
a2 a2a1
expect_rc 1 "A2 (a1) planted: a domain crate depends on an adapter crate"
expect_out '\+1  crate-edge  crates/core-domain/Cargo.toml' "A2 (a1): the Cargo edge is named"
fresh a2a2 ok
printf 'tokio-postgres = "0.7"\n' >>"$work/a2a2/crates/core-domain/Cargo.toml"
a2 a2a2
expect_rc 1 "A2 (a2) planted: a domain crate depends on a database driver"
expect_out '\+1  forbidden-crate  crates/core-domain/Cargo.toml' "A2 (a2): the forbidden dependency is named"
fresh a2a3 ok
printf 'use tokio_postgres::Client;\n\npub fn bad(_c: &Client) {}\n' >>"$work/a2a3/crates/core-domain/src/pure.rs"
a2 a2a3
expect_rc 1 "A2 (a3) planted: a domain module imports a driver"
expect_out '\+1  forbidden-crate-use  crates/core-domain/src/pure.rs' "A2 (a3): the forbidden import is named"
fresh a2a4 ok
printf 'use super::store::get;\n\npub fn bad() -> u32 {\n    get()\n}\n' >>"$work/a2a4/crates/core-app/src/rules.rs"
a2 a2a4
expect_rc 1 "A2 (a4) planted: a domain module reaches into an adapter module (a layer edge the map does not allow)"
expect_out '\+1  layer-edge  crates/core-app/src/rules.rs' "A2 (a4): the layer edge is named"
# (b) a planted SQL string literal and (c) a planted raw-query call, outside the adapter (criterion 2)
fresh a2b ok
printf 'pub fn text() -> &'"'"'static str {\n    "SELECT id FROM users WHERE id = 1"\n}\n' >>"$work/a2b/crates/core-domain/src/pure.rs"
a2 a2b
expect_rc 1 "A2 (b) planted: a SQL string literal outside the adapter"
expect_out '\+1  raw-sql-literal  crates/core-domain/src/pure.rs' "A2 (b): the literal is named"
expect_no_out '\+[0-9]+  raw-sql-call  ' "A2 (b): a literal alone is not a call"
fresh a2c ok
printf 'pub fn run(client: &Client, sql: &str) {\n    let _ = client.batch_execute(sql);\n}\n' >>"$work/a2c/crates/core-domain/src/pure.rs"
a2 a2c
expect_rc 1 "A2 (c) planted: a raw-query call outside the adapter (no literal in sight)"
expect_out '\+1  raw-sql-call  crates/core-domain/src/pure.rs' "A2 (c): the call is named"
expect_no_out '\+[0-9]+  raw-sql-literal  ' "A2 (c): a call alone is not a literal"
# the same literal and call INSIDE the adapter fail too unless the file is on the allowlist (maintenance.rs is)
fresh a2d ok
printf 'pub fn also(client: &Client) {\n    let _ = client.batch_execute("VACUUM t");\n}\n' >>"$work/a2d/crates/core-adapter/src/lib.rs"
a2 a2d
expect_rc 1 "A2 (d) planted: raw SQL in an adapter file that is not on the allowlist"
expect_out '\+[0-9]+  raw-sql-in-adapter  crates/core-adapter/src/lib.rs' "A2 (d): raw-sql-in-adapter is named"
# the allowlist: an entry without its approval is refused (exit 2, never silently accepted), and one with it silences
# exactly its file (criterion 2: each entry names its approval)
fresh a2e ok
printf '\n[[allow_sql]]\nfile = "crates/core-domain/src/pure.rs"\nreason = "maintenance statements without an ORM form"\nowner = "team-core"\nexpires = "2026-08-01"\n' >>"$work/a2e/architecture.toml"
a2 a2e
expect_rc 2 "A2 (e) planted: an allowlist entry with no approval field is refused"
expect_out 'approval' "A2 (e): the refusal names the missing approval"
fresh a2f ok
printf '\n[[allow_sql]]\nfile = "crates/core-domain/src/pure.rs"\nreason = "maintenance statements without an ORM form"\napproval = "   "\nowner = "team-core"\nexpires = "2026-08-01"\n' >>"$work/a2f/architecture.toml"
a2 a2f
expect_rc 2 "A2 (f) planted: an allowlist entry with a blank approval is refused"
# the real allowlist: empty or every entry carries an approval (the checker refuses the file otherwise: section 13 loads it)
if [ -f "$root/ci/arch/architecture.toml" ]; then
  nallow=$(grep -c '^\[\[allow_sql\]\]' "$root/ci/arch/architecture.toml" || true)
  napproval_allow=$(awk '/^\[\[/ { t = $0 } t == "[[allow_sql]]" && /^approval = "/ { n++ } END { print n + 0 }' "$root/ci/arch/architecture.toml")
  if [ "$nallow" -eq "$napproval_allow" ]; then pass "A2: the committed allowlist has $nallow entries, each with an approval field"; else fail "A2: $nallow [[allow_sql]] entries but $napproval_allow approval fields"; fi
fi
# no slack: a group that got BETTER than the baseline fails the gate until the baseline is refreshed in the same change
fresh a2s
cp "$fixtures/bad/expected.txt" "$work/a2s-baseline.txt"
run_gate ARCH_GATE_MODE= ARCH_GATE_ROOT="$work/a2s" ARCH_GATE_CONFIG="$work/a2s/architecture.toml" ARCH_GATE_BASELINE="$work/a2s-baseline.txt" --
expect_rc 0 "A2: the bad fixture is green against its own baseline (nothing new, nothing better)"
expect_out 'no slack' "A2: the no-slack check ran"
grep -v '_url' "$work/a2s/crates/core-domain/src/leaky.rs" >"$work/a2s-leaky.rs"
cp "$work/a2s-leaky.rs" "$work/a2s/crates/core-domain/src/leaky.rs"
run_gate ARCH_GATE_MODE= ARCH_GATE_ROOT="$work/a2s" ARCH_GATE_CONFIG="$work/a2s/architecture.toml" ARCH_GATE_BASELINE="$work/a2s-baseline.txt" --
expect_rc 1 "A2 planted: a violation fixed without refreshing the baseline (slack) fails"
expect_out 'better than the baseline records' "A2: the slack is named"
expect_out '-1  infra-literal-url  crates/core-domain/src/leaky.rs' "A2: the improved group is listed"
run_gate ARCH_GATE_MODE= BASELINE_NO_SLACK=0 ARCH_GATE_ROOT="$work/a2s" ARCH_GATE_CONFIG="$work/a2s/architecture.toml" ARCH_GATE_BASELINE="$work/a2s-baseline.txt" --
expect_rc 0 "A2: BASELINE_NO_SLACK=0 switches the slack check off (local runs)"
run_gate ARCH_GATE_ROOT="$work/a2s" ARCH_GATE_CONFIG="$work/a2s/architecture.toml" ARCH_GATE_BASELINE="$work/a2s-baseline.txt" -- --refresh
expect_rc 0 "A2: --refresh locks the improvement in"
run_gate ARCH_GATE_MODE= ARCH_GATE_ROOT="$work/a2s" ARCH_GATE_CONFIG="$work/a2s/architecture.toml" ARCH_GATE_BASELINE="$work/a2s-baseline.txt" --
expect_rc 0 "A2: green again after the refresh"
# report mode stays the explicit local choice and never fails; strict is still the A4 switch
run_gate ARCH_GATE_ROOT="$work/a2a3" ARCH_GATE_CONFIG="$work/a2a3/architecture.toml" ARCH_GATE_BASELINE="$work/empty-baseline.txt" ARCH_GATE_MODE=report --
expect_rc 0 "A2: report mode (explicit) does not fail on a planted violation"

if [ "$failures" -ne 0 ]; then
  echo "test-arch-gate: $failures check(s) FAILED" >&2
  exit 1
fi
echo "test-arch-gate: all checks passed"
