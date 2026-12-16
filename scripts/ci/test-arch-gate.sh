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
# QA-fix batch of slice A2 (section 15): the gate refuses report mode and BASELINE_NO_SLACK=0 in GitHub Actions
# (GITHUB_ACTIONS=true; run_gate unsets it for every other case), a crate reached only as a path dependency, the widened
# SQL literal and raw-query call detection, and the allowlist rules (approval is a key or URL, at most 3 files).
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
  out=$(env -u GITHUB_ACTIONS ARCH_GATE_BIN="$bin" ${envs[@]+"${envs[@]}"} bash "$gate" "$@" 2>&1)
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
expect_out '^diesel-raw-escape-test +1 +1 ' "S-RAW-0: an escape hatch in test code is the informational twin (counted, printed, never failing)"
expect_out '^embed-migrations-outside-adapter +0 +0 ' "S-RAW-0: the migration facility inside the adapter crate is not a finding"
expect_out '^sql-file-outside-migrations +0 +0 ' "S-RAW-0: the migrations directory and the listed operator script hold SQL files and are not findings"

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
  orm-escape-hatch diesel-raw-escape sql-file-outside-migrations embed-migrations-outside-adapter infra-literal-nats infra-literal-redis infra-literal-url file-size; do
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
allow a_ok 'file = "crates/core-domain/src/leaky.rs"\nreason = "maintenance statements without an ORM form"\napproval = "VEZHA-29"\nowner = "team-core"\nexpires = "2026-08-01"\n'
expect_rc 0 "a complete [[allow_sql]] waiver loads"
if grep -q 'raw-sql.* crates/core-domain/src/leaky.rs$' "$work/a_ok.txt"; then fail "[[allow_sql]] did not silence the SQL of leaky.rs"; else pass "[[allow_sql]] silences the SQL of its file"; fi
if grep -q '^3 diesel-raw-escape crates/core-domain/src/leaky.rs$' "$work/a_ok.txt"; then pass "S-RAW-0: [[allow_sql]] does not silence diesel-raw-escape (nothing allows an escape hatch)"; else fail "S-RAW-0: [[allow_sql]] silenced diesel-raw-escape of leaky.rs"; fi
allow a_noapproval 'file = "crates/core-domain/src/leaky.rs"\nreason = "maintenance statements without an ORM form"\napproval = ""\nowner = "team-core"\nexpires = "2026-08-01"\n'
expect_rc 2 "an [[allow_sql]] without an approval"
allow a_short 'file = "crates/core-domain/src/leaky.rs"\nreason = "maintenance"\napproval = "VEZHA-29"\nowner = "team-core"\nexpires = "2026-08-01"\n'
expect_rc 2 "an [[allow_sql]] with a reason under 20 characters"
allow a_noowner 'file = "crates/core-domain/src/leaky.rs"\nreason = "maintenance statements without an ORM form"\napproval = "VEZHA-29"\nexpires = "2026-08-01"\n'
expect_rc 2 "an [[allow_sql]] without an owner"
allow a_far 'file = "crates/core-domain/src/leaky.rs"\nreason = "maintenance statements without an ORM form"\napproval = "VEZHA-29"\nowner = "team-core"\nexpires = "2099-01-01"\n'
expect_rc 2 "an [[allow_sql]] that expires more than 180 days ahead"
allow a_broad 'file = "crates/core-domain/**"\nreason = "maintenance statements without an ORM form"\napproval = "VEZHA-29"\nowner = "team-core"\nexpires = "2026-08-01"\n'
expect_rc 2 "an [[allow_sql]] glob over a whole directory"
allow a_expired 'file = "crates/core-domain/src/leaky.rs"\nreason = "maintenance statements without an ORM form"\napproval = "VEZHA-29"\nowner = "team-core"\nexpires = "2026-05-01"\n'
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
# VEZHA-35 PG0b: the files of a SINGLE-LAYER adapter crate (every mapped file in the crate's own layer: the Postgres adapter)
# may use each other; the same_layer rule between modules stays for a crate that mixes layers (core-app, the backend)
fresh uniform
mkdir -p "$work/uniform/crates/core-adapter3/src"
printf '[package]\nname = "core-adapter3"\nversion = "0.0.0"\nedition = "2024"\n' >"$work/uniform/crates/core-adapter3/Cargo.toml"
printf 'pub mod a;\npub mod b;\npub use crate::b::g;\n' >"$work/uniform/crates/core-adapter3/src/lib.rs"
printf 'pub fn f() -> u32 {\n    1\n}\n' >"$work/uniform/crates/core-adapter3/src/a.rs"
printf 'use crate::a::f;\nuse super::a as other;\n\npub fn g() -> u32 {\n    f() + other::f()\n}\n' >"$work/uniform/crates/core-adapter3/src/b.rs"
printf '\n[[crate]]\nname = "core-adapter3"\npath = "crates/core-adapter3"\nlayer = "adapters"\n\n[[module]]\nglob = "crates/core-adapter3/src/lib.rs"\nlayer = "adapters"\n\n[[module]]\nglob = "crates/core-adapter3/src/a.rs"\nlayer = "adapters"\n\n[[module]]\nglob = "crates/core-adapter3/src/b.rs"\nlayer = "adapters"\n' >>"$work/uniform/architecture.toml"
tool "$work/uniform" --emit "$work/uniform.txt" --mode report
if grep -q 'core-adapter3' "$work/uniform.txt"; then fail "the files of a single-layer adapter crate are reported against each other"; grep 'core-adapter3' "$work/uniform.txt" >&2; else pass "same_layer deny does not separate the files of a single-layer adapter crate"; fi
# the same crate with one module in ANOTHER layer is mixed again: the module edge is reported
fresh mixed
cp -R "$work/uniform/crates/core-adapter3" "$work/mixed/crates/"
cp "$work/uniform/architecture.toml" "$work/mixed/architecture.toml"
printf 'pub mod a;\npub mod b;\npub mod c;\npub use crate::b::g;\n' >"$work/mixed/crates/core-adapter3/src/lib.rs"
printf 'pub fn h() {}\n' >"$work/mixed/crates/core-adapter3/src/c.rs"
printf '\n[[module]]\nglob = "crates/core-adapter3/src/c.rs"\nlayer = "application"\n' >>"$work/mixed/architecture.toml"
tool "$work/mixed" --emit "$work/mixed.txt" --mode report
if grep -q '^[0-9]* layer-edge crates/core-adapter3/src/b.rs$' "$work/mixed.txt"; then pass "a crate that mixes layers keeps the module edges"; else fail "the mixed crate lost its module edge"; grep 'core-adapter3' "$work/mixed.txt" >&2; fi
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
  # the REAL configuration is judged by the real date: the fixtures pin ARCH_CHECK_TODAY to 2026-06-01 (their waiver dates are tied to it),
  # and a real waiver such as the subject registry's `[[ignore]]` (expires 2027-02-25, VEZHA-36 O1a) is more than 180 days ahead of THAT
  # day, so the pinned date made this section (and four checks after it) fail on the branch that adds the waiver (QA of VEZHA-36 O1a)
  ARCH_CHECK_TODAY=$(date -u +%Y-%m-%d) run --root "$root" --config "$root/ci/arch/architecture.toml" --mode report
  expect_rc 0 "ci/arch/architecture.toml parses and the repository scans in report mode"
  # A2: a module that lands before its [[module]] entry is a baseline group of the ratchet (the gate fails on a NEW
  # one), so this check does not insist on 0 any more: the scan may not hold MORE unmapped files than the baseline.
  unmapped_now=$(printf '%s\n' "$out" | awk '$1 == "unmapped-file" { print $2; exit }')
  unmapped_base=$(awk '$2 == "unmapped-file" { n += $1 } END { print n + 0 }' "$root/ci/arch/baseline.txt")
  if [ -n "$unmapped_now" ] && [ "$unmapped_now" -le "$unmapped_base" ]; then pass "the repository holds $unmapped_now unmapped file(s), the baseline allows $unmapped_base (map new modules in ci/arch/architecture.toml)"; else fail "unmapped files: scan '$unmapped_now' against baseline $unmapped_base"; fi
  expect_out '^unmapped-crate +0 +0 ' "every workspace member of the repository is a [[crate]] of the map"
  expect_out '^waiver-expired +0 +0 ' "no waiver of the repository is expired"
  # S-RAW-0: the adapter was the blind spot of the raw-SQL rules; the new rules find nothing in the production code today
  expect_out '^diesel-raw-escape +0 +0 ' "S-RAW-0: no raw-string escape hatch of diesel in the production code of any crate, the adapter included"
  expect_out '^embed-migrations-outside-adapter +0 +0 ' "S-RAW-0: no migration facility outside the adapter"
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

# ---- 15. VEZHA-39 A2 QA-fix batch
# (1) the gate cannot be downgraded from the environment in GitHub Actions (finding 1): a job-level or workflow-level
# `env: ARCH_GATE_MODE: report` (or BASELINE_NO_SLACK: 0) is refused with exit 2; locally both stay available
fresh qa1 ok
printf 'pub fn planted(c: &dyn X) { let _ = c.batch_execute("DROP TABLE t"); }\n' >>"$work/qa1/crates/core-domain/src/pure.rs"
ci() { # ci <env assignments...>: the CI call (no argument) on the planted copy, GITHUB_ACTIONS=true
  run_gate GITHUB_ACTIONS=true ARCH_GATE_ROOT="$work/qa1" ARCH_GATE_CONFIG="$work/qa1/architecture.toml" ARCH_GATE_BASELINE="$work/empty-baseline.txt" "$@" --
}
loc() { # loc <env assignments...>: the same call without GITHUB_ACTIONS (the test hooks are refused there, see the TL3a cases below)
  run_gate ARCH_GATE_ROOT="$work/qa1" ARCH_GATE_CONFIG="$work/qa1/architecture.toml" ARCH_GATE_BASELINE="$work/empty-baseline.txt" "$@" --
}
loc ARCH_GATE_MODE=
expect_rc 1 "QA1: the default mode (ratchet; the CI call has no ARCH_GATE_MODE) fails on the planted violation"
ci ARCH_GATE_MODE=report
expect_rc 2 "QA1 planted: ARCH_GATE_MODE=report from the environment of the job is refused in GitHub Actions (exit 2, not 0)"
expect_out 'ARCH_GATE_MODE=report is for local runs and is refused in GitHub Actions' "QA1: the refusal says why (the mode itself, not one of the test hooks the call also sets since the TL fix)"
loc ARCH_GATE_MODE=strict
expect_rc 1 "QA1: strict is stricter than the ratchet and fails on the planted violation"
ci ARCH_GATE_MODE= BASELINE_NO_SLACK=0
expect_rc 2 "QA1 planted: BASELINE_NO_SLACK=0 from the environment of the job is refused in GitHub Actions"
expect_out 'BASELINE_NO_SLACK=0 is for local runs' "QA1: the no-slack refusal says why"
run_gate GITHUB_ACTIONS=false ARCH_GATE_ROOT="$work/qa1" ARCH_GATE_CONFIG="$work/qa1/architecture.toml" ARCH_GATE_BASELINE="$work/empty-baseline.txt" ARCH_GATE_MODE=report --
expect_rc 0 "QA1: report mode stays available outside GitHub Actions (GITHUB_ACTIONS is not 'true')"
run_gate ARCH_GATE_ROOT="$work/qa1" ARCH_GATE_CONFIG="$work/qa1/architecture.toml" ARCH_GATE_BASELINE="$work/empty-baseline.txt" ARCH_GATE_MODE=report --
expect_rc 0 "QA1: report mode stays available when GITHUB_ACTIONS is unset (local run)"

# (TL3a, VEZHA-39 A2 TL fix) the four test hooks are refused in GitHub Actions as well: an env: entry or a line an earlier
# step wrote to the GITHUB_ENV file (ARCH_GATE_BIN=/bin/true, ARCH_GATE_ROOT=<empty tree>) would otherwise turn the gate
# into a no-op. run_gate always sets ARCH_GATE_BIN, so the ROOT / CONFIG / BASELINE cases name the hook that is refused first.
run_gate GITHUB_ACTIONS=true --
expect_rc 2 "TL3a planted: ARCH_GATE_BIN alone (the real tree, GITHUB_ACTIONS=true) is refused, exit 2"
expect_out 'ARCH_GATE_BIN is a test hook of test-arch-gate.sh and is refused in GitHub Actions' "TL3a: the ARCH_GATE_BIN refusal names the hook"
run_gate GITHUB_ACTIONS=true ARCH_GATE_ROOT="$work/qa1" --
expect_rc 2 "TL3a planted: ARCH_GATE_ROOT (an empty or other tree) is refused in GitHub Actions"
expect_out 'ARCH_GATE_ROOT is a test hook' "TL3a: the ARCH_GATE_ROOT refusal names the hook"
run_gate GITHUB_ACTIONS=true ARCH_GATE_CONFIG="$work/qa1/architecture.toml" --
expect_rc 2 "TL3a planted: ARCH_GATE_CONFIG (another layer map) is refused in GitHub Actions"
expect_out 'ARCH_GATE_CONFIG is a test hook' "TL3a: the ARCH_GATE_CONFIG refusal names the hook"
run_gate GITHUB_ACTIONS=true ARCH_GATE_BASELINE="$work/empty-baseline.txt" --
expect_rc 2 "TL3a planted: ARCH_GATE_BASELINE (another baseline) is refused in GitHub Actions"
expect_out 'ARCH_GATE_BASELINE is a test hook' "TL3a: the ARCH_GATE_BASELINE refusal names the hook"
run_gate GITHUB_ACTIONS=false ARCH_GATE_ROOT="$work/qa1" ARCH_GATE_CONFIG="$work/qa1/architecture.toml" ARCH_GATE_BASELINE="$work/empty-baseline.txt" --
expect_rc 1 "TL3a control: the same hooks stay available when GITHUB_ACTIONS is not 'true' (the planted violation is found)"

# (3) a crate that is only a PATH DEPENDENCY is a workspace member by itself (finding 3): its sources must be scanned,
# so it must be a [[crate]] of the map
pathdep() { # pathdep <name> [members-list]: the ok fixture with an explicit member list and crates/rogue reached by a path dependency
  fresh "$1" ok
  printf '[workspace]\nmembers = %s\nresolver = "2"\n' "${2:-[\"crates/core-domain\", \"crates/core-app\", \"crates/core-adapter\"]}" >"$work/$1/Cargo.toml"
  mkdir -p "$work/$1/crates/rogue/src"
  printf '[package]\nname = "rogue"\nversion = "0.0.0"\nedition = "2024"\n' >"$work/$1/crates/rogue/Cargo.toml"
  printf 'pub fn f() -> &'"'"'static str { "DELETE FROM users WHERE id = 1" }\n' >"$work/$1/crates/rogue/src/lib.rs"
}
rogue_found() { grep -q '^1 unmapped-crate crates/rogue/Cargo.toml$' "$work/$1.txt"; }
pathdep pd1
sed -i 's#^\[dependencies\]#[dependencies]\nrogue = { path = "../rogue" }#' "$work/pd1/crates/core-domain/Cargo.toml"
tool "$work/pd1" --emit "$work/pd1.txt" --mode report --verbose
if rogue_found pd1; then pass "QA3 planted: a crate reached only as a path dependency (not in members) is an unmapped-crate"; else fail "QA3: the path-only crate 'rogue' was not reported"; cat "$work/pd1.txt" >&2; fi
expect_out 'path dependency of crates/core-domain' "QA3: the finding names the crate that depends on it"
tool "$work/pd1" --mode ratchet --baseline "$work/empty-baseline.txt"
expect_rc 1 "QA3: the path-only crate fails the ratchet"
pathdep pd2
printf '\n[dev-dependencies]\nrogue = { path = "../rogue" }\n' >>"$work/pd2/crates/core-domain/Cargo.toml"
tool "$work/pd2" --emit "$work/pd2.txt" --mode report
if rogue_found pd2; then pass "QA3: a path dependency in [dev-dependencies] counts (cargo makes it a member as well)"; else fail "QA3: a dev path dependency was not reported"; fi
pathdep pd3
printf '\n[target.'"'"'cfg(unix)'"'"'.dependencies]\nrogue = { path = "../rogue" }\n' >>"$work/pd3/crates/core-domain/Cargo.toml"
tool "$work/pd3" --emit "$work/pd3.txt" --mode report
if rogue_found pd3; then pass "QA3: a path dependency under [target.*.dependencies] counts"; else fail "QA3: a target path dependency was not reported"; fi
pathdep pd4
printf '\n[dependencies.rogue]\npath = "../rogue"\n' >>"$work/pd4/crates/core-domain/Cargo.toml"
tool "$work/pd4" --emit "$work/pd4.txt" --mode report
if rogue_found pd4; then pass "QA3: the [dependencies.rogue] table form counts"; else fail "QA3: the table form was not reported"; fi
pathdep pd5
printf '[workspace]\nmembers = ["crates/core-domain", "crates/core-app", "crates/core-adapter"]\nresolver = "2"\n\n[workspace.dependencies]\nrogue = { path = "crates/rogue" }\n' >"$work/pd5/Cargo.toml"
tool "$work/pd5" --emit "$work/pd5.txt" --mode report
if rogue_found pd5; then pass "QA3: a path entry of [workspace.dependencies] counts"; else fail "QA3: a workspace.dependencies path entry was not reported"; fi
pathdep pd6
printf '[workspace]\nmembers = ["crates/core-domain", "crates/core-app", "crates/core-adapter"]\nresolver = "2"\n\n[patch.crates-io]\nserde = { path = "crates/rogue" }\n' >"$work/pd6/Cargo.toml"
tool "$work/pd6" --emit "$work/pd6.txt" --mode report
if rogue_found pd6; then pass "QA3: a [patch] path entry counts"; else fail "QA3: a patch path entry was not reported"; fi
pathdep pd7
mkdir -p "$work/pd7/crates/rogue2/src"
printf '[package]\nname = "rogue2"\nversion = "0.0.0"\nedition = "2024"\n' >"$work/pd7/crates/rogue2/Cargo.toml"
printf 'pub fn g() {}\n' >"$work/pd7/crates/rogue2/src/lib.rs"
printf '\n[dependencies]\nrogue2 = { path = "../rogue2" }\n' >>"$work/pd7/crates/rogue/Cargo.toml"
sed -i 's#^\[dependencies\]#[dependencies]\nrogue = { path = "../rogue" }#' "$work/pd7/crates/core-domain/Cargo.toml"
tool "$work/pd7" --emit "$work/pd7.txt" --mode report
if grep -q '^1 unmapped-crate crates/rogue2/Cargo.toml$' "$work/pd7.txt" && rogue_found pd7; then pass "QA3: path dependencies are followed transitively (rogue -> rogue2)"; else fail "QA3: a transitive path dependency was not reported"; cat "$work/pd7.txt" >&2; fi
pathdep pd8 '["crates/core-domain", "crates/core-app", "crates/core-adapter"]'
printf '[workspace]\nmembers = ["crates/core-domain", "crates/core-app", "crates/core-adapter"]\nexclude = ["crates/rogue"]\nresolver = "2"\n' >"$work/pd8/Cargo.toml"
sed -i 's#^\[dependencies\]#[dependencies]\nrogue = { path = "../rogue" }#' "$work/pd8/crates/core-domain/Cargo.toml"
tool "$work/pd8" --emit "$work/pd8.txt" --mode report
if rogue_found pd8; then pass "QA3: an exclude entry does not hide a crate that is built through a path dependency"; else fail "QA3: an excluded crate that is a path dependency was not reported"; fi
# once mapped, the crate is scanned: its SQL literal is a finding of the architecture gate
pathdep pd9
sed -i 's#^\[dependencies\]#[dependencies]\nrogue = { path = "../rogue" }#' "$work/pd9/crates/core-domain/Cargo.toml"
printf '\n[[crate]]\nname = "rogue"\npath = "crates/rogue"\nlayer = "domain"\n\n[[module]]\nglob = "crates/rogue/src/**"\nlayer = "domain"\n' >>"$work/pd9/architecture.toml"
tool "$work/pd9" --emit "$work/pd9.txt" --mode report
if grep -q '^1 raw-sql-literal crates/rogue/src/lib.rs$' "$work/pd9.txt" && ! grep -q 'unmapped-crate' "$work/pd9.txt"; then pass "QA3: mapped, the path-only crate is scanned (its SQL literal is found, no unmapped-crate)"; else fail "QA3: the mapped path-only crate was not scanned"; cat "$work/pd9.txt" >&2; fi
pathdep pd10
tool "$work/pd10" --emit "$work/pd10.txt" --mode report
if grep -q 'unmapped-crate' "$work/pd10.txt"; then fail "QA3 control: a crate nobody depends on and that is not a member was reported as unmapped-crate"; else pass "QA3 control: a crate that is neither a member nor a path dependency is not an unmapped-crate"; fi
# S-RAW-0b: ... but its Rust files are reached by no module tree of any [[crate]], which is a finding of its own
if grep -q '^1 unreachable-rust-file crates/rogue/src/lib.rs$' "$work/pd10.txt"; then pass "S-RAW-0b: the sources of that crate are an unreachable-rust-file (dead or hidden)"; else fail "S-RAW-0b: the sources of an unmapped, unreferenced crate were not reported as unreachable"; cat "$work/pd10.txt" >&2; fi
fresh pd11 ok
tool "$work/pd11" --mode strict
expect_rc 0 "QA3 control: the compliant fixture (core-app depends on its siblings by path) stays strict-green"

# (4) the SQL literal heuristic: Title-case, MERGE, one-name utility statements and the rest of the list (finding 4), and
# the prose that must stay quiet (the unit tests of sqlshape.rs hold the full lists)
fresh qa4 ok
{
  printf 'pub const SQL: &[&str] = &[\n'
  for s in 'Select id From users Where id = $1' 'MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN DELETE' 'TRUNCATE sessions' \
    'ANALYZE users' 'VACUUM users' 'LISTEN events' 'COMMENT ON TABLE t IS 1' 'NOTIFY events' 'CALL refresh_stats($1)' 'DO $$ BEGIN END $$' \
    'REFRESH MATERIALIZED VIEW m' 'SAVEPOINT sp' 'RELEASE SAVEPOINT sp' 'SHOW server_version' 'RESET ALL' 'DISCARD ALL' 'SET LOCAL x = 1'; do
    printf '    "%s",\n' "$s"
  done
  printf '];\n'
} >>"$work/qa4/crates/core-domain/src/pure.rs"
tool "$work/qa4" --emit "$work/qa4.txt" --mode report
if grep -q '^17 raw-sql-literal crates/core-domain/src/pure.rs$' "$work/qa4.txt"; then pass "QA4 planted: all 17 statements of the widened list are SQL literals"; else fail "QA4: expected 17 raw-sql-literal in pure.rs"; cat "$work/qa4.txt" >&2; fi
fresh qa4p ok
{
  printf 'pub const PROSE: &[&str] = &[\n'
  for s in 'Select a server from the list' 'Merge into main' 'ANALYZE failed' 'LISTEN port' 'LOCK poisoned' 'Set session timeout to 30 minutes' \
    'SHOW details' 'RESET the counter' 'DISCARD changes' 'CALL failed' 'Comment on this change'; do
    printf '    "%s",\n' "$s"
  done
  printf '];\n'
} >>"$work/qa4p/crates/core-domain/src/pure.rs"
tool "$work/qa4p" --mode strict
expect_rc 0 "QA4 control: the prose in the same shapes stays quiet (strict, exit 0)"

# (5) raw-query spellings (finding 5)
fresh qa5 ok
cat >>"$work/qa5/crates/core-domain/src/pure.rs" <<'XEOF'
pub async fn spellings(c: &dyn X, s: &str, stmt: S, p: P) {
    c.prepare_cached(s).await;
    c.prepare_typed_cached(s, &[]).await;
    c.query_typed_raw(s, p).await;
    c.execute(stmt).await;
    Client::execute(c, s, &[]).await;
}
XEOF
tool "$work/qa5" --emit "$work/qa5.txt" --mode report
if grep -q '^5 raw-sql-call crates/core-domain/src/pure.rs$' "$work/qa5.txt"; then pass "QA5 planted: prepare_cached, prepare_typed_cached, query_typed_raw, execute(stmt) and Client::execute(c, ..) are raw-sql-call"; else fail "QA5: expected 5 raw-sql-call"; cat "$work/qa5.txt" >&2; fi
fresh qa5q ok
printf 'pub async fn quiet(c: &dyn X, req: R) {\n    let _ = c.execute(req).await;\n}\n' >>"$work/qa5q/crates/core-domain/src/pure.rs"
tool "$work/qa5q" --mode strict
expect_rc 0 "QA5 control: a one-argument execute that is not a statement (an HTTP request) stays quiet"

# (6) the allowlist (finding 6): an approval is a work item key or a URL, a glob matches at most 3 files and never
# spans crates/ or names main.rs / lib.rs / mod.rs
allow6() { # allow6 <name> <file glob> <approval>
  fresh "$1" ok
  printf '\n[[allow_sql]]\nfile = "%s"\nreason = "maintenance statements without an ORM form"\napproval = "%s"\nowner = "team-core"\nexpires = "2026-08-01"\n' "$2" "$3" >>"$work/$1/architecture.toml"
  tool "$work/$1" --mode report
}
allow6 al_key crates/core-domain/src/pure.rs VEZHA-29
expect_rc 0 "QA6: an approval that is a work item key loads"
allow6 al_url crates/core-domain/src/pure.rs https://tracker.example.invalid/items/VEZHA-29
expect_rc 0 "QA6: an approval that is a URL loads"
allow6 al_text crates/core-domain/src/pure.rs 'owner agreed in chat'
expect_rc 2 "QA6 planted: a free-text approval is refused"
expect_out 'work item key' "QA6: the refusal says what an approval is"
allow6 al_na crates/core-domain/src/pure.rs 'n/a'
expect_rc 2 "QA6 planted: approval 'n/a' is refused"
allow6 al_mixed crates/core-domain/src/pure.rs 'VEZHA-29 owner decision'
expect_rc 2 "QA6: a key followed by free text is refused (the approval is the reference, nothing else)"
allow6 al_crates 'rust-backend/crates/**/pure.rs' VEZHA-29
expect_rc 2 "QA6 planted: a ** directly below crates/ is refused"
allow6 al_main crates/core-app/src/main.rs VEZHA-29
expect_rc 2 "QA6 planted: a waiver of a main.rs is refused"
expect_out 'crate root' "QA6: the main.rs refusal says why"
allow6 al_lib crates/core-domain/src/lib.rs VEZHA-29
expect_rc 2 "QA6 planted: a waiver of a lib.rs is refused"
fresh al_wide ok
for n in 1 2 3 4; do printf 'pub fn f%s() {}\n' "$n" >"$work/al_wide/crates/core-domain/src/wide_$n.rs"; printf 'pub mod wide_%s;\n' "$n" >>"$work/al_wide/crates/core-domain/src/lib.rs"; done
printf '\n[[allow_sql]]\nfile = "crates/core-domain/src/wide_?.rs"\nreason = "maintenance statements without an ORM form"\napproval = "VEZHA-29"\nowner = "team-core"\nexpires = "2026-08-01"\n' >>"$work/al_wide/architecture.toml"
tool "$work/al_wide" --mode report
expect_rc 2 "QA6 planted: a glob that matches 4 files is refused (at most 3)"
expect_out 'matches 4 files' "QA6: the refusal names the number of files"
sed -i 's#wide_?\.rs#wide_1.rs#' "$work/al_wide/architecture.toml"
tool "$work/al_wide" --mode report
expect_rc 0 "QA6 control: the same entry narrowed to one file loads"
fresh al_three ok
for n in 1 2 3; do printf 'pub fn f%s() {}\n' "$n" >"$work/al_three/crates/core-domain/src/wide_$n.rs"; printf 'pub mod wide_%s;\n' "$n" >>"$work/al_three/crates/core-domain/src/lib.rs"; done
printf '\n[[allow_sql]]\nfile = "crates/core-domain/src/wide_?.rs"\nreason = "maintenance statements without an ORM form"\napproval = "VEZHA-29"\nowner = "team-core"\nexpires = "2026-08-01"\n' >>"$work/al_three/architecture.toml"
tool "$work/al_three" --mode report
expect_rc 0 "QA6 control: a glob that matches exactly 3 files is allowed"

# ---- 16. S-RAW-0 (VEZHA-29, gate hardening; owner decision 2026-12-13: NO RAW SQL): the rules diesel-raw-escape,
# sql-file-outside-migrations and embed-migrations-outside-adapter. Each one fails the gate AS CI RUNS IT (default mode, empty
# baseline) on ONE planted case in a copy of the compliant fixture, and the compliant fixture stays green (section 14, a2ok).
plant_rs() { # plant_rs <name> <file in the copy> <text>: a copy of ok/ with the text appended to that file
  fresh "$1" ok
  printf '%s\n' "$3" >>"$work/$1/$2"
}
plant_file() { # plant_file <name> <path in the copy> <text>: a copy of ok/ with a new file
  fresh "$1" ok
  mkdir -p "$(dirname "$work/$1/$2")"
  printf '%s\n' "$3" >"$work/$1/$2"
}
# (a) diesel-raw-escape: every spelling is a finding in a domain file AND in the ADAPTER (the blind spot of the older rules: the
# adapter was exempt from them, and none of these strings is statement-shaped, so raw-sql-in-adapter never saw them)
n=0
for spelling in \
  'let _ = diesel::sql_query("x");' \
  'let _ = sql_query("x");' \
  'let _ = diesel::dsl::sql::<Bool>("x ~ 1");' \
  'let _ = sql::<Bool>("x");' \
  'let _ = l.sql("x");' \
  'p.push_sql("x");' \
  'let _ = Statement::from_string(b, "x");' \
  'let _: Option<SqlLiteral<Bool>> = None;' \
  'let _: Option<diesel::query_builder::SqlQuery> = None;' \
  'use diesel::connection::SimpleConnection;' \
  'use diesel_async::SimpleAsyncConnection;'; do
  n=$((n + 1))
  plant_rs "s0d$n" crates/core-domain/src/pure.rs "pub fn planted$n(l: L, p: P) { $spelling }"
  a2 "s0d$n"
  expect_rc 1 "S-RAW-0 planted (domain): $spelling"
  expect_out '\+1  diesel-raw-escape  crates/core-domain/src/pure.rs' "S-RAW-0 (domain $n): the escape hatch is named"
  plant_rs "s0a$n" crates/core-adapter/src/lib.rs "pub fn planted$n(l: L, p: P) { $spelling }"
  a2 "s0a$n"
  expect_rc 1 "S-RAW-0 planted (ADAPTER): $spelling"
  expect_out '\+1  diesel-raw-escape  crates/core-adapter/src/lib.rs' "S-RAW-0 (adapter $n): the escape hatch is named"
  expect_no_out '\+[0-9]+  raw-sql-in-adapter' "S-RAW-0 (adapter $n): the older adapter rule did not see it (the blind spot)"
done
plant_rs s0dq crates/core-domain/src/pure.rs 'pub fn quiet(a: A, sql_query: u32) -> u32 { a.sql(1, 2); sql_query + sql(1, 2) }'
a2 s0dq
expect_rc 0 "S-RAW-0 control: look-alike names (a two-argument sql, a variable called sql_query) are not escape hatches"
plant_rs s0dt crates/core-domain/src/pure.rs '#[cfg(test)]
mod more_tests {
    fn t() {
        let _ = diesel::sql_query("x");
    }
}'
a2 s0dt
expect_rc 0 "S-RAW-0 control: an escape hatch in #[cfg(test)] code never fails the gate"
expect_out '^diesel-raw-escape-test +2 +2 ' "S-RAW-0 control: the test-code escape hatches are counted as the informational twin (2 files)"
fresh s0dm ok
printf 'pub fn m() { tokio::select! { v = async { sql_query("x") } => { drop(v) } } }\n' >>"$work/s0dm/crates/core-adapter/src/lib.rs"
a2 s0dm
expect_rc 1 "S-RAW-0 planted: an escape hatch inside a free-form macro body of the adapter"
expect_out '\+1  diesel-raw-escape  crates/core-adapter/src/lib.rs' "S-RAW-0: the token scanner names it"
# the same rule is a NEW group for the ratchet: a violation moved to another file fails the PR guard's comparison
fresh s0mv
cp "$fixtures/bad/expected.txt" "$work/s0mv-baseline.txt"
printf 'pub fn m(l: L) { let _ = l.sql("x"); }\n' >"$work/s0mv/crates/core-adapter/src/engine2.rs"
tool "$work/s0mv" --mode ratchet --baseline "$work/s0mv-baseline.txt"
expect_rc 1 "S-RAW-0: a diesel-raw-escape in a new adapter file is a new group and fails the ratchet"
expect_out '\+1  diesel-raw-escape  crates/core-adapter/src/engine2.rs  \(0 -> 1\)' "S-RAW-0: the new group is named"
run_gate ARCH_GATE_ROOT="$work/s0mv" ARCH_GATE_CONFIG="$work/s0mv/architecture.toml" ARCH_GATE_BASELINE="$work/s0mv-baseline.txt" -- --refresh
expect_rc 1 "S-RAW-0: --refresh refuses to record the new group (only an owner-accepted --allow-increase does)"
expect_out '\+1  diesel-raw-escape  crates/core-adapter/src/engine2.rs' "S-RAW-0: the refused increase is printed"

# (b) sql-file-outside-migrations: a SQL file anywhere but the migrations directory and the listed operator scripts
n=0
for sqlfile in crates/core-domain/query.sql crates/core-adapter/sql/up.sql crates/core-adapter/migrations2/1.sql \
  crates/core-domain/migrations/1.sql scripts/ops/other.sql docs/Q.PSQL docs/a.pgsql docs/b.plpgsql docs/c.ddl .hidden/x.sql q.sql; do
  n=$((n + 1))
  plant_file "s0f$n" "$sqlfile" '-- planted
SELECT 1;'
  a2 "s0f$n"
  expect_rc 1 "S-RAW-0 planted: the SQL file $sqlfile"
  expect_out "\\+1  sql-file-outside-migrations  $sqlfile" "S-RAW-0: $sqlfile is named"
done
plant_file s0fm crates/core-adapter/migrations/0002_more/up.sql '-- inside the migrations directory
SELECT 1;'
a2 s0fm
expect_rc 0 "S-RAW-0 control: a SQL file inside the migrations directory is the one allowed place"
for skipped in target/x.sql rust-backend/target/debug/x.sql node_modules/p/x.sql frontend/node_modules/p/y.sql; do
  plant_file s0fs "$skipped" '-- build output'
  # S-RAW-0b (QA finding 4d): `target` is build output only beside a Cargo.toml, `node_modules` only beside a package.json
  case "$skipped" in
    rust-backend/target/*) printf '[workspace]\n' >"$work/s0fs/rust-backend/Cargo.toml" ;;
    node_modules/*) printf '{}\n' >"$work/s0fs/package.json" ;;
    frontend/node_modules/*) printf '{}\n' >"$work/s0fs/frontend/package.json" ;;
  esac
  a2 s0fs
  expect_rc 0 "S-RAW-0 control: $skipped is build output and is not entered"
done
plant_file s0fg vendored/q.sql '-- another tree'
printf 'gitdir: elsewhere\n' >"$work/s0fg/vendored/.git"
a2 s0fg
expect_rc 0 "S-RAW-0 control: a nested git checkout (a directory with its own .git) is another tree and is not entered"
plant_file s0fk tools/gen/a.sql '-- planted in a skipped directory'
sed -i 's#^workspace_manifests = .*#&\nsql_file_skip_dirs = ["tools/gen"]#' "$work/s0fk/architecture.toml"
a2 s0fk
expect_rc 0 "S-RAW-0 control: a directory of settings.sql_file_skip_dirs is not entered"
plant_file s0fk2 tools/gen/a.sql '-- planted, nothing skipped'
a2 s0fk2
expect_rc 1 "S-RAW-0 planted: the same file without the skip entry is a finding"
# the listed operator script is the only operator script: its neighbour is not
plant_file s0fo scripts/ops/report2.sql '-- a new operator script needs its own entry'
a2 s0fo
expect_rc 1 "S-RAW-0 planted: an operator script that is not on the list"
expect_no_out '\+[0-9]+  sql-file-outside-migrations  scripts/ops/report.sql' "S-RAW-0: the listed script itself is not named"
# a time-boxed [[ignore]] is the one waiver the rule has
plant_file s0fi scripts/ops/report2.sql '-- waived'
printf '\n[[ignore]]\nfile = "scripts/ops/report2.sql"\nrule = "sql-file-outside-migrations"\nreason = "a script under review for the migrations directory"\nowner = "fixture-owner"\nexpires = "2026-08-01"\n' >>"$work/s0fi/architecture.toml"
a2 s0fi
expect_rc 0 "S-RAW-0: an [[ignore]] waives a SQL file like any other finding"
# the allow list is kept equal to reality and strict in shape (exit 2: a refused config, never a silent pass)
fresh s0fs1 ok
rm -f "$work/s0fs1/scripts/ops/report.sql"
a2 s0fs1
expect_rc 2 "S-RAW-0 planted: an allow entry whose file is gone (a dead allowance would admit it again unseen)"
expect_out 'names no SQL file of the tree' "S-RAW-0: the refusal says so"
sqlallow() { # sqlallow <name> <printf-body of one [[sql_file_allow]] table>
  fresh "$1" ok
  # shellcheck disable=SC2059
  printf "\n[[sql_file_allow]]\n$2" >>"$work/$1/architecture.toml"
  a2 "$1"
}
good_allow='reason = "fixture operator script run by hand with psql"\napproval = "VEZHA-29"\nowner = "fixture-owner"\n'
sqlallow sa_dup "file = \"scripts/ops/report.sql\"\n$good_allow"
expect_rc 2 "S-RAW-0 planted: the same operator script listed twice"
sqlallow sa_glob "file = \"scripts/ops/*.sql\"\n$good_allow"
expect_rc 2 "S-RAW-0 planted: a glob in [[sql_file_allow]] (an exact path only)"
sqlallow sa_ext "file = \"scripts/ops/run.sh\"\n$good_allow"
expect_rc 2 "S-RAW-0 planted: a [[sql_file_allow]] file that is not a SQL file"
sqlallow sa_root "file = \"report.sql\"\n$good_allow"
expect_rc 2 "S-RAW-0 planted: a [[sql_file_allow]] file at the repository root (no directory)"
sqlallow sa_up "file = \"scripts/../scripts/ops/report.sql\"\n$good_allow"
expect_rc 2 "S-RAW-0 planted: a [[sql_file_allow]] path with .."
sqlallow sa_text 'file = "scripts/ops/other.sql"\nreason = "fixture operator script run by hand with psql"\napproval = "owner said so"\nowner = "fixture-owner"\n'
expect_rc 2 "S-RAW-0 planted: a free-text approval in [[sql_file_allow]]"
sqlallow sa_short 'file = "scripts/ops/other.sql"\nreason = "psql"\napproval = "VEZHA-29"\nowner = "fixture-owner"\n'
expect_rc 2 "S-RAW-0 planted: a reason under 20 characters in [[sql_file_allow]]"
sqlallow sa_noowner 'file = "scripts/ops/other.sql"\nreason = "fixture operator script run by hand with psql"\napproval = "VEZHA-29"\n'
expect_rc 2 "S-RAW-0 planted: no owner in [[sql_file_allow]]"
sqlallow sa_exp 'file = "scripts/ops/other.sql"\nreason = "fixture operator script run by hand with psql"\napproval = "VEZHA-29"\nowner = "fixture-owner"\nexpires = "2026-08-01"\n'
expect_rc 2 "S-RAW-0 planted: an expiry field in [[sql_file_allow]] (it is a decision, not a waiver: unknown field)"
for glob in '**' 'crates/*/migrations/**' 'crates/core-adapter/migrations' 'migrations/**' 'crates/core-adapter/**/migrations/**'; do
  fresh s0bg ok
  sed -i "s#^sql_migration_globs = .*#sql_migration_globs = [\"$glob\"]#" "$work/s0bg/architecture.toml"
  tool "$work/s0bg" --mode report
  expect_rc 2 "S-RAW-0 planted: settings.sql_migration_globs '$glob' is too broad or not a directory"
done
fresh s0bs ok
sed -i 's#^workspace_manifests = .*#&\nsql_file_skip_dirs = ["tools/*"]#' "$work/s0bs/architecture.toml"
tool "$work/s0bs" --mode report
expect_rc 2 "S-RAW-0 planted: a glob in settings.sql_file_skip_dirs"
fresh s0bn ok
sed -i '/^sql_migration_globs/d' "$work/s0bn/architecture.toml"
a2 s0bn
expect_rc 1 "S-RAW-0 planted: no migrations glob at all (the migrations directory is then a finding too)"
expect_out '\+1  sql-file-outside-migrations  crates/core-adapter/migrations/0001_init/up.sql' "S-RAW-0: without sql_migration_globs the former migration is named"
# a moved SQL file is a new group
fresh s0fmv
cp "$fixtures/bad/expected.txt" "$work/s0fmv-baseline.txt"
mv "$work/s0fmv/crates/core-adapter/sql/stray-up.sql" "$work/s0fmv/crates/core-adapter/sql/stray-moved.sql"
tool "$work/s0fmv" --mode ratchet --baseline "$work/s0fmv-baseline.txt"
expect_rc 1 "S-RAW-0: a SQL file renamed or moved is a new group and fails the ratchet"
expect_out '\+1  sql-file-outside-migrations  crates/core-adapter/sql/stray-moved.sql  \(0 -> 1\)' "S-RAW-0: the new name is a new group"
# an include_str! / include_bytes! of a SQL file in production code: judged by where the path RESOLVES
n=0
for include in \
  'include_str!("../sql/q.sql")' \
  'include_bytes!("q.sql")' \
  'include_str!("../migrations2/q.psql")' \
  'include_str!("/etc/q.sql")' \
  'include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/sql/q.sql"))'; do
  n=$((n + 1))
  plant_rs "s0i$n" crates/core-adapter/src/lib.rs "pub const INC$n: &[u8] = $include;"
  a2 "s0i$n"
  expect_rc 1 "S-RAW-0 planted (adapter): $include"
  expect_out '\+1  sql-file-outside-migrations  crates/core-adapter/src/lib.rs' "S-RAW-0 (include $n): the including file is named"
done
for include in \
  'include_str!("../migrations/0001_init/up.sql")' \
  'include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/migrations/0001_init/up.sql"))' \
  'include_str!("notes.txt")'; do
  plant_rs s0ii crates/core-adapter/src/lib.rs "pub const INC: &str = $include;"
  a2 s0ii
  expect_no_out '\+[0-9]+  sql-file-outside-migrations' "S-RAW-0 control: $include is not an include of a SQL file outside the migrations"
done
plant_rs s0it crates/core-domain/src/pure.rs '#[cfg(test)]
mod inc_tests {
    const Q: &str = include_str!("../sql/q.sql");
}'
a2 s0it
expect_no_out '\+[0-9]+  sql-file-outside-migrations' "S-RAW-0 control: an include of a SQL file in test code is judged by the informational raw-sql-literal-test only"

# (c) embed-migrations-outside-adapter: the migration facility belongs to the adapter crate
n=0
for use in \
  'use diesel_migrations::embed_migrations;' \
  'use diesel_migrations::MigrationHarness;' \
  'use diesel::migration::Migration;' \
  'pub fn m() { embed_migrations!("migrations"); }' \
  'pub fn m() { let _ = diesel_migrations::FileBasedMigrations::find_migrations_directory(); }' \
  'pub fn m<H: MigrationHarness<Pg>>(_h: &mut H) {}' \
  'extern crate diesel_migrations;'; do
  n=$((n + 1))
  plant_rs "s0e$n" crates/core-domain/src/pure.rs "$use"
  a2 "s0e$n"
  expect_rc 1 "S-RAW-0 planted (domain): $use"
  expect_out '\+1  embed-migrations-outside-adapter  crates/core-domain/src/pure.rs' "S-RAW-0 (migrations $n): the facility is named"
  plant_rs "s0ea$n" crates/core-adapter/src/lib.rs "$use"
  a2 "s0ea$n"
  expect_no_out '\+[0-9]+  embed-migrations-outside-adapter' "S-RAW-0 control (adapter): $use is where the facility belongs"
done
fresh s0ec ok
sed -i 's#^\[dependencies\]#[dependencies]\ndiesel_migrations = "2"#' "$work/s0ec/crates/core-domain/Cargo.toml"
a2 s0ec
expect_rc 1 "S-RAW-0 planted: a dependency on diesel_migrations in a crate that is not the adapter"
expect_out '\+1  embed-migrations-outside-adapter  crates/core-domain/Cargo.toml' "S-RAW-0: the manifest is named"
fresh s0ecd ok
printf '\n[dev-dependencies]\ndiesel_migrations = "2"\n' >>"$work/s0ecd/crates/core-domain/Cargo.toml"
a2 s0ecd
expect_rc 0 "S-RAW-0 control: a dev-dependency on diesel_migrations is test code (informational only)"
fresh s0eca ok
sed -i 's#^\[dependencies\]#[dependencies]\ndiesel_migrations = "2"#' "$work/s0eca/crates/core-adapter/Cargo.toml"
a2 s0eca
expect_rc 0 "S-RAW-0 control: the adapter crate may depend on diesel_migrations"
plant_rs s0et crates/core-domain/src/pure.rs '#[cfg(test)]
mod mig_tests {
    use diesel_migrations::embed_migrations;
}'
a2 s0et
expect_rc 0 "S-RAW-0 control: the migration facility in test code never fails the gate"
expect_out '^embed-migrations-outside-adapter-test +1 +1 ' "S-RAW-0 control: it is counted as the informational twin"

# ---- 17. S-RAW-0 independent QA (run8-sraw0-qa, rust-backend/TESTING.md "VEZHA-29 S-RAW-0 QA"): forms of the three rules that the
# mutation run of the QA found NO check for (mutants 83 to 85, 89, 90, 92 and the ones it added later survived the checks above)
# (a) more spellings of an escape hatch, in a domain file AND in the adapter
n=0
for spelling in \
  'let _: Option<UncheckedBind<A, B>> = None;' \
  'let _ = diesel::expression::sql_literal::sql::<Bool>("x");' \
  'let _ = Statement::from_sql_and_values(b, "x", v);' \
  'let _ = Expr::cust_with_expr("x", v);' \
  'let _ = Func::cust(f);' \
  'let _ = sql("x");' \
  'let _ = alias::sql::<Bool>("x");' \
  'let _ = sea_query::Query::select();'; do
  n=$((n + 1))
  plant_rs "s0q$n" crates/core-domain/src/pure.rs "pub fn planted_q$n(l: L, p: P) { $spelling }"
  a2 "s0q$n"
  expect_rc 1 "S-RAW-0 QA planted (domain): $spelling"
  expect_out '\+1  diesel-raw-escape  crates/core-domain/src/pure.rs' "S-RAW-0 QA (domain $n): the escape hatch is named"
  plant_rs "s0qa$n" crates/core-adapter/src/lib.rs "pub fn planted_q$n(l: L, p: P) { $spelling }"
  a2 "s0qa$n"
  expect_rc 1 "S-RAW-0 QA planted (ADAPTER): $spelling"
  expect_out '\+1  diesel-raw-escape  crates/core-adapter/src/lib.rs' "S-RAW-0 QA (adapter $n): the escape hatch is named"
done
# (b) the names of the migration facility that no check listed
n=0
for use in \
  'pub fn m(_h: HarnessWithOutput<A, B>) {}' \
  'pub fn m(_h: &mut impl AsyncMigrationHarness<Pg>) {}' \
  'pub fn m(_e: EmbeddedMigrations) {}'; do
  n=$((n + 1))
  plant_rs "s0qm$n" crates/core-domain/src/pure.rs "$use"
  a2 "s0qm$n"
  expect_rc 1 "S-RAW-0 QA planted (domain): $use"
  expect_out '\+1  embed-migrations-outside-adapter  crates/core-domain/src/pure.rs' "S-RAW-0 QA (migrations $n): the facility is named"
done
# (c) an include that climbs out of the migrations directory again resolves OUTSIDE it; one that stays in is inside
plant_rs s0qi1 crates/core-adapter/src/lib.rs 'pub const INC: &str = include_str!("../migrations/../sql/q.sql");'
a2 s0qi1
expect_rc 1 "S-RAW-0 QA planted (adapter): include_str! through migrations/.. resolves outside"
expect_out '\+1  sql-file-outside-migrations  crates/core-adapter/src/lib.rs' "S-RAW-0 QA: the including file is named"
plant_rs s0qi2 crates/core-adapter/src/lib.rs 'pub const INC: &str = include_str!("../migrations/0001_init/../0001_init/up.sql");'
a2 s0qi2
expect_no_out '\+[0-9]+  sql-file-outside-migrations' "S-RAW-0 QA control: a .. that stays inside the migrations directory is inside"
# (d) a file whose path merely ENDS WITH a listed operator script is not that script (the allowance is by exact path)
plant_file s0qe1 crates/core-domain/scripts/ops/report.sql '-- planted
SELECT 1;'
a2 s0qe1
expect_rc 1 "S-RAW-0 QA planted: a SQL file whose path ends with the listed operator script is not the listed script"
expect_out '\+1  sql-file-outside-migrations  crates/core-domain/scripts/ops/report.sql' "S-RAW-0 QA: the lookalike is named"
# (e) the refusals of [[sql_file_allow]] above only check the exit code, and the plants name files that do not exist, so the
# "names no SQL file of the tree" refusal fires first and hides whether the validation behind it works (the QA mutants 102 and
# 104 survived for that reason). The same plants, now checked for the TEXT of the refusal that must come first:
sqlallow sq_glob "file = \"scripts/ops/*.sql\"\n$good_allow"
expect_out 'no wildcard' "S-RAW-0 QA: a glob is refused because it is a glob (not as a dead allowance)"
sqlallow sq_ext "file = \"scripts/ops/run.sh\"\n$good_allow"
expect_out 'it is not a SQL file' "S-RAW-0 QA: a non-SQL file is refused because of its extension"
sqlallow sq_root "file = \"report.sql\"\n$good_allow"
expect_out 'name the directory too' "S-RAW-0 QA: a file at the repository root is refused because it has no directory"
sqlallow sq_up "file = \"scripts/../scripts/ops/report.sql\"\n$good_allow"
expect_out 'no empty, `.` or `..` segment' "S-RAW-0 QA: a .. segment is refused as such"
sqlallow sq_text 'file = "scripts/ops/other.sql"\nreason = "fixture operator script run by hand with psql"\napproval = "owner said so"\nowner = "fixture-owner"\n'
expect_out 'must be a work item key' "S-RAW-0 QA: a free-text approval is refused because of the approval"
sqlallow sq_short 'file = "scripts/ops/other.sql"\nreason = "psql"\napproval = "VEZHA-29"\nowner = "fixture-owner"\n'
expect_out 'needs at least' "S-RAW-0 QA: a short reason is refused because of the reason"
# a migrations glob of two literal directories is too broad (the loop of section 16 has one segment, wildcards and a missing /**)
fresh s0bg2 ok
sed -i 's#^sql_migration_globs = .*#sql_migration_globs = ["crates/migrations/**"]#' "$work/s0bg2/architecture.toml"
tool "$work/s0bg2" --mode report
expect_rc 2 "S-RAW-0 QA planted: settings.sql_migration_globs 'crates/migrations/**' (two directories) is too broad"
expect_out 'at least three literal directories' "S-RAW-0 QA: the refusal names the rule"
# a skip directory is a relative path without a trailing slash and without wildcards (the glob case is checked above)
n=0
for skip in '/etc' 'tools/' 'tools/../x' ' tools'; do
  n=$((n + 1))
  fresh "s0bs$n" ok
  sed -i "s#^workspace_manifests = .*#&\nsql_file_skip_dirs = [\"$skip\"]#" "$work/s0bs$n/architecture.toml"
  tool "$work/s0bs$n" --mode report
  expect_rc 2 "S-RAW-0 QA planted: settings.sql_file_skip_dirs '$skip' is not a relative directory path"
  expect_out 'a directory path relative to the root' "S-RAW-0 QA: the refusal names the rule ($n)"
done
# the migration facility in a BUILD dependency of a crate that is not the adapter is as much a finding as in [dependencies]
fresh s0qb ok
printf '\n[build-dependencies]\ndiesel_migrations = "2"\n' >>"$work/s0qb/crates/core-domain/Cargo.toml"
a2 s0qb
expect_rc 1 "S-RAW-0 QA planted: a build-dependency on diesel_migrations in a crate that is not the adapter"
expect_out '\+1  embed-migrations-outside-adapter  crates/core-domain/Cargo.toml' "S-RAW-0 QA: the manifest is named"


# ---- 18. S-RAW-0b (VEZHA-29): the holes the independent QA of S-RAW-0 found (rust-backend/TESTING.md "VEZHA-29 S-RAW-0 QA", findings
# 1 to 10). Every plant is a COPY of ok/ with one change; the gate must go red and name the file, and each control must stay green.
hit() { # hit <name> <file> <rule> <label>: arch-gate.sh in CI mode on the plant: exit 1 and a new group of <rule> in <file>
  a2 "$1"
  expect_rc 1 "$4"
  expect_out "\\+[1-9][0-9]*  $3  $2" "$4: the file is named"
}
quiet() { # quiet <name> <label>: the plant is green
  a2 "$1"
  expect_rc 0 "$2"
}
setcfg() { # setcfg <name> <settings lines>: lines added to [settings] of the plant's map
  sed -i "s#^workspace_manifests = .*#&\n$2#" "$work/$1/architecture.toml"
}
# the database-crate lists: the checker's own judgement of what a database crate is, plus the allowance of the one dependency the ok
# fixture's adapter really has
dbcfg() { # dbcfg <name>
  setcfg "$1" 'db_crate_names = ["rusqlite", "postgres", "libpq", "pq-sys", "mysql", "tiberius", "bb8-postgres", "odbc-api", "scylla", "tokio-postgres", "sqlx"]\ndb_crate_name_parts = ["postgres", "sql", "pq", "odbc"]'
  printf '\n[[db_crate_allow]]\nmanifest = "crates/core-adapter/Cargo.toml"\ncrates = ["tokio-postgres"]\nreason = "the fixture adapter names its driver"\napproval = "VEZHA-29"\nowner = "fixture-owner"\n' >>"$work/$1/architecture.toml"
}

# (a) hole 1: a path that RESOLVES to an escape hatch is flagged where it is used (module alias, rename, re-export, function value,
# macro body), in a domain file AND in the adapter
n=0
for spelling in \
  'use diesel::dsl as d; pub fn pa() { let _ = d::sql::<Bool>("x"); }' \
  'use diesel::dsl as d; pub fn pa(t: T) { let _ = t.filter(d::sql("x = 1")); }' \
  'use diesel::dsl as d; pub fn pa() { let _ = Some("x").map(d::sql::<Bool>); }' \
  'use diesel::dsl::{self as d}; pub fn pa(t: T) { let _ = t.filter(d::sql("x")); }' \
  'use diesel::{dsl as dd, sql_types::Bool}; pub fn pa(t: T) { let _ = t.filter(dd::sql("x")); }' \
  'use diesel::expression::sql_literal as sl; pub fn pa(t: T) { let _ = t.filter(sl::sql("x")); }' \
  'use diesel::query_builder::functions as fns; pub fn pa() { let _ = fns::sql_query("x"); }' \
  'extern crate diesel as dz; pub fn pa(t: T) { let _ = t.filter(dz::dsl::sql("x")); }' \
  'use diesel::*; use dsl as d; pub fn pa() { let _ = d::sql::<Bool>("x"); }' \
  'use diesel::dsl as d; pub fn pa() { let _ = vec![d::sql::<Bool>("x")]; }' \
  'use diesel::dsl as d; pub fn pa() { let _ = format!("{:?}", d::sql::<Bool>("x")); }' \
  'use diesel::dsl as d; pub async fn pa() { tokio::select! { v = async { d::sql::<Bool>("x") } => { drop(v) } } }' \
  'macro_rules! id { ($($t:tt)*) => { $($t)* } } id! { use diesel::dsl as d; pub fn pa() { let _ = d::sql::<Bool>("x"); } }' \
  'use diesel::dsl::sql as raw; pub fn pa() { let _ = raw::<Bool>("x"); }' \
  'use diesel as d; pub fn pa() { let _ = d::dsl::sql::<Bool>("x"); }'; do
  n=$((n + 1))
  plant_rs "s0b1$n" crates/core-domain/src/pure.rs "$spelling"
  hit "s0b1$n" crates/core-domain/src/pure.rs diesel-raw-escape "S-RAW-0b planted (domain, alias $n): $spelling"
  plant_rs "s0b1a$n" crates/core-adapter/src/lib.rs "$spelling"
  hit "s0b1a$n" crates/core-adapter/src/lib.rs diesel-raw-escape "S-RAW-0b planted (ADAPTER, alias $n): $spelling"
done
# the alias is made in ANOTHER file (a `pub use` re-export of one module, the call in a second one)
plant_rs s0b1x crates/core-domain/src/pure.rs 'pub mod reexport { pub use diesel::dsl as q; }'
printf 'pub fn pb() { let _ = q::sql::<Bool>("x"); }\n' >>"$work/s0b1x/crates/core-domain/src/legacy.rs"
hit s0b1x crates/core-domain/src/legacy.rs diesel-raw-escape "S-RAW-0b planted: an alias re-exported in one file and used in another"
plant_rs s0b1y crates/core-adapter/src/lib.rs 'pub mod reexport { pub use diesel::dsl as q; }'
printf 'pub fn pb() { let _ = crate::reexport::q::sql::<Bool>("x"); }\n' >>"$work/s0b1y/crates/core-adapter/src/maintenance.rs"
hit s0b1y crates/core-adapter/src/maintenance.rs diesel-raw-escape "S-RAW-0b planted: the re-exported alias reached through its full path in a second adapter file"
# a function alias re-exported in one file (flagged there) and CALLED in another one: only the alias table finds the call
plant_rs s0b1z crates/core-domain/src/pure.rs 'pub mod rx { pub use diesel::dsl::sql as raw; }'
printf 'use crate::pure::rx::raw;\npub fn pb(t: T) { let _ = t.filter(raw("x = 1")); }\n' >>"$work/s0b1z/crates/core-domain/src/legacy.rs"
hit s0b1z crates/core-domain/src/legacy.rs diesel-raw-escape "S-RAW-0b planted: a call of an alias of diesel::dsl::sql that another file re-exports"
# an alias made INSIDE a macro body (only a token walk can read it) and used OUTSIDE it, without a turbofish: only the alias table sees it
plant_rs s0b1m crates/core-domain/src/pure.rs 'macro_rules! id { ($($t:tt)*) => { $($t)* } }
id! { use diesel::dsl as d; }
pub fn pa(t: T) { let _ = t.filter(d::sql("x = 1")); }'
hit s0b1m crates/core-domain/src/pure.rs diesel-raw-escape "S-RAW-0b planted: an alias made inside a free-form macro body and used outside it"
# the part no parser can read: a free-form macro body of a file that mentions diesel is read lexically (fail closed)
plant_rs s0b1l crates/core-domain/src/pure.rs 'use diesel::prelude::*; macro_rules! m { () => { mystery::sql(x) } }'
hit s0b1l crates/core-domain/src/pure.rs diesel-raw-escape "S-RAW-0b planted: an unreadable macro body that names \`mystery::sql\` in a diesel file"
# controls: an alias of something harmless, a typed call, a local module called d, a file that does not mention diesel
plant_rs s0b1q crates/core-domain/src/pure.rs 'use diesel::dsl as d; pub fn pa() { let _ = d::now; let _ = d::count_star(); }'
quiet s0b1q "S-RAW-0b control: an alias of diesel::dsl used for typed functions is not an escape hatch"
plant_rs s0b1r crates/core-domain/src/pure.rs 'mod d { pub fn sql(a: u8, b: u8) -> u8 { a + b } } pub fn pa() { let _ = d::sql(1, 2); }'
quiet s0b1r "S-RAW-0b control: a local module d with a two-argument sql() is not an alias of anything"
plant_rs s0b1s crates/core-domain/src/pure.rs 'macro_rules! m { () => { mystery::sql(x) } }'
quiet s0b1s "S-RAW-0b control: the lexical reading applies to files that mention diesel only"
plant_rs s0b1t crates/core-domain/src/pure.rs 'use diesel::prelude::*; macro_rules! m { () => { fn sql(a: u32) {} } }'
quiet s0b1t "S-RAW-0b control: a macro body that DEFINES a helper called sql is not a use of the escape hatch"

# (b) hole 2: AstPass / QueryBuilder text methods in path form, with a qualified self type, as a function value
n=0
for spelling in \
  'pub fn pa(mut a: AstPass<Pg>) { AstPass::push_sql(&mut a, "x"); }' \
  'pub fn pa(mut a: AstPass<Pg>) { <AstPass<Pg>>::push_sql(&mut a, "x"); }' \
  'pub fn pa() { let _g = AstPass::<Pg>::push_sql; }' \
  'pub fn pa(mut b: B) { <B as QueryBuilder<Pg>>::push_identifier(&mut b, "x").unwrap(); }' \
  'pub fn pa(mut b: B) { b.push_identifier("x").unwrap(); }' \
  'pub fn pa() { let _g = QueryBuilder::push_sql; }'; do
  n=$((n + 1))
  plant_rs "s0b2$n" crates/core-domain/src/pure.rs "$spelling"
  hit "s0b2$n" crates/core-domain/src/pure.rs diesel-raw-escape "S-RAW-0b planted (domain, text method $n): $spelling"
  plant_rs "s0b2a$n" crates/core-adapter/src/lib.rs "$spelling"
  hit "s0b2a$n" crates/core-adapter/src/lib.rs diesel-raw-escape "S-RAW-0b planted (ADAPTER, text method $n): $spelling"
done
plant_rs s0b2q crates/core-adapter/src/lib.rs 'pub fn pa(mut p: P) { p.push_bind_param::<Int4, _>(&1).unwrap(); }'
quiet s0b2q "S-RAW-0b control: push_bind_param is a typed bind, not a text method"

# (c) hole 3: typed bindings that carry raw text: the place, the shape of a sql_name, the operator text
n=0
for decl in \
  'diesel::define_sql_function! { fn lower(x: Text) -> Text; }' \
  'diesel::sql_function! { fn lower(x: Text) -> Text; }' \
  'diesel::infix_operator!(Match, " ~ ");' \
  'diesel::postfix_operator!(Desc, " DESC");' \
  'diesel::prefix_operator!(Neg, "NOT ");' \
  '#[diesel::declare_sql_function] extern "SQL" { fn lower(x: Text) -> Text; }'; do
  n=$((n + 1))
  plant_rs "s0b3$n" crates/core-domain/src/pure.rs "$decl"
  hit "s0b3$n" crates/core-domain/src/pure.rs diesel-raw-escape "S-RAW-0b planted (domain): a typed-binding declaration outside the listed modules: $decl"
  plant_rs "s0b3a$n" crates/core-adapter/src/lib.rs "$decl"
  hit "s0b3a$n" crates/core-adapter/src/lib.rs diesel-raw-escape "S-RAW-0b planted (ADAPTER): a typed-binding declaration outside the listed modules: $decl"
done
# inside a listed module a declaration with a plain name is fine
plant_rs s0b3l crates/core-adapter/src/lib.rs 'diesel::define_sql_function! { #[sql_name = "now"] fn pg_now() -> Timestamptz; }
diesel::define_sql_function! { fn lower(x: Text) -> Text; }
diesel::infix_operator!(Match, " ~ ");
diesel::infix_operator!(NotMatchCi, " !~* ", Bool);
diesel::infix_operator!(Concat, "||");
#[diesel::declare_sql_function] extern "SQL" { #[sql_name = "pg_catalog.length"] fn length(x: Text) -> Int4; }'
setcfg s0b3l 'sql_binding_globs = ["crates/core-adapter/src/lib.rs"]\nsql_operator_tokens = ["~", "!~", "~*", "!~*", "||"]'
quiet s0b3l "S-RAW-0b control: plain names and listed operators in a listed module are typed bindings, not raw text"
n=0
for bad in \
  '#[sql_name = "1) OR (true"]' \
  '#[sql_name = "pg_sleep(1); --"]' \
  '#[sql_name = "Upper"]' \
  '#[sql_name = "a.b.c"]' \
  '#[sql_name = ""]' \
  '#[sql_name = "a b"]'; do
  n=$((n + 1))
  plant_rs "s0b3s$n" crates/core-adapter/src/lib.rs "diesel::define_sql_function! { $bad fn evil(x: Text) -> Text; }"
  setcfg "s0b3s$n" 'sql_binding_globs = ["crates/core-adapter/src/lib.rs"]'
  hit "s0b3s$n" crates/core-adapter/src/lib.rs diesel-raw-escape "S-RAW-0b planted: $bad in a LISTED module (the shape is checked wherever the declaration stands)"
  plant_rs "s0b3t$n" crates/core-domain/src/pure.rs "diesel::table! { $bad evil (id) { id -> Int4, } }"
  hit "s0b3t$n" crates/core-domain/src/pure.rs diesel-raw-escape "S-RAW-0b planted: $bad inside table! anywhere"
  plant_rs "s0b3u$n" crates/core-domain/src/pure.rs "$bad pub struct Evil;"
  hit "s0b3u$n" crates/core-domain/src/pure.rs diesel-raw-escape "S-RAW-0b planted: $bad as an attribute"
done
n=0
for bad in \
  '" = 1 OR true OR 1 = "' \
  '" ; DROP TABLE t; SELECT "' \
  '"  ~  "' \
  '" LIKE "' \
  '""' \
  'concat!(" ", "~")'; do
  n=$((n + 1))
  plant_rs "s0b3o$n" crates/core-adapter/src/lib.rs "diesel::infix_operator!(Raw, $bad);"
  setcfg "s0b3o$n" 'sql_binding_globs = ["crates/core-adapter/src/lib.rs"]\nsql_operator_tokens = ["~", "!~", "~*", "!~*", "||"]'
  hit "s0b3o$n" crates/core-adapter/src/lib.rs diesel-raw-escape "S-RAW-0b planted: infix_operator! with the text $bad in a listed module"
done
plant_rs s0b3p crates/core-adapter/src/lib.rs 'diesel::infix_operator!(Eq, " = ");'
setcfg s0b3p 'sql_binding_globs = ["crates/core-adapter/src/lib.rs"]\nsql_operator_tokens = ["~"]'
hit s0b3p crates/core-adapter/src/lib.rs diesel-raw-escape "S-RAW-0b planted: an operator that is not in sql_operator_tokens (the list is closed)"
plant_rs s0b3q crates/core-domain/src/pure.rs '#[cfg(test)] mod t { diesel::define_sql_function! { #[sql_name = "1) OR (true"] fn evil(x: Text) -> Text; } }'
a2 s0b3q
expect_rc 0 "S-RAW-0b control: the same declaration in test code is the informational twin"
expect_out '^diesel-raw-escape-test +[1-9]' "S-RAW-0b control: ... counted as diesel-raw-escape-test"
fresh s0b3g ok
setcfg s0b3g 'sql_binding_globs = ["crates/core-adapter/*"]'
tool "$work/s0b3g" --mode report
expect_rc 2 "S-RAW-0b planted: a wide glob in settings.sql_binding_globs is refused"
fresh s0b3h ok
setcfg s0b3h 'sql_operator_tokens = ["LIKE"]'
tool "$work/s0b3h" --mode report
expect_rc 2 "S-RAW-0b planted: a letter in settings.sql_operator_tokens is refused (an operator is symbols only)"

# (d) hole 4: production Rust the gate did not read, or read as test code
# (4a) an include! of a file that a #[cfg(test)] mod also names: the file is production
plant_rs s0b4a crates/core-domain/src/pure.rs '#[cfg(test)]
mod hidden_inc;
pub mod prod { include!("pure/hidden_inc.rs"); }'
mkdir -p "$work/s0b4a/crates/core-domain/src/pure"
printf 'pub fn f() { let _ = diesel::sql_query("x"); }\n' >"$work/s0b4a/crates/core-domain/src/pure/hidden_inc.rs"
hit s0b4a crates/core-domain/src/pure/hidden_inc.rs diesel-raw-escape "S-RAW-0b planted: a file named by a #[cfg(test)] mod AND included by production code is production"
plant_rs s0b4b crates/core-domain/src/pure.rs '#[cfg(test)]
mod hidden_inc;'
mkdir -p "$work/s0b4b/crates/core-domain/src/pure"
printf 'pub fn f() { let _ = diesel::sql_query("x"); }\n' >"$work/s0b4b/crates/core-domain/src/pure/hidden_inc.rs"
a2 s0b4b
expect_rc 0 "S-RAW-0b control: the same file named by the #[cfg(test)] mod ALONE is test code (informational twin)"
expect_out '^diesel-raw-escape-test +[1-9]' "S-RAW-0b control: ... counted as the twin"
plant_rs s0b4c crates/core-domain/src/pure.rs 'include!("../tests_dir/helper.rs");'
mkdir -p "$work/s0b4c/crates/core-domain/tests_dir"
printf 'pub fn f() { let _ = diesel::sql_query("x"); }\n' >"$work/s0b4c/crates/core-domain/tests_dir/helper.rs"
hit s0b4c crates/core-domain/tests_dir/helper.rs diesel-raw-escape "S-RAW-0b planted: include! of a file in an ordinary directory is read (and judged as production)"
plant_rs s0b4d crates/core-domain/src/pure.rs 'include!("../tests/helper.rs");'
mkdir -p "$work/s0b4d/crates/core-domain/tests"
printf 'pub fn f() { let _ = diesel::sql_query("x"); }\n' >"$work/s0b4d/crates/core-domain/tests/helper.rs"
hit s0b4d crates/core-domain/tests/helper.rs diesel-raw-escape "S-RAW-0b planted: production include! of a file under tests/ makes it production (it was classed test by its directory)"
# (4b) #[path] / include! outside the crate directory
plant_rs s0b4e crates/core-domain/src/pure.rs '#[path = "../../../outside/x.rs"] mod outside;'
mkdir -p "$work/s0b4e/outside"
printf 'pub fn f() { let _ = diesel::sql_query("x"); }\n' >"$work/s0b4e/outside/x.rs"
hit s0b4e outside/x.rs diesel-raw-escape "S-RAW-0b planted: #[path] to a Rust file outside every crate directory is read"
expect_out '\+1  unmapped-file  outside/x.rs' "S-RAW-0b: ... and, with no [[module]] for it, it is an unmapped file (fail closed)"
plant_rs s0b4f crates/core-domain/src/pure.rs 'include!("../../../outside2/x.rs");'
mkdir -p "$work/s0b4f/outside2"
printf 'pub fn f() { let _ = diesel::sql_query("x"); }\n' >"$work/s0b4f/outside2/x.rs"
hit s0b4f outside2/x.rs diesel-raw-escape "S-RAW-0b planted: include! of a Rust file outside every crate directory is read"
# (4c) dot-directories and directories called target
plant_rs s0b4g crates/core-domain/src/pure.rs '#[path = ".hidden/x.rs"] mod hidden;'
mkdir -p "$work/s0b4g/crates/core-domain/src/.hidden"
printf 'pub fn f() { let _ = diesel::sql_query("x"); }\n' >"$work/s0b4g/crates/core-domain/src/.hidden/x.rs"
hit s0b4g crates/core-domain/src/.hidden/x.rs diesel-raw-escape "S-RAW-0b planted: a module in a dot-directory is read"
plant_rs s0b4h crates/core-domain/src/pure.rs 'mod target;'
mkdir -p "$work/s0b4h/crates/core-domain/src/target"
printf 'pub fn f() { let _ = diesel::sql_query("x"); }\n' >"$work/s0b4h/crates/core-domain/src/target/mod.rs"
hit s0b4h crates/core-domain/src/target/mod.rs diesel-raw-escape "S-RAW-0b planted: a module called target (src/target/mod.rs) is read: only cargo's build directory is skipped"
# an ORPHAN file (no mod names it) in a dot-directory or a directory called target is still read as production code of its crate
plant_file s0b4s crates/core-domain/src/.orphan/y.rs 'pub fn f() { let _ = diesel::sql_query("x"); }'
hit s0b4s crates/core-domain/src/.orphan/y.rs diesel-raw-escape "S-RAW-0b planted: an orphan Rust file in a dot-directory is scanned"
plant_file s0b4u crates/core-domain/src/sub/dir/orphan.rs 'pub fn f() { let _ = diesel::sql_query("x"); }'
hit s0b4u crates/core-domain/src/sub/dir/orphan.rs diesel-raw-escape "S-RAW-0b planted: an orphan Rust file in an ordinary subdirectory of a crate is scanned"
plant_file s0b4t crates/core-domain/src/target/y.rs 'pub fn f() { let _ = diesel::sql_query("x"); }'
hit s0b4t crates/core-domain/src/target/y.rs diesel-raw-escape "S-RAW-0b planted: an orphan Rust file in a directory called target (no Cargo.toml beside it) is scanned"
plant_file s0b4i crates/core-domain/target/debug/build/x/out/gen.rs 'pub fn f() { let _ = diesel::sql_query("x"); }'
quiet s0b4i "S-RAW-0b control: cargo's own target directory (beside the crate's Cargo.toml) is build output and is not read"
# the same file TRACKED by git (git add -f) is part of the repository wherever it lies
plant_file s0b4j crates/core-domain/target/debug/build/x/out/gen.rs 'pub fn f() { let _ = diesel::sql_query("x"); }'
git -C "$work/s0b4j" init -q
git -C "$work/s0b4j" add -f crates/core-domain/target/debug/build/x/out/gen.rs
hit s0b4j crates/core-domain/target/debug/build/x/out/gen.rs unreachable-rust-file "S-RAW-0b planted: a TRACKED Rust file under a build directory is listed by git ls-files and no module tree reaches it"
# (4d) the rule itself: a Rust file no module tree reaches is dead or hidden
plant_file s0b4k crates/core-domain/src/ghost.rs 'pub fn f() {}'
hit s0b4k crates/core-domain/src/ghost.rs unreachable-rust-file "S-RAW-0b planted: a Rust file in a crate that no mod declares"
plant_file s0b4l scripts/gen.rs 'fn main() {}'
hit s0b4l scripts/gen.rs unreachable-rust-file "S-RAW-0b planted: a Rust file outside every crate"
plant_file s0b4m crates/core-domain/src/ghost.rs 'pub fn f() {}'
printf '\n[[rust_out_of_scope]]\ndir = "crates/core-domain/src"\nreason = "planted: the whole crate is declared out of scope"\napproval = "VEZHA-29"\nowner = "fixture-owner"\n' >>"$work/s0b4m/architecture.toml"
quiet s0b4m "S-RAW-0b control: a [[rust_out_of_scope]] directory is the one explicit exemption"
plant_rs s0b4n crates/core-domain/src/pure.rs 'include!(concat!(env!("OUT_DIR"), "/gen.rs"));'
hit s0b4n crates/core-domain/src/pure.rs unreachable-rust-file "S-RAW-0b planted: an include! the checker cannot locate (OUT_DIR) is a finding on the including file"
plant_rs s0b4o crates/core-domain/src/pure.rs '#[cfg(test)] mod t { include!(concat!(env!("OUT_DIR"), "/gen.rs")); }'
quiet s0b4o "S-RAW-0b control: an unlocatable include! in test code is not a finding"
plant_rs s0b4p crates/core-domain/src/pure.rs 'include!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/more.rs"));'
printf 'pub fn more() {}\n' >"$work/s0b4p/crates/core-domain/src/more.rs"
quiet s0b4p "S-RAW-0b control: include! through CARGO_MANIFEST_DIR is located and reached"
plant_rs s0b4q crates/core-domain/src/pure.rs '#[cfg_attr(not(test), path = "viapath.rs")] mod viapath;'
printf 'pub fn f() { let _ = diesel::sql_query("x"); }\n' >"$work/s0b4q/crates/core-domain/src/viapath.rs"
hit s0b4q crates/core-domain/src/viapath.rs diesel-raw-escape "S-RAW-0b planted: a path hidden in cfg_attr is read"
plant_rs s0b4r crates/core-domain/src/pure.rs 'pub mod no_such_file;'
quiet s0b4r "S-RAW-0b control: a mod declaration with no file is the compiler's error, not a finding of the gate"

# (e) hole 5: sinks no SQL rule knew
n=0
for spelling in \
  'std::process::Command::new("psql").arg("-c").arg("x").status().unwrap();' \
  'Command::new("/usr/bin/pg_dump").status().unwrap();' \
  'tokio::process::Command::new("pg_restore").status();' \
  'Command::new("PSQL.EXE").status().unwrap();' \
  'Command::new(program).status().unwrap();' \
  'Command::new("sh").arg("-c").arg(format!("psql -c {s}")).status().unwrap();' \
  'Command::new("createdb").status().unwrap();' \
  'Command::new("sqlite3").status().unwrap();' \
  'Command::new("mysql").status().unwrap();'; do
  n=$((n + 1))
  plant_rs "s0b5$n" crates/core-domain/src/pure.rs "pub fn pa(program: &str, s: &str) { $spelling }"
  hit "s0b5$n" crates/core-domain/src/pure.rs unknown-db-sink "S-RAW-0b planted (domain): $spelling"
  plant_rs "s0b5a$n" crates/core-adapter/src/lib.rs "pub fn pa(program: &str, s: &str) { $spelling }"
  hit "s0b5a$n" crates/core-adapter/src/lib.rs unknown-db-sink "S-RAW-0b planted (ADAPTER): $spelling"
done
plant_rs s0b5l crates/core-adapter/src/lib.rs 'use std::process::Command as Cmd; pub fn pa() { Cmd::new("psql").status().unwrap(); }'
hit s0b5l crates/core-adapter/src/lib.rs unknown-db-sink "S-RAW-0b planted: Command renamed by a use is still Command::new"
plant_rs s0b5m crates/core-adapter/src/lib.rs 'pub fn pa() { tokio::select! { _ = async { Command::new("psql").status() } => {} } }'
hit s0b5m crates/core-adapter/src/lib.rs unknown-db-sink "S-RAW-0b planted: Command::new inside a free-form macro body"
plant_rs s0b5p crates/core-adapter/src/lib.rs 'pub fn pa() { Command::new("tar").status().unwrap(); }'
setcfg s0b5p 'process_spawn_globs = ["crates/core-adapter/src/lib.rs"]'
quiet s0b5p "S-RAW-0b control: a spawn of an ordinary program in a module of process_spawn_globs is allowed"
plant_rs s0b5q crates/core-adapter/src/lib.rs 'pub fn pa() { Command::new("psql").status().unwrap(); }'
setcfg s0b5q 'process_spawn_globs = ["crates/core-adapter/src/lib.rs"]'
hit s0b5q crates/core-adapter/src/lib.rs unknown-db-sink "S-RAW-0b planted: a database client is a finding even in a module that may spawn processes"
plant_rs s0b5r crates/core-domain/src/pure.rs '#[cfg(test)] mod t { fn x() { Command::new("psql").status().unwrap(); } }'
a2 s0b5r
expect_rc 0 "S-RAW-0b control: a database client spawned in test code is the informational twin"
expect_out '^unknown-db-sink-test +[1-9]' "S-RAW-0b control: ... counted as unknown-db-sink-test"
n=0
for spelling in \
  'extern "C" { fn PQexec(c: *mut u8, q: *const i8) -> *mut u8; }' \
  'unsafe extern "C" { pub fn sqlite3_exec(db: *mut u8) -> i32; }' \
  '#[link(name = "pq")] extern "C" { fn other(); }' \
  'extern { fn anything(); }' \
  'pub fn pa() { let _ = libloading::Library::new("libpq.so.5"); }' \
  'pub const LIB: &str = "libsqlite3.so.0";'; do
  n=$((n + 1))
  plant_rs "s0b5f$n" crates/core-domain/src/pure.rs "$spelling"
  hit "s0b5f$n" crates/core-domain/src/pure.rs unknown-db-sink "S-RAW-0b planted (domain): $spelling"
  plant_rs "s0b5g$n" crates/core-adapter/src/lib.rs "$spelling"
  hit "s0b5g$n" crates/core-adapter/src/lib.rs unknown-db-sink "S-RAW-0b planted (ADAPTER): $spelling"
done
plant_rs s0b5h crates/core-adapter/src/lib.rs 'extern "C" { fn getpid() -> i32; }'
setcfg s0b5h 'ffi_extern_globs = ["crates/core-adapter/src/lib.rs"]'
quiet s0b5h "S-RAW-0b control: a foreign-function block of an ordinary function in a module of ffi_extern_globs is allowed"
plant_rs s0b5i crates/core-adapter/src/lib.rs 'extern "C" { fn PQexec(c: *mut u8, q: *const i8) -> *mut u8; }'
setcfg s0b5i 'ffi_extern_globs = ["crates/core-adapter/src/lib.rs"]'
hit s0b5i crates/core-adapter/src/lib.rs unknown-db-sink "S-RAW-0b planted: a database client function in an extern block is a finding even in a listed module"
plant_rs s0b5k crates/core-adapter/src/lib.rs '#[link(name = "pq")] extern "C" { fn other(); }'
setcfg s0b5k 'ffi_extern_globs = ["crates/core-adapter/src/lib.rs"]'
hit s0b5k crates/core-adapter/src/lib.rs unknown-db-sink "S-RAW-0b planted: #[link(name = \"pq\")] is a finding even in a listed module"
plant_rs s0b5j crates/core-domain/src/pure.rs 'extern "SQL" { fn lower(x: Text) -> Text; }'
quiet s0b5j "S-RAW-0b control: diesel's own extern \"SQL\" is not a foreign-function block"
# the dependencies
n=0
for dep in 'rusqlite = "0.31"' 'postgres = "0.19"' 'libpq = "0.1"' 'pq-sys = "0.6"' 'mysql = "25"' 'tiberius = "0.12"' 'bb8-postgres = "0.8"' 'odbc-api = "9"' 'scylla = "0.13"' 'sqlx = "0.7"' 'my-postgres-thing = "1"' 'quiet-sqlstuff = "1"' 'renamed = { package = "rusqlite", version = "0.31" }'; do
  n=$((n + 1))
  fresh "s0b5d$n" ok
  dbcfg "s0b5d$n"
  sed -i "s#^\\[dependencies\\]#[dependencies]\\n$dep#" "$work/s0b5d$n/crates/core-domain/Cargo.toml"
  hit "s0b5d$n" crates/core-domain/Cargo.toml db-dependency-not-allowed "S-RAW-0b planted (domain manifest): $dep"
  fresh "s0b5e$n" ok
  dbcfg "s0b5e$n"
  sed -i "s#^\\[dependencies\\]#[dependencies]\\n$dep#" "$work/s0b5e$n/crates/core-adapter/Cargo.toml"
  hit "s0b5e$n" crates/core-adapter/Cargo.toml db-dependency-not-allowed "S-RAW-0b planted (adapter manifest): $dep"
done
fresh s0b5s ok
dbcfg s0b5s
printf '\n[dev-dependencies]\nrusqlite = "0.31"\n' >>"$work/s0b5s/crates/core-domain/Cargo.toml"
hit s0b5s crates/core-domain/Cargo.toml db-dependency-not-allowed "S-RAW-0b planted: a database crate as a dev-dependency (test code is raw SQL too)"
fresh s0b5t ok
dbcfg s0b5t
printf '\n[target.%s.dependencies]\nrusqlite = "0.31"\n' "'cfg(unix)'" >>"$work/s0b5t/crates/core-domain/Cargo.toml"
hit s0b5t crates/core-domain/Cargo.toml db-dependency-not-allowed "S-RAW-0b planted: a database crate under [target.'cfg(unix)'.dependencies]"
fresh s0b5u ok
dbcfg s0b5u
printf '\n[workspace.dependencies]\nrusqlite = "0.31"\n' >>"$work/s0b5u/Cargo.toml"
hit s0b5u Cargo.toml db-dependency-not-allowed "S-RAW-0b planted: a database crate declared in [workspace.dependencies]"
fresh s0b5v ok
dbcfg s0b5v
mkdir -p "$work/s0b5v/agent"
printf '[package]\nname = "agent"\nversion = "0.0.0"\n\n[dependencies]\nrusqlite = "0.31"\n' >"$work/s0b5v/agent/Cargo.toml"
hit s0b5v agent/Cargo.toml db-dependency-not-allowed "S-RAW-0b planted: a manifest outside the workspace (the host agent) is judged too"
fresh s0b5w ok
dbcfg s0b5w
quiet s0b5w "S-RAW-0b control: the fixture's own driver dependency is allowed by its [[db_crate_allow]] entry, nothing else is a database crate"
fresh s0b5x ok
a2 s0b5x
expect_rc 0 "S-RAW-0b control: without db_crate_names / db_crate_name_parts the rule is off (the fixtures' older maps)"
fresh s0b5y ok
dbcfg s0b5y
printf '\n[[db_crate_allow]]\nmanifest = "crates/core-domain/Cargo.toml"\ncrates = ["rusqlite"]\nreason = "planted: an allowance for a crate the manifest does not name"\napproval = "VEZHA-29"\nowner = "fixture-owner"\n' >>"$work/s0b5y/architecture.toml"
a2 s0b5y
expect_rc 2 "S-RAW-0b planted: an allowance for a crate the manifest does not name stops the run (the list shrinks with the dependency)"
expect_out 'which the manifest does not name' "S-RAW-0b: the refusal says why"
fresh s0b5z ok
dbcfg s0b5z
printf '\n[[db_crate_allow]]\nmanifest = "crates/gone/Cargo.toml"\ncrates = ["rusqlite"]\nreason = "planted: an allowance for a manifest that is not there"\napproval = "VEZHA-29"\nowner = "fixture-owner"\n' >>"$work/s0b5z/architecture.toml"
a2 s0b5z
expect_rc 2 "S-RAW-0b planted: an allowance for a manifest that is not there stops the run"
fresh s0b5za ok
dbcfg s0b5za
printf '\n[[db_crate_allow]]\nmanifest = "crates/core-adapter/Cargo.toml"\ncrates = ["tokio-postgres"]\nreason = "planted: the same manifest twice"\napproval = "VEZHA-29"\nowner = "fixture-owner"\n' >>"$work/s0b5za/architecture.toml"
a2 s0b5za
expect_rc 2 "S-RAW-0b planted: one manifest listed twice in [[db_crate_allow]]"
fresh s0b5zb ok
dbcfg s0b5zb
printf '\n[[db_crate_allow]]\nmanifest = "crates/core-domain/Cargo.toml"\ncrates = ["serde"]\nreason = "planted: free-text approval"\napproval = "the owner said so"\nowner = "fixture-owner"\n' >>"$work/s0b5zb/architecture.toml"
a2 s0b5zb
expect_rc 2 "S-RAW-0b planted: a free-text approval in [[db_crate_allow]]"
fresh s0b5zc ok
printf '\n[[rust_out_of_scope]]\ndir = "crates/core-domain/src/*"\nreason = "planted: a wildcard directory"\napproval = "VEZHA-29"\nowner = "fixture-owner"\n' >>"$work/s0b5zc/architecture.toml"
a2 s0b5zc
expect_rc 2 "S-RAW-0b planted: a wildcard in [[rust_out_of_scope]]"

# (f) the lower findings 6 to 10
plant_rs s0b6a crates/core-adapter/src/lib.rs 'pub async fn pa() { let _g = tokio_postgres::Client::batch_execute; }'
hit s0b6a crates/core-adapter/src/lib.rs raw-sql-in-adapter "S-RAW-0b planted (finding 6): a driver method path used as a function value is a database call"
plant_rs s0b6b crates/core-domain/src/pure.rs 'pub fn pa() { let _ = diesel::r#sql_query("x"); let _ = r#sql::<Bool>("x"); }'
hit s0b6b crates/core-domain/src/pure.rs diesel-raw-escape "S-RAW-0b planted (finding 7): raw identifiers are the same names"
plant_rs s0b6c crates/core-domain/src/pure.rs '#[foo::test] pub fn pa() { let _ = diesel::sql_query("x"); }'
hit s0b6c crates/core-domain/src/pure.rs diesel-raw-escape "S-RAW-0b planted (finding 7): an attribute that merely ends in ::test does not make the item test code"
plant_rs s0b6d crates/core-domain/src/pure.rs '#[tokio::test] pub fn pa() { let _ = diesel::sql_query("x"); }'
quiet s0b6d "S-RAW-0b control: #[tokio::test] is test code (informational twin only)"
n=0
for sqlfile in docs/x.sql.txt docs/x.sql.j2 docs/x.dml docs/x.sqlx docs/x.sqlt docs/x.pls docs/x.SQL.bak; do
  n=$((n + 1))
  plant_file "s0b8$n" "$sqlfile" 'SELECT 1;'
  hit "s0b8$n" "$sqlfile" sql-file-outside-migrations "S-RAW-0b planted (finding 8): $sqlfile is a SQL file"
done
plant_file s0b8t crates/core-domain/src/target/q.sql 'SELECT 1;'
hit s0b8t crates/core-domain/src/target/q.sql sql-file-outside-migrations "S-RAW-0b planted (finding 4d): a SQL file below src/target is not build output"
plant_file s0b8u docs/node_modules/q.sql 'SELECT 1;'
hit s0b8u docs/node_modules/q.sql sql-file-outside-migrations "S-RAW-0b planted (finding 4d): a node_modules with no package.json beside it is not skipped"
plant_file s0b8v docs/x.sqlite 'not sql'
quiet s0b8v "S-RAW-0b control: a .sqlite file is a database, not a SQL file"
plant_rs s0b8w crates/core-adapter/src/lib.rs 'pub fn pa() -> String { std::fs::read_to_string("migrations/seed.sql").unwrap() }'
hit s0b8w crates/core-adapter/src/lib.rs sql-file-outside-migrations "S-RAW-0b planted (finding 8): a SQL file read at run time by a path literal (also from the migrations directory)"
plant_rs s0b8x crates/core-adapter/src/lib.rs 'pub fn pa() { tokio::select! { v = async { include_str!("../sql/q.sql") } => {} } }'
hit s0b8x crates/core-adapter/src/lib.rs sql-file-outside-migrations "S-RAW-0b planted: include_str! of a SQL file inside a free-form macro body"
plant_rs s0b8y crates/core-adapter/src/lib.rs 'pub const HOST: &str = "db.sqlx.example.com"; pub const PROSE: &str = "the seed.sql file";'
quiet s0b8y "S-RAW-0b control: a host name and a sentence that mention .sqlx / .sql are not paths of SQL files"

# finding 10: the waiver switch
fresh s0b10a ok
setcfg s0b10a 'no_sql_waivers = true'
tool "$work/s0b10a" --mode report
expect_rc 2 "S-RAW-0b planted (finding 10): no_sql_waivers with a non-empty [[allow_sql]] (the adapter's maintenance.rs) stops the run"
expect_out 'no_sql_waivers is on' "S-RAW-0b: the refusal says why"
fresh s0b10b ok
sed -i '/^\[\[allow_sql\]\]/,/^expires/d' "$work/s0b10b/architecture.toml"
setcfg s0b10b 'no_sql_waivers = true'
printf '\n[[ignore]]\nfile = "crates/core-adapter/src/lib.rs"\nrule = "diesel-raw-escape"\nreason = "planted: a waiver of the rule that closes the adapter"\nowner = "fixture-owner"\nexpires = "2026-08-01"\n' >>"$work/s0b10b/architecture.toml"
tool "$work/s0b10b" --mode report
expect_rc 2 "S-RAW-0b planted (finding 10): no_sql_waivers refuses an [[ignore]] of diesel-raw-escape"
fresh s0b10c ok
sed -i '/^\[\[allow_sql\]\]/,/^expires/d' "$work/s0b10c/architecture.toml"
setcfg s0b10c 'no_sql_waivers = true'
a2 s0b10c
expect_rc 1 "S-RAW-0b control: no_sql_waivers with the other waivers of the fixture is accepted (the fixture's maintenance.rs, un-waived, is a raw-sql-in-adapter finding)"

# ---- 19. S-RAW-0b QA (run8-sraw0b-qa): the three checks the first 173 mutants left unjudged (the QA's mutants 175, 180 and 191 SURVIVED).
# A file the checker cannot read is a finding or a stop, never a skip; the operator text keeps its "one space each side at most".
fresh s0q1 ok
printf 'pub fn pq() {} // \xff\xfe\n' >>"$work/s0q1/crates/core-domain/src/pure.rs"
hit s0q1 crates/core-domain/src/pure.rs parse-error "S-RAW-0c (flipped from S-RAW-0b QA, 701.1): a Rust file of a mapped crate that is not valid UTF-8 is a parse-error FINDING (never skipped, no longer a stop)"
plant_file s0q2 outside/bad.rs 'pub fn ( {'
printf '#[path = "../../../outside/bad.rs"]\nmod bad;\n' >>"$work/s0q2/crates/core-domain/src/pure.rs"
hit s0q2 outside/bad.rs parse-error "S-RAW-0b QA planted: a .rs file loaded by #[path] that does not parse is a parse-error finding, not a silent drop"
plant_rs s0q3 crates/core-adapter/src/lib.rs 'diesel::infix_operator!(Raw, "  ~ ");'
setcfg s0q3 'sql_binding_globs = ["crates/core-adapter/src/lib.rs"]\nsql_operator_tokens = ["~"]'
hit s0q3 crates/core-adapter/src/lib.rs diesel-raw-escape "S-RAW-0b QA planted: an operator text with TWO leading spaces is not the listed token (one space each side at most)"
plant_rs s0q4 crates/core-adapter/src/lib.rs 'diesel::infix_operator!(Ok1, " ~ ");'
setcfg s0q4 'sql_binding_globs = ["crates/core-adapter/src/lib.rs"]\nsql_operator_tokens = ["~"]'
a2 s0q4
expect_no_out 'diesel-raw-escape +[1-9]' "S-RAW-0b QA control: the listed token with one space each side is accepted"

# ---- 20. S-RAW-0c (the compiler-resolved guard is the primary one; the scan keeps the cheap holes the compiler does not cover):
# (a) a repository whose file list cannot be read is a failure, never a walk-only pass; (b) a cargo target directory under any name is
# build output; (c) the RESOLVED dependency graph (a driver that is only transitive); (d) a macro that leaves its crate; (e) a hand-written
# QueryFragment; (f) the closed deny-list of dangerous SQL function names; (g) a place list that names a file that does not exist.
fresh s0c1 ok
mkdir "$work/s0c1/.git"
tool "$work/s0c1" --mode report
expect_rc 2 "S-RAW-0c planted (QA finding 8): a root with a .git whose file list cannot be read stops the run (not a walk-only pass)"
expect_out 'git ls-files. failed|git cannot be run' "S-RAW-0c: the refusal names git"
fresh s0c2 ok
tool "$work/s0c2" --mode report --require-git
expect_rc 2 "S-RAW-0c planted: --require-git on a root with no .git stops the run (the real run of arch-gate.sh passes it)"
tool "$work/s0c2" --mode report
expect_rc 0 "S-RAW-0c control: without --require-git a fixture tree without .git is judged by its walk (the self-tests, the export)"
plant_file s0c3 qa-build/release/build/serde-1/out/private.rs 'pub fn generated() {}'
printf 'Signature: 8a477f597d28d172789f06886806bc55\n# This file is a cache directory tag created by cargo.\n' >"$work/s0c3/qa-build/CACHEDIR.TAG"
quiet s0c3 "S-RAW-0c planted (QA finding 8): a CARGO_TARGET_DIR inside the tree under another name (it carries CACHEDIR.TAG) is build output, not an unreachable source"
plant_file s0c4 qa-build/release/build/serde-1/out/private.rs 'pub fn generated() {}'
hit s0c4 qa-build/release/build/serde-1/out/private.rs unreachable-rust-file "S-RAW-0c control: the same directory WITHOUT the cache tag is an unreachable Rust file"
plant_file s0c4b qa-build/release/build/serde-1/out/private.rs 'pub fn generated() {}'
printf 'not the signature\n' >"$work/s0c4b/qa-build/CACHEDIR.TAG"
hit s0c4b qa-build/release/build/serde-1/out/private.rs unreachable-rust-file "S-RAW-0c control: a CACHEDIR.TAG with a wrong signature hides nothing"

# (c) the resolved graph: a neutral-named crate pulls rusqlite in. The fixture has no registry, so the graph is read from Cargo.lock.
graph_lock() { # graph_lock <name>: a Cargo.lock in which core-domain reaches rusqlite through `neutral-store`
  cat >"$work/$1/Cargo.lock" <<'LOCK'
version = 4

[[package]]
name = "core-adapter"
version = "0.1.0"

[[package]]
name = "core-app"
version = "0.1.0"

[[package]]
name = "core-domain"
version = "0.1.0"
dependencies = [
 "neutral-store",
]

[[package]]
name = "neutral-store"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
dependencies = [
 "rusqlite",
]

[[package]]
name = "rusqlite"
version = "0.31.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
LOCK
}
GRAPH='db_graph_manifests = ["Cargo.toml"]\ndb_crate_names = ["rusqlite"]'
fresh s0c5 ok
graph_lock s0c5
setcfg s0c5 "$GRAPH"
hit s0c5 crates/core-domain/Cargo.toml db-dependency-not-allowed "S-RAW-0c planted (QA finding 7): a driver that is only TRANSITIVE (core-domain -> neutral-store -> rusqlite), named by no manifest, is a finding of the resolved graph"
tool "$work/s0c5" --mode report --verbose
expect_out 'core-domain 0.1.0 -> neutral-store 1.0.0 -> rusqlite 0.31.0' "S-RAW-0c: the finding shows the chain"
expect_out 'read from Cargo.lock' "S-RAW-0c: the report says the graph came from Cargo.lock (cargo metadata could not resolve it)"
fresh s0c5b ok
graph_lock s0c5b
setcfg s0c5b "$GRAPH"
printf '\n[[db_graph_allow]]\nmanifest = "Cargo.toml"\nmembers = ["core-domain"]\npackages = ["rusqlite"]\nreason = "planted: the fixture domain reaches its driver through a neutral crate"\napproval = "VEZHA-29"\nowner = "fixture-owner"\n' >>"$work/s0c5b/architecture.toml"
printf '\n[[db_dependents_allow]]\nmanifest = "Cargo.toml"\npackages = ["neutral-store"]\nreason = "planted: the neutral crate that wraps the driver is the one dependent"\napproval = "VEZHA-29"\nowner = "fixture-owner"\n' >>"$work/s0c5b/architecture.toml"
quiet s0c5b "S-RAW-0c control: the same package named in a [[db_graph_allow]] entry of that member is accepted (S-RAW-0e: and its one dependent in a [[db_dependents_allow]])"
fresh s0c5c ok
graph_lock s0c5c
setcfg s0c5c "$GRAPH"
printf '\n[[db_graph_allow]]\nmanifest = "Cargo.toml"\nmembers = ["core-domain"]\npackages = ["rusqlite", "ghost-driver"]\nreason = "planted: an allowance for a package that is gone"\napproval = "VEZHA-29"\nowner = "fixture-owner"\n' >>"$work/s0c5c/architecture.toml"
tool "$work/s0c5c" --mode report
expect_rc 2 "S-RAW-0c planted: an allowance for a package that is not in the member's resolved graph stops the run (the list shrinks with the graph)"
fresh s0c5d ok
graph_lock s0c5d
setcfg s0c5d "$GRAPH"
printf '\n[[db_graph_allow]]\nmanifest = "Cargo.toml"\nmembers = ["no-such-member"]\npackages = ["rusqlite"]\nreason = "planted: an allowance for a member that does not exist"\napproval = "VEZHA-29"\nowner = "fixture-owner"\n' >>"$work/s0c5d/architecture.toml"
tool "$work/s0c5d" --mode report
expect_rc 2 "S-RAW-0c planted: an allowance for a member that is not in the graph stops the run"
fresh s0c5e ok
setcfg s0c5e "$GRAPH"
tool "$work/s0c5e" --mode report
expect_rc 2 "S-RAW-0c planted (fail closed): no cargo metadata and no Cargo.lock: the graph cannot be read, which is not a pass"

# (d) a macro that leaves its crate (S-RAW-12d measured that the compiler guard reports a banned call that the expansion makes at the call site; the rule is its twin)
plant_rs s0c6 crates/core-domain/src/pure.rs '#[macro_export] macro_rules! qa_raw { ($c:expr) => { $c.batch_execute("x") }; }'
hit s0c6 crates/core-domain/src/pure.rs exported-macro "S-RAW-0c planted: #[macro_export] in production code is a finding (a raw call inside would be invisible to the clippy guard)"
fresh s0c7 ok
dbcfg s0c7
printf '\n[lib]\nproc-macro = true\n' >>"$work/s0c7/crates/core-domain/Cargo.toml"
hit s0c7 crates/core-domain/Cargo.toml exported-macro "S-RAW-0c planted: a proc-macro crate is a finding"
plant_rs s0c6b crates/core-domain/src/pure.rs '#[cfg(test)] mod t { #[macro_export] macro_rules! in_test { () => { 1 } } }'
quiet s0c6b "S-RAW-0c control: a macro_export in test code is not production"
plant_rs s0c6c crates/core-domain/src/pure.rs 'macro_rules! local_only { () => { 1 } }'
quiet s0c6c "S-RAW-0c control: a macro that stays in its crate is fine"

# (e) a hand-written QueryFragment writes SQL text
FRAG='impl QueryFragment<Pg> for Raw { fn walk_ast<'"'"'b>(&'"'"'b self, pass: AstPass<'"'"'_, '"'"'b, Pg>) -> QueryResult<()> { Ok(()) } }'
plant_rs s0c8 crates/core-domain/src/pure.rs "$FRAG"
hit s0c8 crates/core-domain/src/pure.rs diesel-raw-escape "S-RAW-0c planted: an impl QueryFragment outside the binding modules"
plant_rs s0c8b crates/core-adapter/src/lib.rs "$FRAG"
setcfg s0c8b 'sql_binding_globs = ["crates/core-adapter/src/lib.rs"]'
quiet s0c8b "S-RAW-0c control: the same impl in a listed binding module"

# (f) the closed deny-list of dangerous SQL function names, checked in the pinned module too
for n in pg_sleep lo_import; do
  plant_rs "s0c9$n" crates/core-adapter/src/lib.rs "diesel::define_sql_function! { fn $n(x: Text) -> Text; }"
  setcfg "s0c9$n" 'sql_binding_globs = ["crates/core-adapter/src/lib.rs"]\nsql_dangerous_functions = ["pg_sleep*", "lo_*"]'
  hit "s0c9$n" crates/core-adapter/src/lib.rs diesel-raw-escape "S-RAW-0c planted (QA finding 5): a binding of $n in a pinned module is refused by the deny-list (the shape check alone said identifier)"
done
plant_rs s0c9s crates/core-adapter/src/lib.rs 'diesel::define_sql_function! { #[sql_name = "pg_catalog.DBLINK_exec"] fn f(x: Text) -> Text; }'
setcfg s0c9s 'sql_binding_globs = ["crates/core-adapter/src/lib.rs"]\nsql_dangerous_functions = ["dblink*"]'
hit s0c9s crates/core-adapter/src/lib.rs diesel-raw-escape "S-RAW-0c planted: a schema-qualified, upper-cased sql_name is matched too"
plant_rs s0c9ok crates/core-adapter/src/lib.rs 'diesel::define_sql_function! { fn lower(x: Text) -> Text; }'
setcfg s0c9ok 'sql_binding_globs = ["crates/core-adapter/src/lib.rs"]\nsql_dangerous_functions = ["pg_sleep*", "lo_*"]'
quiet s0c9ok "S-RAW-0c control: a plain function in the pinned module with the deny-list on"

# (g) a place list entry that names no file pre-authorises whoever creates it
fresh s0c10 ok
setcfg s0c10 'sql_binding_globs = ["crates/core-adapter/src/functions.rs"]'
tool "$work/s0c10" --mode report
expect_rc 2 "S-RAW-0c planted (QA finding 5): sql_binding_globs naming a file that does not exist stops the run"
expect_out 'matches no file of the tree' "S-RAW-0c: the refusal says why"
fresh s0c10b ok
setcfg s0c10b 'process_spawn_globs = ["crates/core-adapter/src/spawn.rs"]'
tool "$work/s0c10b" --mode report
expect_rc 2 "S-RAW-0c planted: process_spawn_globs naming a file that does not exist stops the run"

# (h) `workspace = true` inheritance of a renamed driver (QA finding 7a of S-RAW-0b): the member names a neutral key, the workspace table renames it
fresh s0c11 ok
setcfg s0c11 'db_crate_names = ["rusqlite"]'
printf '\n[workspace.dependencies]\nneutral = { package = "rusqlite", version = "0.31" }\n' >>"$work/s0c11/Cargo.toml"
printf 'neutral = { workspace = true }\n' >>"$work/s0c11/crates/core-domain/Cargo.toml"
hit s0c11 crates/core-domain/Cargo.toml db-dependency-not-allowed "S-RAW-0c planted (QA finding 7a): a member that inherits a renamed driver with workspace = true (the key says nothing, the workspace table says rusqlite)"
fresh s0c11b ok
setcfg s0c11b 'db_crate_names = ["rusqlite"]'
printf '\n[workspace.dependencies]\nneutral = { version = "1" }\n' >>"$work/s0c11b/Cargo.toml"
printf 'neutral = { workspace = true }\n' >>"$work/s0c11b/crates/core-domain/Cargo.toml"
quiet s0c11b "S-RAW-0c control: the same inheritance of a crate that is not a database crate"

# (i) the verbs of tokio-postgres 0.7.18 that the call list did not name, and begin_transaction_sql (QA finding 3 of S-RAW-0b)
n=0
for call in 'c.execute_typed(stmt, &[])' 'c.query_scalar(stmt, &[])' 'c.query_one_scalar(stmt, &[])' 'c.query_opt_scalar(stmt, &[])' \
  'c.query_typed_one(stmt, &[])' 'c.query_typed_opt(stmt, &[])' 'c.simple_query_raw(stmt)' 'tx.savepoint(name)'; do
  n=$((n + 1))
  plant_rs "s0c12v$n" crates/core-adapter/src/lib.rs "pub async fn v$n(c: &C, tx: &mut T, conn: &mut X, stmt: &str, name: &str) { let _ = $call; }"
  hit "s0c12v$n" crates/core-adapter/src/lib.rs raw-sql-in-adapter "S-RAW-0c planted (QA finding 3): $call is a database call"
done
plant_rs s0c12b crates/core-adapter/src/lib.rs 'pub fn b(conn: &mut X, stmt: &str) { let _ = AnsiTransactionManager::begin_transaction_sql(conn, stmt); }'
hit s0c12b crates/core-adapter/src/lib.rs diesel-raw-escape "S-RAW-0c planted (QA finding 3): AnsiTransactionManager::begin_transaction_sql(conn, stmt) is an escape hatch of diesel (flipped KNOWN-GAP e_qb_begin_tx_sql)"
# a C-string literal is a literal (QA finding 12)
plant_rs s0c13 crates/core-domain/src/pure.rs 'pub fn cs() { let _q = c"SELECT id, name FROM users WHERE id = 1"; }'
hit s0c13 crates/core-domain/src/pure.rs raw-sql-literal "S-RAW-0c planted (QA finding 12): a C-string literal with a statement is a raw-SQL literal"
# (j) a Rust file that cannot be read, loaded by #[path]
plant_file s0c14 outside/bad.rs "$(printf 'pub fn f() {} // \xff\xfe')"
printf '#[path = "../../../outside/bad.rs"]\nmod bad;\n' >>"$work/s0c14/crates/core-domain/src/pure.rs"
hit s0c14 outside/bad.rs parse-error "S-RAW-0c planted: a #[path]-loaded .rs file that is not valid UTF-8 is a parse-error finding"

# ---- 21. S-RAW-0d (VEZHA-29): the typed function LIBRARY (settings.sql_library_files) is the one explicit home of the typed-binding
# macros and holds declarations ONLY. A library file is a plant of `functions.rs` in the adapter of ok/ (declared by `pub mod functions;`),
# named by sql_binding_globs AND sql_library_files; each plant breaks the declarations-only rule in one way and must be a diesel-raw-escape
# finding in that file. The cast token `::jsonb` is the one operator text that carries a letter (config unit tests pin `::text` refused).
LIBF=crates/core-adapter/src/functions.rs
LIBCFG='sql_binding_globs = ["crates/core-adapter/src/functions.rs"]\nsql_library_files = ["crates/core-adapter/src/functions.rs"]\nsql_operator_tokens = ["~", "::jsonb"]\nsql_dangerous_functions = ["pg_sleep*", "lo_*"]'
LIBBODY='use diesel::sql_types::{BigInt, Text};
diesel::define_sql_function! {
    /// the key of a lock
    fn pg_advisory_xact_lock(key: BigInt) -> BigInt;
}
diesel::define_sql_function! {
    #[sql_name = "coalesce"]
    fn coalesce_text(a: Text, b: Text) -> Text;
}
diesel::infix_operator!(RegexMatch, " ~ ", backend: Pg);
diesel::postfix_operator!(TextAsJsonb, "::jsonb", Jsonb, backend: Pg);
pub trait Glue: Sized {
    fn glue(self) -> i32 { 1 }
}'
libplant() { # libplant <name> [text appended to the library file]: ok/ + a clean library file (+ the text) wired into the adapter
  plant_file "$1" "$LIBF" "$LIBBODY"
  [ -z "${2:-}" ] || printf '%s\n' "$2" >>"$work/$1/$LIBF"
  printf 'pub mod functions;\n' >>"$work/$1/crates/core-adapter/src/lib.rs"
  setcfg "$1" "$LIBCFG"
}
libplant s0d1
quiet s0d1 "S-RAW-0d control: a declarations-only library file (functions with the typed macros, an operator, a cast token, a glue method with a body) is green"
libplant s0d1b
sed -i 's#^sql_library_files = .*##' "$work/s0d1b/architecture.toml"
sed -i 's#^sql_binding_globs = .*#sql_binding_globs = ["crates/core-adapter/src/functions.rs"]#' "$work/s0d1b/architecture.toml"
quiet s0d1b "S-RAW-0d control: the same file as a plain binding module (not a library file) is green too"
n=0
for plant in \
  'pub fn helper() -> i32 { 1 }' \
  'fn main() {}' \
  'pub fn nested() { fn inner() {} }' \
  'pub const Q: &str = "SELECT id FROM users WHERE id = 1";' \
  'pub const Q: &str = "hello";' \
  'pub const Q: &[u8] = b"hello";' \
  'impl QueryFragment<Pg> for Raw { fn walk_ast<'"'"'b>(&'"'"'b self, pass: AstPass<'"'"'_, '"'"'b, Pg>) -> QueryResult<()> { Ok(()) } }' \
  'pub trait Fmt { fn q(&self) -> String { format!("{}", 1) } }' \
  'pub const Q: &str = include_str!("q.txt");' \
  'macro_rules! sneaky { () => {} }' \
  'pub mod inner { pub struct S; }' \
  'diesel::define_sql_function! { #[sql_name = "pg_sleep"] fn nap(a: Text) -> Text; }' \
  'diesel::define_sql_function! { fn pg_sleep(a: Text) -> Text; }' \
  'diesel::define_sql_function! { #[sql_name = "1) OR (true"] fn evil(a: Text) -> Text; }' \
  'diesel::infix_operator!(Eq, " = ", backend: Pg);' \
  'diesel::postfix_operator!(Cast, "::text", Text, backend: Pg);'; do
  n=$((n + 1))
  libplant "s0d2$n" "$plant"
  hit "s0d2$n" "$LIBF" diesel-raw-escape "S-RAW-0d planted: $plant in a library file"
done
libplant s0d3 'pub fn helper() -> i32 { 1 }'
sed -i 's#^sql_library_files = .*##' "$work/s0d3/architecture.toml"
quiet s0d3 "S-RAW-0d control: a free function in a binding module that is NOT a library file is not a finding"
# (b) the list is a list of files that exist, are binding modules, and are exact paths
libplant s0d4
printf 'diesel::infix_operator!(Raw, " = ", backend: Pg);\n' >>"$work/s0d4/$LIBF"
sed -i 's#^sql_operator_tokens = .*#sql_operator_tokens = ["~", "::jsonb", "="]#' "$work/s0d4/architecture.toml"
quiet s0d4 "S-RAW-0d control: an operator that IS on the closed list is green in a library file (the list is the whitelist)"
libplant s0d5
sed -i 's#^sql_library_files = .*#sql_library_files = ["crates/core-adapter/src/ghost.rs"]#' "$work/s0d5/architecture.toml"
sed -i 's#^sql_binding_globs = .*#sql_binding_globs = ["crates/core-adapter/src/functions.rs", "crates/core-adapter/src/ghost.rs"]#' "$work/s0d5/architecture.toml"
tool "$work/s0d5" --mode report
expect_rc 2 "S-RAW-0d planted: sql_library_files naming a file that does not exist stops the run (no pre-authorisation of a file someone creates later)"
expect_out 'sql_library_files .*ghost.rs.* is not a file of the tree' "S-RAW-0d: the refusal says why"
libplant s0d6
sed -i 's#^sql_library_files = .*#sql_library_files = ["crates/core-adapter/src/lib.rs"]#' "$work/s0d6/architecture.toml"
tool "$work/s0d6" --mode report
expect_rc 2 "S-RAW-0d planted: a library file that sql_binding_globs does not name is refused (a library file is a binding module first)"
for bad in '"crates/core-adapter/src/*.rs"' '"crates/core-adapter/src/../src/functions.rs"' '"crates/core-adapter/src/functions.txt"' '"crates/core-adapter/src/functions.rs", "crates/core-adapter/src/functions.rs"'; do
  libplant s0d7
  sed -i "s#^sql_library_files = .*#sql_library_files = [$bad]#" "$work/s0d7/architecture.toml"
  tool "$work/s0d7" --mode report
  expect_rc 2 "S-RAW-0d planted: sql_library_files = [$bad] is refused (concrete .rs files, no glob, no duplicate)"
done
# (c) the same rules hold for the two entries the S-RAW-1 integration adds: accepted when the file exists, refused when it does not
fresh s0d8 ok
setcfg s0d8 'sql_binding_globs = ["crates/core-adapter/src/migrator.rs"]'
quiet s0d8 "S-RAW-0d: a binding-module entry for migrator.rs is accepted when the file exists"
fresh s0d8b ok
setcfg s0d8b 'sql_binding_globs = ["crates/core-adapter/src/migrator_gone.rs"]'
tool "$work/s0d8b" --mode report
expect_rc 2 "S-RAW-0d: the same entry for a migrator.rs that is not in the tree stops the run (the S-RAW-1 integration adds it together with the file)"
fresh s0d8c ok
dbcfg s0d8c
sed -i 's#^crates = \["tokio-postgres"\]#crates = ["tokio-postgres", "diesel_migrations"]#' "$work/s0d8c/architecture.toml"
tool "$work/s0d8c" --mode report
expect_rc 2 "S-RAW-0d: a [[db_crate_allow]] entry for diesel_migrations stops the run while the manifest does not name the crate (added with the dependency by the S-RAW-1 integration)"
expect_out 'which the manifest does not name' "S-RAW-0d: the refusal says why"

# ---- 19. S-RAW-0e (VEZHA-29): the holes of the third QA round that the scan can close (rust-backend/TESTING.md "VEZHA-29 S-RAW-0d QA", findings 1, 2, 3, 5)
# (a) the database calls the scan had no entry for (`Transaction::bind` / `bind_raw`), and the two types of clippy.toml it did not list
plant_rs s0e1 crates/core-domain/src/pure.rs 'async fn f(tx: &Tx, text: &str) { tx.bind(text, &[]).await.unwrap(); }'
hit s0e1 crates/core-domain/src/pure.rs raw-sql-call "S-RAW-0e planted (QA finding 1): Transaction::bind(&text, &[]) is a database call (text built from bytes, no SQL-shaped literal)"
plant_rs s0e1b crates/core-domain/src/pure.rs 'async fn f(tx: &Tx, text: &str, it: I) { tx.bind_raw(text, it).await.unwrap(); }'
hit s0e1b crates/core-domain/src/pure.rs raw-sql-call "S-RAW-0e planted: Transaction::bind_raw"
plant_rs s0e1c crates/core-domain/src/pure.rs 'fn f(q: Q) { let _ = q.bind::<Integer, _>(1); }'
quiet s0e1c "S-RAW-0e control: diesel's one-argument .bind::<T, _>(value) is not a database call"
plant_rs s0e1d crates/core-domain/src/pure.rs 'fn f() { let _x: Option<diesel::query_builder::CollectedQuery<()>> = None; }'
hit s0e1d crates/core-domain/src/pure.rs diesel-raw-escape "S-RAW-0e planted (QA finding 1): CollectedQuery, a query made of a SQL string, is an escape type"
plant_rs s0e1e crates/core-domain/src/pure.rs 'fn f() { let _x: Option<BoxedCloneSqlQuery<(), ()>> = None; }'
hit s0e1e crates/core-domain/src/pure.rs diesel-raw-escape "S-RAW-0e planted: BoxedCloneSqlQuery"

# (b) a raw-SQL finding under a cfg that no configuration of the compiler guard compiles gets a twin finding
plant_rs s0e2 crates/core-domain/src/pure.rs '#[cfg(windows)] fn f(c: &C) { c.query("SELECT 1 FROM t", &[]); }'
hit s0e2 crates/core-domain/src/pure.rs raw-sql-under-uncompiled-cfg "S-RAW-0e planted (QA finding 1): a raw call under cfg(windows), which the guard's six configurations never compile"
plant_rs s0e2b crates/core-domain/src/pure.rs '#[cfg(target_os = "macos")] fn f(c: &C) { c.query("SELECT 1 FROM t", &[]); }'
hit s0e2b crates/core-domain/src/pure.rs raw-sql-under-uncompiled-cfg "S-RAW-0e planted: the same under a macOS target"
plant_rs s0e2c crates/core-domain/src/pure.rs 'fn f(c: &C) { #[cfg(feature = "extra")] { c.query("SELECT 1 FROM t", &[]); } }'
hit s0e2c crates/core-domain/src/pure.rs raw-sql-under-uncompiled-cfg "S-RAW-0e planted: a block under a feature"
for pred in 'unix' 'target_env = "musl"' 'not(debug_assertions)' 'all(target_arch = "aarch64", target_env = "musl")' 'not(test)'; do
  plant_rs s0e2n crates/core-domain/src/pure.rs "#[cfg($pred)] fn f(c: &C) { c.query(\"SELECT 1 FROM t\", &[]); }"
  tool "$work/s0e2n" --mode report --verbose
  expect_no_out 'finding under a cfg\(\.\.\) predicate that no configuration' "S-RAW-0e control: cfg($pred) is compiled by a configuration of the guard: no twin finding"
done
plant_rs s0e2t crates/core-domain/src/pure.rs '#[cfg(windows)] #[cfg(test)] mod t { fn f(c: &C) { c.query("SELECT 1 FROM t", &[]); } }'
tool "$work/s0e2t" --mode report --verbose
expect_no_out 'finding under a cfg\(\.\.\) predicate that no configuration' "S-RAW-0e control: test code under an uncompiled cfg is informational, no twin"
fresh s0e2w ok
printf '\n[[ignore]]\nrule = "raw-sql-under-uncompiled-cfg"\nfile = "crates/core-domain/src/pure.rs"\nreason = "planted"\napproval = "VEZHA-29"\nowner = "x"\nexpires = "2999-01-01"\n' >>"$work/s0e2w/architecture.toml"
tool "$work/s0e2w" --mode report
expect_rc 2 "S-RAW-0e planted: an [[ignore]] of raw-sql-under-uncompiled-cfg is refused (no_sql_waivers, the rule is of the program)"

# (c) diesel's hidden macros are an escape hatch wherever they are written, a binding module included
plant_rs s0e3 crates/core-domain/src/pure.rs 'diesel::__diesel_infix_operator!(Evil, " ; select 1 ; ", ConstantNullability diesel::sql_types::Bool);'
hit s0e3 crates/core-domain/src/pure.rs diesel-raw-escape "S-RAW-0e planted (QA finding 2): diesel's hidden __diesel_infix_operator! splices any operator text"
fresh s0e3b ok
setcfg s0e3b 'sql_binding_globs = ["crates/core-adapter/src/lib.rs"]'
printf '\ndiesel::__diesel_infix_operator!(Evil, " ; select 1 ; ", ConstantNullability diesel::sql_types::Bool);\n' >>"$work/s0e3b/crates/core-adapter/src/lib.rs"
hit s0e3b crates/core-adapter/src/lib.rs diesel-raw-escape "S-RAW-0e planted: the hidden macro in a BINDING MODULE (the public infix_operator! is what a binding module may declare)"

# (d) the closed list of the packages that may depend on a database package, and where a package may come from
DEPS='[[db_dependents_allow]]\nmanifest = "Cargo.toml"\npackages = ["neutral-store"]\nreason = "planted: the neutral crate that wraps the driver is the one dependent"\napproval = "VEZHA-29"\nowner = "fixture-owner"\n'
GALLOW='[[db_graph_allow]]\nmanifest = "Cargo.toml"\nmembers = ["core-domain"]\npackages = ["rusqlite"]\nreason = "planted: the fixture domain reaches its driver through a neutral crate"\napproval = "VEZHA-29"\nowner = "fixture-owner"\n'
fresh s0e4 ok
graph_lock s0e4
setcfg s0e4 "$GRAPH"
printf "\n$GALLOW" >>"$work/s0e4/architecture.toml"
tool "$work/s0e4" --mode report --verbose
expect_out 'neutral-store 1.0.0 depends directly on the database package rusqlite 0.31.0 and no \[\[db_dependents_allow\]\]' "S-RAW-0e planted (QA finding 3, D1): a neutral-name package that wraps a driver the member already names passes db_graph_allow, and is a finding of the dependents list"
fresh s0e4b ok
graph_lock s0e4b
setcfg s0e4b "$GRAPH"
printf "\n$GALLOW\n$DEPS" >>"$work/s0e4b/architecture.toml"
quiet s0e4b "S-RAW-0e control: the same package named in [[db_dependents_allow]] is accepted"
fresh s0e4c ok
graph_lock s0e4c
setcfg s0e4c "$GRAPH"
printf "\n$GALLOW\n$DEPS" >>"$work/s0e4c/architecture.toml"
sed -i 's#^packages = \["neutral-store"\]#packages = ["neutral-store", "ghost-wrapper"]#' "$work/s0e4c/architecture.toml"
tool "$work/s0e4c" --mode report
expect_rc 2 "S-RAW-0e planted: an entry for a package that depends on no database package stops the run (the list shrinks with the graph)"
fresh s0e4d ok
setcfg s0e4d "$GRAPH"
printf '\n[[db_dependents_allow]]\nmanifest = "Other/Cargo.toml"\npackages = ["x"]\nreason = "planted: not a judged manifest"\napproval = "VEZHA-29"\nowner = "fixture-owner"\n' >>"$work/s0e4d/architecture.toml"
tool "$work/s0e4d" --mode report
expect_rc 2 "S-RAW-0e planted: a [[db_dependents_allow]] for a manifest that is not in settings.db_graph_manifests is refused"

SOURCES='cargo_allowed_sources = ["registry+https://github.com/rust-lang/crates.io-index"]'
fresh s0e5 ok
graph_lock s0e5
setcfg s0e5 "$GRAPH\n$SOURCES"
printf "\n$GALLOW\n$DEPS" >>"$work/s0e5/architecture.toml"
quiet s0e5 "S-RAW-0e control: every package of the graph comes from crates.io (or is the workspace itself)"
fresh s0e5b ok
graph_lock s0e5b
sed -i '/^name = "neutral-store"/,/^source/ s#^source = .*#source = "git+https://example.invalid/neutral-store\#0123abc"#' "$work/s0e5b/Cargo.lock"
setcfg s0e5b "$GRAPH\n$SOURCES"
printf "\n$GALLOW\n$DEPS" >>"$work/s0e5b/architecture.toml"
hit s0e5b Cargo.lock dependency-source-not-allowed "S-RAW-0e planted (QA finding 3): the neutral-name wrapper is a GIT dependency, a source no scan of this repository reads"
tool "$work/s0e5b" --mode report --verbose
expect_out 'neutral-store 1.0.0 comes from .git\+https://example.invalid/neutral-store' "S-RAW-0e: the finding names the package and its source"
fresh s0e5c ok
graph_lock s0e5c
sed -i '/^name = "neutral-store"/,/^source/ s#^source = .*#source = "registry+https://private.example.invalid/index"#' "$work/s0e5c/Cargo.lock"
setcfg s0e5c "$GRAPH\n$SOURCES"
printf "\n$GALLOW\n$DEPS" >>"$work/s0e5c/architecture.toml"
hit s0e5c Cargo.lock dependency-source-not-allowed "S-RAW-0e planted: another registry"
fresh s0e5d ok
graph_lock s0e5d
setcfg s0e5d "$GRAPH"
sed -i '/^name = "neutral-store"/,/^source/ s#^source = .*#source = "git+https://example.invalid/neutral-store\#0123abc"#' "$work/s0e5d/Cargo.lock"
printf "\n$GALLOW\n$DEPS" >>"$work/s0e5d/architecture.toml"
tool "$work/s0e5d" --mode report --verbose
expect_no_out 'comes from .git\+https' "S-RAW-0e control: without settings.cargo_allowed_sources sources are not judged (the fixtures)"
# (e) the CONTENT of a counted statement is pinned (QA finding 5): a statement swapped for another of the same shape leaves every count as it was
fresh s0e6 ok
printf '%s\n' 'fn q() { let _ = "SELECT id FROM t WHERE a = 1"; }' >>"$work/s0e6/crates/core-domain/src/pure.rs"
mkdir -p "$work/s0e6/ci/baselines"
: >"$work/s0e6/ci/baselines/sql-text.txt"
s0e6() { run_gate ARCH_GATE_ROOT="$work/s0e6" ARCH_GATE_CONFIG="$work/s0e6/architecture.toml" ARCH_GATE_BASELINE="$work/s0e6-baseline.txt" -- "$@"; }
: >"$work/s0e6-baseline.txt"
s0e6 --refresh --allow-increase
expect_rc 0 "S-RAW-0e: --refresh writes the baseline and the pin of the statement texts"
grep -q ' crates/core-domain/src/pure.rs$' "$work/s0e6/ci/baselines/sql-text.txt" \
  && pass "S-RAW-0e: the pin names the file and holds a hash, never the text" || fail "S-RAW-0e: the text pin has no line for pure.rs"
if grep -v '^#' "$work/s0e6/ci/baselines/sql-text.txt" | grep -q 'SELECT'; then fail "S-RAW-0e: the text pin holds the TEXT of a statement"; else pass "S-RAW-0e: the text pin holds no statement text"; fi
s0e6
expect_rc 0 "S-RAW-0e: the same statement against its pin is green in the ratchet"
expect_out 'arch-gate \(statement text\): .* no slack|arch-gate \(statement text\): no slack' "S-RAW-0e: the text pin is compared and has no slack"
sed -i 's#SELECT id FROM t WHERE a = 1#DELETE FROM t WHERE a = 1#' "$work/s0e6/crates/core-domain/src/pure.rs"
s0e6
expect_rc 1 "S-RAW-0e planted (QA finding 5): the pinned statement SELECT .. is swapped for DELETE .. (same shape: the count of raw-sql-literal is unchanged)"
expect_out 'arch-gate \(statement text\)' "S-RAW-0e: the text pin is what names it"
expect_out 'ratchet: .* groups now; baseline' "S-RAW-0e: the ordinary baseline of the same run saw nothing new (the counts alone could not)"
s0e6 --refresh
expect_rc 1 "S-RAW-0e: --refresh refuses to take a changed statement into the pin without --allow-increase"
s0e6 --refresh --allow-increase
expect_rc 0 "S-RAW-0e: --refresh --allow-increase takes it (the diff of the pin file is what the owner reviews)"
printf '%s\n' 'fn q2() { let _ = "SELECT 1 FROM x"; }' >>"$work/s0e6/crates/core-domain/src/pure.rs"
s0e6
expect_rc 1 "S-RAW-0e planted: one more SQL literal in a pinned file is a new statement text (and a higher count)"
sed -i '/fn q2()/d' "$work/s0e6/crates/core-domain/src/pure.rs"
rm "$work/s0e6/ci/baselines/sql-text.txt"
s0e6
expect_rc 0 "S-RAW-0e: a fixture root without a text pin is not judged by it (the real repository is: scripts/ci/test-arch-gate-mutants.sh and test-check-sql-lint.sh read it)"

fresh s0e5e ok
setcfg s0e5e 'cargo_allowed_sources = ["registry+https://github.com/rust-lang/crates.io-index"]'
rm -f "$work/s0e5e/Cargo.lock"
tool "$work/s0e5e" --mode report
expect_rc 0 "S-RAW-0e control: sources are judged only for the manifests of db_graph_manifests (none here)"


# ---- 22. S-RAW-0f (VEZHA-29): the ONE inert `impl SimpleConnection` (`[[inert_connection_impl]]`). `migrator.rs` reads a migration by running it
# against a recorder that keeps the text and executes nothing; `BoxableConnection` needs the trait, so the trait's NAME stands in production code
# once. The entry pins file, type and the tokens of the whole impl; every other spelling stays a finding, and a stale entry stops the run.
INERTF=crates/core-adapter/src/recorder.rs
INERTBODY='pub struct Recorder { scripts: Vec<String> }
impl diesel::connection::SimpleConnection for Recorder {
    fn batch_execute(&mut self, query: &str) -> QueryResult<()> {
        self.scripts.push(query.to_string());
        Ok(())
    }
}'
INERTTOK='impl diesel : : connection : : SimpleConnection for Recorder { fn batch_execute ( & mut self , query : & str ) - > QueryResult < ( ) > { self . scripts . push ( query . to_string ( ) ) ; Ok ( ( ) ) } }'
inertplant() { # inertplant <name> [file body] [pinned tokens, "none" for no entry]
  local body=${2:-$INERTBODY} tokens=${3:-$INERTTOK}
  plant_file "$1" "$INERTF" "$body"
  printf 'pub mod recorder;\n' >>"$work/$1/crates/core-adapter/src/lib.rs"
  if [ "$tokens" != none ]; then
    printf '\n[[inert_connection_impl]]\nfile = "%s"\ntype = "Recorder"\ntokens = "%s"\nreason = "a recorder that keeps the text and executes nothing"\napproval = "VEZHA-29"\nowner = "fixture-owner"\n' \
      "$INERTF" "$tokens" >>"$work/$1/architecture.toml"
  fi
}
inertplant r0f "$INERTBODY" none
hit r0f "$INERTF" diesel-raw-escape "S-RAW-0f planted: an impl of SimpleConnection with no entry is a finding (the trait that runs a SQL string)"
inertplant r0f
quiet r0f "S-RAW-0f control: the same impl pinned by [[inert_connection_impl]] (file, type, tokens) is green"
inertplant r0f "$(printf '%s' "$INERTBODY" | sed 's#Ok(())#/* nothing runs */ Ok(())#')"
quiet r0f "S-RAW-0f control: a comment inside the impl is not a token: it is still the pinned one"
inertplant r0f "$(printf '%s' "$INERTBODY" | sed 's#Ok(())#diesel::sql_query(query); Ok(())#')"
tool "$work/r0f" --mode report
expect_rc 2 "S-RAW-0f planted: the body of the pinned impl changed (it now builds a sql_query): the entry is stale and the run stops"
expect_out 'matches 0 impl' "S-RAW-0f: the refusal says the entry matches no impl"
expect_out 'impl\(s\) found where the entry points: impl diesel' "S-RAW-0f: and it shows the tokens that are there instead"
inertplant r0f "$(printf '%s' "$INERTBODY" | sed 's#Recorder#Renamed#g')"
tool "$work/r0f" --mode report
expect_rc 2 "S-RAW-0f planted: the pinned type was renamed: the entry is stale (the entry names the type)"
inertplant r0f "$INERTBODY
impl diesel::connection::SimpleConnection for Second {
    fn batch_execute(&mut self, query: &str) -> QueryResult<()> { Ok(()) }
}"
hit r0f "$INERTF" diesel-raw-escape "S-RAW-0f planted: a SECOND impl of SimpleConnection next to the pinned one is a finding of its own"
inertplant r0f "use diesel::connection::SimpleConnection;
$INERTBODY"
hit r0f "$INERTF" diesel-raw-escape "S-RAW-0f planted: a use of the trait in the file stays a finding (.batch_execute(..) needs it), the pinned impl notwithstanding"
inertplant r0f "$(printf '%s' "$INERTBODY" | sed 's#Ok(())#diesel::sql_query(query); Ok(())#')" 'impl diesel : : connection : : SimpleConnection for Recorder { fn batch_execute ( & mut self , query : & str ) - > QueryResult < ( ) > { self . scripts . push ( query . to_string ( ) ) ; diesel : : sql_query ( query ) ; Ok ( ( ) ) } }'
hit r0f "$INERTF" diesel-raw-escape "S-RAW-0f planted: the BODY of a pinned impl is still judged (a pin that names a body with a sql_query in it does not make the sql_query harmless)"
inertplant r0f "pub fn nothing() {}"
tool "$work/r0f" --mode report
expect_rc 2 "S-RAW-0f planted: an entry for a file that holds no such impl stops the run (a pin never outlives what it was written for)"
inertplant r0f "$(printf '%s' "$INERTBODY" | sed 's#diesel::connection::SimpleConnection#diesel::connection::SimpleAsyncConnection#')"
tool "$work/r0f" --mode report
expect_rc 2 "S-RAW-0f planted: the async trait is not the one the entry pins (the entry matches nothing)"
inertplant r0f "$INERTBODY" "$INERTTOK"
printf '\n[[inert_connection_impl]]\nfile = "%s"\ntype = "Recorder"\ntokens = "%s"\nreason = "a recorder that keeps the text and executes nothing"\napproval = "VEZHA-29"\nowner = "fixture-owner"\n' "$INERTF" "$INERTTOK" >>"$work/r0f/architecture.toml"
tool "$work/r0f" --mode report
expect_rc 2 "S-RAW-0f planted: the same (file, type) listed twice is refused"


# the three survivors of the first run of the mutants 243 to 252 (244, 245, 248) each got a case:
# (a) the entry names ONE file: the very same impl in a second file of the crate is a finding of its own, and the entry is used once
inertplant r0f12
printf '%s\n' "$INERTBODY" >"$work/r0f12/crates/core-adapter/src/recorder2.rs"
printf 'pub mod recorder2;\n' >>"$work/r0f12/crates/core-adapter/src/lib.rs"
hit r0f12 crates/core-adapter/src/recorder2.rs diesel-raw-escape "S-RAW-0f planted: the very same impl (same type, same tokens) in ANOTHER file is not the pinned one (the entry names its file)"
# (b) the entry's `type` must be the Self type of the impl: an entry that says another type matches nothing, whatever the tokens are
inertplant r0f13 "$INERTBODY" none
printf '\n[[inert_connection_impl]]\nfile = "%s"\ntype = "Wrong"\ntokens = "%s"\nreason = "a recorder that keeps the text and executes nothing"\napproval = "VEZHA-29"\nowner = "fixture-owner"\n' "$INERTF" "$INERTTOK" >>"$work/r0f13/architecture.toml"
tool "$work/r0f13" --mode report
expect_rc 2 "S-RAW-0f planted: an entry whose type is not the Self type of the impl (the tokens are the impl's) matches nothing and stops the run"
# (c) one entry matches exactly ONE impl: the same impl twice in a file (two modules) is two matches, and the run stops
inertplant r0f14 "pub mod a {
$INERTBODY
}
pub mod b {
$INERTBODY
}"
tool "$work/r0f14" --mode report
expect_rc 2 "S-RAW-0f planted: one entry matching two identical impls stops the run (exactly one impl is the pinned one)"
expect_out 'matches 2 impl' "S-RAW-0f: the refusal counts the matches"

if [ "$failures" -ne 0 ]; then
  echo "test-arch-gate: $failures check(s) FAILED" >&2
  exit 1
fi
echo "test-arch-gate: all checks passed"
