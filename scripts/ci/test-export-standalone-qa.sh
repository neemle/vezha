#!/usr/bin/env bash
# Independent QA mutation suite of the public-export gate (VEZHA-59 M0-M3 QA). It plants defects the developer's
# self-test (test-export-standalone.sh, 8 cases) does not plant and shows WHICH layer sees them:
#
#   A. a secret, a key header, an address or an internal literal committed into an exported file
#   B. the hash-bound scan exceptions (one byte changed, a second value appended, a new line, a line moved)
#   C. an allow-list or overlay that publishes a private file, or forgets one the build needs
#   D. step 4 of export-standalone.sh (cargo build --locked + agent tests) with fake cargo / rustc programs: the
#      script must pass --locked, run inside the export, drop a caller-set PROTOC, put a failing protoc first on PATH
#      and fail on a failed build, a failed test run, a count under the floor
#   X. KNOWN GAPS: a case that today stays GREEN although it should be red. The case passes while the gap is open and
#      FAILS the day the gate learns to catch it ("gap closed: turn it into a red case").
#
#   test-export-standalone-qa.sh [--quick]     (--quick skips part D)
#
# Works on a COPY of the committed tree (git archive of HEAD into a temp directory, then git init + commit), so the
# working tree and its history are never touched. Linux (or Git Bash with python3). About 3 minutes.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
quick=0
[ "${1:-}" != "--quick" ] || quick=1
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

cases=0 red=0 gaps=0 failures=0
rc=0
out=""

check() { # check NAME WANT-RC PATTERN   (WANT-RC 1 = must be red, 0 = must be green)
  local name=$1 want=$2 pattern=${3:-}
  cases=$((cases + 1))
  if [ "$rc" -ne "$want" ]; then
    failures=$((failures + 1)); echo "FAIL: $name: exit $rc, expected $want"
    printf '%s\n' "$out" | tail -8 | sed 's/^/    | /'
  elif [ -n "$pattern" ] && ! printf '%s\n' "$out" | grep -Eq -- "$pattern"; then
    failures=$((failures + 1)); echo "FAIL: $name: exit $rc as expected but the output does not match /$pattern/"
    printf '%s\n' "$out" | tail -8 | sed 's/^/    | /'
  else
    [ "$want" -eq 0 ] || red=$((red + 1))
    echo "ok (exit $rc): $name"
  fi
}
gap() { # gap NAME : the planted defect must still be GREEN (exit 0); exit != 0 means the gate improved
  local name=$1
  cases=$((cases + 1))
  if [ "$rc" -eq 0 ]; then
    gaps=$((gaps + 1)); echo "ok (KNOWN GAP, still green): $name"
  else
    failures=$((failures + 1)); echo "FAIL: gap closed (exit $rc): $name: turn it into a red case"
  fi
}

# ---- the scratch repository -------------------------------------------------------------------------
src="$tmp/src"
mkdir -p "$src"
# the private files of part C must exist in the scratch tree, or a leak would "pass" for lack of a file
(cd "$root" && git archive HEAD agent proto ci scripts docker tools .gitattributes CLAUDE.md task.md docker-compose.yml \
  Dockerfile.production rust-backend/Cargo.toml stack/stack.yml frontend/package.json) | tar -x -C "$src"
git -C "$src" init -q .
git -C "$src" config user.email qa@example.invalid
git -C "$src" config user.name qa
git -C "$src" config core.autocrlf false
git -C "$src" add -A >/dev/null 2>&1
git -C "$src" commit -q -m base
base=$(git -C "$src" rev-parse HEAD)
S="$src/scripts/ci/export-standalone.sh"

run() { rc=0; out=$(cd "$src" && bash "$S" --check-only "$@" 2>&1) || rc=$?; }
reset() { git -C "$src" reset -q --hard "$base"; git -C "$src" clean -q -fd; }
commit() { git -C "$src" add -A >/dev/null 2>&1; git -C "$src" commit -q -m mut; }
append() { printf '%s\n' "$2" >>"$src/$1"; }

# ---- baseline --------------------------------------------------------------------------------------
reset; run
check "baseline: the committed tree passes" 0 'OK \(--check-only\)'

# ---- A. content planted in an exported file --------------------------------------------------------
planted() { # planted NAME FILE LINE RULE : append LINE to FILE, commit, the export must fail with RULE
  reset; append "$2" "$3"; commit; run
  check "A: $1" 1 "FAIL +$4 "
}
planted "GitHub token in agent source" agent/src/main.rs '// ghp_0123456789abcdefghijklmnopqrstuvwxyz12' C03
planted "AWS access key id" agent/src/main.rs '// AKIAJ5Q7XK2M3N4P5R6S' C04
planted "private key header in README" agent/README.md '-----BEGIN OPENSSH PRIVATE KEY-----' C01
planted "RSA key header in a new .rs file" agent/src/qa_pem.rs '// -----BEGIN RSA PRIVATE KEY-----' C01
planted "payment live key" agent/src/main.rs '// sk_live_51H8abcdefghijklmnopqrstuvWXYZ' C05
planted "JWT triple" agent/src/main.rs '// eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnopqrstuvwxyz0123456789' C06
planted "bot token shape" agent/README.md '123456789:AAH4kZpQ8rT7wY1bC6dF0gH5sAjK9xQ2mZp' C02
planted "VEZHA_*PASSWORD assignment" agent/README.md 'VEZHA_ADMIN_PASSWORD=Sup3rS3cretValue' C07
planted "real-looking e-mail address" agent/README.md 'Contact maria.kowalczyk@acme-corp.com' I06
planted "private address in a non-test file" agent/src/config.rs 'const QA: &str = "http://10.20.30.40:50051";' I05
planted "URL with a password (the host is also an e-mail shape)" agent/src/main.rs '// postgres://app:Sup3rS3cret9@db.internal:5432/vezha' I06

# ---- B. the hash-bound exceptions ------------------------------------------------------------------
reset; sed -i '593s/10\.0\.0\.5/10.0.0.6/' "$src/agent/src/enrol.rs"; commit; run
check "B: an excepted line changed by ONE byte comes back" 1 'FAIL +I05 +agent/src/enrol.rs:593'
reset; sed -i '21s|$| // ceo@bigcorp.com|' "$src/agent/src/enrol.rs"; commit; run
check "B: a second e-mail appended to an excepted line comes back" 1 'FAIL +I06 +agent/src/enrol.rs:21'
reset; sed -i '629s|.*|        "https://alice@real-company.com",|' "$src/agent/src/enrol.rs"; commit; run
check "B: an excepted line replaced by a real address (same rule) comes back" 1 'FAIL +I06 +agent/src/enrol.rs:629'
reset; append agent/src/enrol.rs 'const QA_Y: &str = "http://10.9.8.7";'; commit; run
check "B: a NEW private literal in a file that has exceptions is not covered" 1 'FAIL +I05 +agent/src/enrol.rs:'
reset; sed -i '84a // -----BEGIN PRIVATE KEY-----' "$src/agent/src/integrity/qa23_tests.rs"; commit; run
check "B: a key header on the line after the excepted C01 line is a new finding" 1 'FAIL +C01 +agent/src/integrity/qa23_tests.rs:85'
reset; sed -i '1i // harmless' "$src/agent/src/enrol.rs"; commit; run
check "B: a line inserted above excepted lines moves them: the findings come back" 1 'FAIL +I05 +agent/src/enrol.rs:594'
# the entry must name the rule: an I05 exception does not hide a C01 finding on the same line
reset; sed -i '593s|$| // -----BEGIN PRIVATE KEY-----|' "$src/agent/src/enrol.rs"; commit; run
check "B: another rule on an excepted I05 line is reported (and the changed line brings I05 back)" 1 'FAIL +C01 +agent/src/enrol.rs:593'

# ---- C. allow-list / overlay ------------------------------------------------------------------------
A=$src/ci/public-export/allowlist.txt
O=$src/ci/public-export/overlay.txt
reset
alt_allow() { { cat "$A"; printf '%s\n' "$1"; } >"$tmp/alt-allow.txt"; run --allowlist "$tmp/alt-allow.txt"; }
alt_overlay() { { cat "$O"; printf '%s\n' "$1"; } >"$tmp/alt-overlay.txt"; run --overlay "$tmp/alt-overlay.txt"; }
for leak in rust-backend/Cargo.toml stack/stack.yml CLAUDE.md task.md docker-compose.yml frontend/package.json Dockerfile.production 'rust-backend/**' 'stack/**' '**'; do
  alt_allow "$leak"
  check "C: allow-list publishes the private path $leak" 1 'export.sh failed|FAIL +N0|FAIL +I04'
done
alt_allow '!agent/Cargo.toml'; check "C: allow-list drops agent/Cargo.toml" 1 'has no agent/Cargo.toml'
alt_allow '!proto/vezha/v1/common.proto'; check "C: allow-list drops a proto that build.rs names" 1 'build.rs names'
alt_allow '!scripts/ci/agent-tests.sh'; check "C: allow-list drops agent-tests.sh" 1 'has no scripts/ci/agent-tests.sh'
alt_allow '!ci/RUST_VERSION'; check "C: allow-list drops ci/RUST_VERSION" 1 'has no ci/RUST_VERSION'
alt_overlay 'CLAUDE.md  README.md'; check "C: overlay maps CLAUDE.md to README.md" 1 'export.sh failed'
alt_overlay 'stack/stack.env  agent/.env'; check "C: overlay maps stack/stack.env to agent/.env" 1 'export.sh failed'
alt_overlay 'ci/public-export/repo-files/SECURITY.md  ../escape.md'; check "C: overlay destination escapes the export" 1 'export.sh failed'
alt_overlay 'ci/public-export/repo-files/SECURITY.md  agent/src/main.rs'; check "C: overlay overwrites an exported source" 1 'export.sh failed'

# ---- Q2/Q4 (closed gaps): the golden file list ci/public-export/expected-files.txt ---------------------------------
# a private file the scan has no rule for reaches the export through the allow-list; a file that neither the build nor
# the tests read disappears from it: both turn the export red until the golden list is edited in the same commit
for leak in tools/arch-check/Cargo.toml scripts/ci/arch-gate.sh ci/arch/architecture.toml; do
  [ -f "$src/$leak" ] || continue
  alt_allow "$leak"; check "Q2: allow-list publishes the private build file $leak" 1 "published, not in the golden list: $leak"
done
alt_overlay 'ci/public-export/denylist.patterns  denylist.txt'
check "Q2: overlay publishes denylist.patterns" 1 'published, not in the golden list: denylist.txt'
for dropped in agent/clippy.toml agent/.cargo/config.toml ci/public-export/deny.toml ci/baselines/audit-agent.txt scripts/ci/clippy-gate.sh docker/Dockerfile.agent-linux .gitattributes proto/vezha/v1/live_view.proto; do
  alt_allow "!$dropped"; check "Q4: allow-list drops $dropped (not read by build or tests)" 1 "in the golden list, not exported: $dropped"
done
# the golden list itself: a wrong, a missing and an unregenerated list are red; --update-manifest writes the real one
reset; { cat "$src/ci/public-export/expected-files.txt"; echo 'agent/src/not-there.rs'; } >"$tmp/golden-extra.txt"
run --manifest "$tmp/golden-extra.txt"; check "Q2: the golden list names a file the export does not have" 1 'in the golden list, not exported: agent/src/not-there.rs'
grep -v '^agent/Cargo.lock$' "$src/ci/public-export/expected-files.txt" >"$tmp/golden-less.txt"
run --manifest "$tmp/golden-less.txt"; check "Q2: the golden list lacks a published file" 1 'published, not in the golden list: agent/Cargo.lock'
run --manifest "$tmp/no-such-golden.txt"; check "Q2: no golden list at all" 1 'no golden file list'
rc=0; out=$(cd "$src" && bash "$S" --update-manifest --manifest "$tmp/golden-regen.txt" 2>&1) || rc=$?
check "Q2: --update-manifest writes a list" 0 'wrote [0-9]+ paths'
rc=0; cmp -s "$tmp/golden-regen.txt" "$src/ci/public-export/expected-files.txt" || rc=1
check "Q2: the committed golden list is exactly what --update-manifest writes (no drift, header included)" 0
# a list written by hand with comments and blank lines in other places is still compared by its paths only
{ echo '# extra comment'; echo; cat "$src/ci/public-export/expected-files.txt"; } >"$tmp/golden-comments.txt"
run --manifest "$tmp/golden-comments.txt"; check "Q2: comments and blank lines of the golden list do not count" 0 'OK \(--check-only\)'

# ---- X. known gaps (green today although they should not be) -----------------------------------------------
# detection that is off by design while the owner denylist is empty, or only a WARN
reset; append agent/README.md 'Build host: build01.corp.acme-internal.net'; commit; run
gap "X: an internal host name is not seen while the owner denylist is unfilled"
reset; append agent/src/integrity/fix23_tests.rs 'const QA: &str = "http://10.20.30.40:50051";'; commit; run
gap "X: a private address in a *_tests.rs file is not reported (rule I05 exempts test paths by name)"
reset; append agent/src/main.rs 'const QA_API_KEY: &str = "k3J9xQ2mZpL8vN4rT7wY1bC6dF0gH5sA";'; commit; run
gap "X: a generic credential-like literal is only a WARN (C08)"
reset; append agent/README.md 'Co-Authored-By: Some Person <noreply@example.org>'; commit; run
gap "X: an attribution trailer is only a WARN (I09)"

# ---- E. the CI guard bindings of job export-standalone (check-ci-guards.sh) ---------------------------------
# A second scratch tree with the files the guard reads; ci.yml is edited, the guard must exit non-zero.
gt="$tmp/gt"
mkdir -p "$gt"
(cd "$root" && git archive HEAD .github scripts ci agent docker tools Dockerfile.production Dockerfile.services \
  Dockerfile.tests Dockerfile.assemble rust-backend/clippy.toml rust-backend/crates/vezha-backend/tests/clippy_threshold_canary.rs) |
  tar -x -C "$gt"
Y="$gt/.github/workflows/ci.yml"
cp "$Y" "$tmp/ci.orig"
grd() { rc=0; out=$(cd "$gt" && bash scripts/ci/check-ci-guards.sh 2>&1) || rc=$?; cp "$tmp/ci.orig" "$Y"; }
js=$(grep -n '^  export-standalone:' "$Y" | cut -d: -f1)
je=$(grep -n '^  arch-gate:' "$Y" | cut -d: -f1)
st=$(awk -v s="$js" -v e="$je" 'NR > s && NR < e && /name: Export the public tree/ { print NR }' "$Y")
injob() { sed -i "${js},${je} s#$1#$2#" "$Y"; }
grd;                                                                              check "E: the committed ci.yml passes the guard" 0 'check-ci-guards: OK'
sed -i "${st}a\\        continue-on-error: true" "$Y"; grd;                       check "E: step-level continue-on-error on the export step" 1 'export-standalone'
sed -i "${st}a\\        if: \${{ false }}" "$Y"; grd;                             check "E: step-level if: false on the export step" 1 'export-standalone'
sed -i 's#run: bash scripts/ci/export-standalone.sh$#run: bash scripts/ci/export-standalone.sh --check-only#' "$Y"; grd
check "E: the call weakened to --check-only (no cargo)" 1 'export-standalone'
sed -i 's#^        run: bash scripts/ci/export-standalone.sh$#        run: bash scripts/ci/export-standalone.sh; exit 0#' "$Y"; grd
check "E: the call followed by ; exit 0" 1 'export-standalone'
sed -i 's#^        run: bash scripts/ci/export-standalone.sh$#        run: |\n          bash scripts/ci/export-standalone.sh\n          true#' "$Y"; grd
check "E: a multi-line run: that ends in true" 1 'export-standalone'
sed -i "${st}a\\        shell: bash {0}" "$Y"; grd;                               check "E: step shell bash {0} (no -e, no pipefail)" 1 'export-standalone'
sed -i "${st}a\\        env: { CARGO_BUILD_RUSTFLAGS: '--cap-lints allow' }" "$Y"; grd
check "E: step-level env on the export step" 1 'export-standalone'
awk -v s="$js" -v e="$je" 'NR < s || NR >= e' "$Y" >"$tmp/ci.nojob"; cp "$tmp/ci.nojob" "$Y"; grd
check "E: the whole job deleted" 1 'job export-standalone not found'
injob '^    timeout-minutes: 40' $'    timeout-minutes: 40\\n    needs: [no-such-job]'; grd
check "E: job-level needs on a job that does not exist (the job never runs)" 1 'job-level needs'
injob '^    timeout-minutes: 40' $'    timeout-minutes: 40\\n    container: ubuntu:20.04'; grd
check "E: job-level container" 1 'job-level container'
injob '^    timeout-minutes: 40' $'    timeout-minutes: 40\\n    defaults: { run: { shell: bash {0} } }'; grd
check "E: job-level defaults run shell" 1 'job-level defaults'
sed -i 's#^  pull_request:#  pull_request:\n    paths: ["docs/**"]#' "$Y"; grd
check "E: a paths filter on pull_request (the job would skip code PRs)" 1 'paths filter'
sed -i 's#branches: \["\*\*"\]#branches: ["no-such-branch"]#' "$Y"; grd
check "E: push branches narrowed" 1 'branches'
injob 'runs-on: ubuntu-latest' 'runs-on: self-hosted'; grd
check "E (Q5, closed): runs-on changed to self-hosted" 1 "job export-standalone must have exactly one job-level runs-on"
injob 'runs-on: ubuntu-latest' 'runs-on: macos-latest'; grd
check "E (Q5, closed): runs-on changed to macos-latest" 1 "job export-standalone must have exactly one job-level runs-on"
injob '^    timeout-minutes: 40' $'    timeout-minutes: 40\\n    permissions: write-all'; grd
check "E (Q5, closed): a second job-level permissions: write-all" 1 "job export-standalone must have its own block-style"

# ---- D. step 4 with fake cargo and rustc ----------------------------------------------------------------
if [ "$quick" = 0 ]; then
  reset
  want=$(tr -d '[:space:]' <"$src/ci/RUST_VERSION")
  mkdir -p "$tmp/fake"
  printf '#!/bin/sh\necho "rustc %s (fake 2026-01-01)"\n' "$want" >"$tmp/fake/rustc"
  cat >"$tmp/fake/cargo" <<'EOF'
#!/bin/sh
echo "CARGO cwd=$PWD args=$* PROTOC=${PROTOC-<unset>} TARGET=${CARGO_TARGET_DIR-<unset>} EMPTY=$([ -z "$(ls -A "${CARGO_TARGET_DIR:-/nonexistent}" 2>/dev/null)" ] && echo yes || echo no) FIRST=$(printf '%s' "$PATH" | cut -d: -f1)" >>"$QA_LOG"
case "$1" in
  build) [ -n "${CARGO_TARGET_DIR:-}" ] && : >"$CARGO_TARGET_DIR/qa-stamp"; exit "${QA_BUILD_RC:-0}" ;;
  test) echo "running 1 test"; echo "test result: ok. ${QA_PASSED:-546} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.1s"; exit "${QA_TEST_RC:-0}" ;;
  # the lint gates of the export (Q4) run the real cargo: they read the real sources and baselines of the export
  clippy|fmt) PATH=$(printf '%s' "$PATH" | tr ':' '\n' | grep -vxF "$(dirname "$0")" | paste -sd: -); exec cargo "$@" ;;
esac
exit 0
EOF
  chmod +x "$tmp/fake/rustc" "$tmp/fake/cargo"
  full() { # full ENV... : the whole script (not --check-only) with the fake toolchain first on PATH
    rc=0; : >"$tmp/cargo.log"
    out=$(cd "$src" && env PATH="$tmp/fake:$PATH" QA_LOG="$tmp/cargo.log" CARGO_TARGET_DIR="$tmp/tgt" "$@" bash "$S" 2>&1) || rc=$?
  }
  full PROTOC=/caller/set/protoc
  check "D: green fake toolchain: the script passes" 0 'built and tested standalone'
  if grep -q 'args=build --locked' "$tmp/cargo.log"; then ok_b=1; else ok_b=0; fi
  rc=$((1 - ok_b)); check "D: cargo build is called with --locked" 0
  rc=0; grep -q 'args=test --locked' "$tmp/cargo.log" || rc=1; check "D: cargo test is called with --locked (agent-tests.sh)" 0
  rc=0; grep 'CARGO ' "$tmp/cargo.log" | grep -q 'PROTOC=<unset>' || rc=1
  grep 'CARGO ' "$tmp/cargo.log" | grep -vq 'PROTOC=<unset>' && rc=1 || true
  check "D: a PROTOC set by the caller is dropped before cargo runs (the vendored protoc is what is tested)" 0
  rc=0; grep 'CARGO ' "$tmp/cargo.log" | grep -vq "cwd=.*/export/agent " && rc=1 || true
  check "D: cargo runs inside the export (agent/), never inside the repository" 0
  rc=0; grep 'CARGO ' "$tmp/cargo.log" | grep -q "FIRST=.*noprotoc" || rc=1
  check "D: a failing protoc is first on PATH while cargo runs" 0
  # Q1: the target directory is a fresh per-run one: not the caller's, empty when the build starts, gone after the run
  t1=$(grep 'args=build ' "$tmp/cargo.log" | sed 's/.* TARGET=\([^ ]*\) .*/\1/')
  rc=0; { [ -n "$t1" ] && [ "$t1" != "$tmp/tgt" ] && [ "$t1" != "<unset>" ]; } || rc=1
  check "D (Q1): a CARGO_TARGET_DIR of the caller is NOT used: the build gets its own directory" 0
  rc=0; grep 'args=build ' "$tmp/cargo.log" | grep -q ' EMPTY=yes ' || rc=1
  check "D (Q1): the target directory is empty when the build starts" 0
  rc=0; [ ! -e "$t1" ] || rc=1
  check "D (Q1): the per-run target directory is removed when the script ends" 0
  mkdir -p "$tmp/tgt"; : >"$tmp/tgt/qa-stamp"   # a caller's directory that already holds a build
  full PROTOC=/caller/set/protoc
  t2=$(grep 'args=build ' "$tmp/cargo.log" | sed 's/.* TARGET=\([^ ]*\) .*/\1/')
  rc=0; { [ "$t2" != "$t1" ] && [ "$t2" != "$tmp/tgt" ]; } || rc=1
  check "D (Q1): a second run gets another directory again (nothing is reused between runs)" 0
  rc=0; grep 'args=build ' "$tmp/cargo.log" | grep -q ' EMPTY=yes ' || rc=1
  check "D (Q1): ... and it is empty although the caller's directory holds an earlier build" 0
  full QA_BUILD_RC=101;  check "D: a failed cargo build turns the script red" 1 'cargo build --locked failed in the export'
  full QA_TEST_RC=101;   check "D: a failed test run turns the script red" 1 'agent tests of the export are not green'
  full QA_PASSED=545;    check "D: 545 passed (floor 546) turns the script red" 1 'agent tests of the export are not green'
fi

# ---- F. real cargo: the empty PROTOC (Q6) and the stale-artefact repro (Q1) ---------------------------------------
# A cold build of the exported agent into a directory of this test (minutes), then (Q6) `PROTOC=` after touching build.rs,
# then (Q1) the QA's repro: the OLD build.rs (needs a system protoc, the shim must turn it red) committed with a committer
# date 3 hours in the past, the whole script run with CARGO_TARGET_DIR pointing at the directory that holds the green
# build. Before the fix the script honoured that directory, cargo found its artefacts newer than the exported files and
# reused them: GREEN. Now the variable is ignored and the build is cold: RED. Skipped with --quick or without cargo.
if [ "$quick" = 0 ] && command -v cargo >/dev/null 2>&1; then
  reset
  fexp="$tmp/fexp"; ftgt="$tmp/ftgt"; mkdir -p "$ftgt"
  rc=0; out=$(cd "$src" && bash scripts/public-export/export.sh --no-identities --allow-unfilled-denylist "$fexp" 2>&1) || rc=$?
  check "F: export of the scratch tree for the real-cargo cases" 0
  rc=0; out=$(cd "$fexp/agent" && env -u PROTOC CARGO_TARGET_DIR="$ftgt" cargo build --locked 2>&1) || rc=$?
  check "F: the exported agent builds with the vendored protoc (the green build that goes stale below)" 0
  touch "$fexp/agent/build.rs"
  rc=0; out=$(cd "$fexp/agent" && env PROTOC= CARGO_TARGET_DIR="$ftgt" cargo build --locked 2>&1) || rc=$?
  check "F (Q6): an EMPTY PROTOC counts as unset: the vendored protoc is used" 0
  touch "$fexp/agent/build.rs"
  rc=0; out=$(cd "$fexp/agent" && env PROTOC=/nonexistent/protoc CARGO_TARGET_DIR="$ftgt" cargo build --locked 2>&1) || rc=1
  check "F (Q6): a PROTOC of the caller that names a missing file still wins (and fails)" 1 'protoc'
  cat >"$src/agent/build.rs" <<'RS'
fn main() -> Result<(), Box<dyn std::error::Error>> {
    tonic_prost_build::configure().build_server(false).build_client(true).compile_protos(
        &[
            "../proto/vezha/v1/common.proto",
            "../proto/vezha/v1/events.proto",
            "../proto/vezha/v1/agent_control.proto",
            "../proto/vezha/v1/enrollment.proto",
        ],
        &["../proto"],
    )?;
    Ok(())
}
RS
  old=$(date -u -d '3 hours ago' '+%Y-%m-%dT%H:%M:%SZ')
  git -C "$src" add -A >/dev/null 2>&1
  GIT_AUTHOR_DATE=$old GIT_COMMITTER_DATE=$old git -C "$src" commit -q -m 'old build.rs (system protoc), dated before the green build'
  rc=0; out=$(cd "$src" && env CARGO_TARGET_DIR="$ftgt" bash "$S" 2>&1) || rc=$?
  check "F (Q1): the old build.rs is RED although CARGO_TARGET_DIR holds a newer green build (was a false green)" 1 'cargo build --locked failed in the export'
  reset
fi

echo
echo "test-export-standalone-qa: $cases cases, $red red as planted, $gaps known gaps still open, $failures unexpected"
if [ "$failures" -ne 0 ]; then echo "test-export-standalone-qa: FAILED" >&2; exit 1; fi
echo "test-export-standalone-qa: OK"
