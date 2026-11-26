#!/usr/bin/env bash
# Self-test of the baseline governance (VEZHA-184): scripts/ci/baseline-guard.sh (with
# baseline_guard.py), the no-slack check of clippy-gate.sh / fmt-gate.sh, and the wiring in
# .github/CODEOWNERS and ci.yml.
#
#   test-baseline-guard.sh
#
# PASS cases show that the allowed edits (a move between files, an improvement, a raised floor, a new banned
# crate, an accepted label) go through; PLANTED cases show red: each plants one weakening of a copy of the real
# ci/baselines/ in a throw-away repository (base commit on origin/main, the change on a branch) and must make
# the guard FAIL for the reason it names. The gate cases run clippy-gate.sh / fmt-gate.sh of a copy against a
# fake `cargo` (no compile). The tree itself is never touched; everything lives in a mktemp directory.
#
# Needs bash, git, python3 (standard library), sed, awk. Exit 0 when every case behaves as expected.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# The numbers of the real baselines move with every refresh (the refresh commit of VEZHA-184 itself moved
# 94 -> 90 and 303 -> 250 and broke the first version of this test, which had them hard-coded): read them,
# never write them down. QA of VEZHA-184 (run8-ci184-qa).
bl() { awk -v l="$2" -v f="$3" '$1 ~ /^[0-9]+$/ && $2 == l && $3 == f { print $1 }' "$root/ci/baselines/$1"; }
floor() { awk -v t="$1" '$1 == t { print $2 }' "$root/ci/baselines/test-floor.txt"; }
N=$(bl clippy-backend.txt clippy::explicit_auto_deref crates/vezha-backend/src/main.rs)
S=$(bl fmt-agent.txt rustfmt src/grpc/stream.rs)
P=$(floor plain)
D=$(floor db)
nfiles=$(find "$root/ci/baselines" -maxdepth 1 -type f | wc -l | tr -d ' ')
# the architecture baseline (VEZHA-39 A2 QA fix) is a baseline file of the guard too (handed over as arch-baseline.txt)
[ -f "$root/ci/arch/baseline.txt" ] || { echo "test-baseline-guard: ci/arch/baseline.txt is missing (the cases for the architecture baseline need it)" >&2; exit 2; }
nfiles=$((nfiles + 1))
# the group the arch cases plant on: the first raw-sql-call group of the real baseline (count A, file AF)
AF=$(awk '$2 == "raw-sql-call" { print $3; exit }' "$root/ci/arch/baseline.txt")
A=$(awk '$2 == "raw-sql-call" { print $1; exit }' "$root/ci/arch/baseline.txt")
case "$A" in '' | *[!0-9]*) echo "test-baseline-guard: no raw-sql-call group in ci/arch/baseline.txt (the baseline changed shape): fix the test" >&2; exit 2 ;; esac
[ "$A" -gt 1 ] || { echo "test-baseline-guard: the arch group is too small for the planted edits" >&2; exit 2; }
for v in "$N" "$S" "$P" "$D"; do
  case "$v" in '' | *[!0-9]*) echo "test-baseline-guard: a value the cases need is missing from ci/baselines (the baselines changed shape): fix the test" >&2; exit 2 ;; esac
done
[ "$N" -gt 6 ] && [ "$P" -gt 1 ] && [ "$D" -gt 1 ] || { echo "test-baseline-guard: the baseline values are too small for the planted edits" >&2; exit 2; }

failures=0
cases=0
planted=0
rc=0
out=""

# check NAME EXPECTED-RC PATTERN: compares $rc / $out of the last run (PATTERN is an ERE, '' = none)
check() {
  local name=$1 want=$2 pattern=${3:-}
  cases=$((cases + 1))
  if [ "$rc" -ne "$want" ]; then
    failures=$((failures + 1))
    echo "FAIL: $name: exit $rc, expected $want"
    printf '%s\n' "$out" | sed 's/^/    | /'
  elif [ -n "$pattern" ] && ! printf '%s\n' "$out" | grep -Eq -- "$pattern"; then
    failures=$((failures + 1))
    echo "FAIL: $name: exit $rc as expected, but the output does not match /$pattern/"
    printf '%s\n' "$out" | sed 's/^/    | /'
  elif [ "$want" -ne 0 ]; then
    planted=$((planted + 1))
    echo "ok (red as planted, exit $rc): $name"
  else
    echo "ok (exit 0): $name"
  fi
}

# ---------------------------------------------------------------- the guard against a throw-away repo
mkdir -p "$tmp/pristine/scripts/ci" "$tmp/pristine/ci/arch"
cp "$root/scripts/ci/baseline-guard.sh" "$root/scripts/ci/baseline_guard.py" "$tmp/pristine/scripts/ci/"
cp -R "$root/ci/baselines" "$tmp/pristine/ci/baselines"
cp "$root/ci/arch/baseline.txt" "$tmp/pristine/ci/arch/baseline.txt"
(
  cd "$tmp/pristine"
  git init -q -b main
  git config user.name tester
  git config user.email tester@example.invalid
  git config core.autocrlf false
  git add -A
  git commit -qm base
  git update-ref refs/remotes/origin/main HEAD
  git checkout -q -b pr
)

fresh() { # a clean copy of the repository with the real baselines on the base commit
  rm -rf "$tmp/r"
  cp -R "$tmp/pristine" "$tmp/r"
}
commit() { # commit the planted change on the branch
  git -C "$tmp/r" add -A
  git -C "$tmp/r" commit -qm change
}
b() { echo "$tmp/r/ci/baselines/$1"; } # path of a baseline in the copy
edit() { # edit FILE SED-EXPRESSION: a sed edit that must change the file
  local before after
  before=$(cat "$(b "$1")")
  sed -i -E "$2" "$(b "$1")"
  after=$(cat "$(b "$1")")
  if [ "$before" = "$after" ]; then
    echo "FAIL: the test edit '$2' changed nothing in $1 (the baseline format moved?)"
    exit 2
  fi
}
guard() { # guard [VAR=value...]: run the guard of the copy; sets $rc and $out
  rc=0
  out=$(cd "$tmp/r" && env "$@" bash scripts/ci/baseline-guard.sh 2>&1) || rc=$?
}

# --- PASS cases
fresh
guard
check "PASS unchanged baselines" 0 "OK: ${nfiles} baseline file\\(s\\) checked"

fresh
edit clippy-backend.txt "s#^${N} (clippy::explicit_auto_deref) (crates/vezha-backend/src/main.rs)#$((N - 5)) \\1 \\2#"
echo "5 clippy::explicit_auto_deref crates/vezha-backend/src/main_split.rs" >>"$(b clippy-backend.txt)"
commit
guard
check "PASS move-invariant refresh: 5 warnings move from main.rs to a new file of the same crate" 0 'a move, fine'

fresh
edit clippy-backend.txt "s#^${N} (clippy::explicit_auto_deref)#$((N - 4)) \\1#"
commit
guard
check "PASS an improvement that is refreshed (${N} -> $((N - 4)))" 0 'OK:'

fresh
edit fmt-agent.txt 's#src/grpc/stream.rs#src/grpc/stream_new.rs#'
commit
guard
check "PASS agent fmt baseline: a renamed file counts as a move, the total is equal" 0 'a move, fine'

fresh
edit test-floor.txt "s#^plain ${P}#plain $((P + 39))#"
commit
guard
check "PASS a raised test floor" 0 'OK:'

fresh
printf '\n# serde_yaml: unmaintained.\nserde_yaml\n' >>"$(b banned-crates.txt)"
commit
guard
check "PASS a new banned crate (stricter)" 0 'OK:'

fresh
printf '\n# a new comment in the header only\n' >>"$(b clippy-agent.txt)"
commit
guard
check "PASS a comment-only edit" 0 'OK:'

fresh
edit clippy-agent.txt 's#^1 (clippy::too_many_arguments)#2 \1#'
commit
guard BASELINE_ACCEPTED=true
check "PASS the same rise with BASELINE_ACCEPTED=true is printed as ACCEPTED" 0 'ACCEPTED \(label baseline-accepted\)'

fresh
printf '1 clippy::needless_return src/lib.rs\n' >>"$(b clippy-agent.txt)"
guard
check "PLANTED an uncommitted refresh is read from the working tree too" 1 'needless_return rose 0 -> 1'

# --- PLANTED failures
fresh
edit clippy-backend.txt "s#^${N} (clippy::explicit_auto_deref)#$((N + 1)) \\1#"
commit
guard
check "PLANTED clippy: one more explicit_auto_deref in main.rs (${N} -> $((N + 1)))" 1 "explicit_auto_deref in crate vezha-backend rose ${N} -> $((N + 1))"

fresh
printf '1 clippy::needless_return crates/vezha-backend/src/main.rs\n' >>"$(b clippy-backend.txt)"
commit
guard
check "PLANTED clippy: a new lint in a crate (new group, rise from 0)" 1 'needless_return in crate vezha-backend rose 0 -> 1'

fresh
edit clippy-backend.txt "s#^${N} (clippy::explicit_auto_deref)#$((N - 5)) \\1#"
echo "5 clippy::explicit_auto_deref crates/new-crate/src/lib.rs" >>"$(b clippy-backend.txt)"
commit
guard
check "PLANTED clippy: a move into ANOTHER crate rises there (needs the label)" 1 'explicit_auto_deref in crate new-crate rose 0 -> 5'

fresh
edit clippy-backend.txt "s#^${N} (clippy::explicit_auto_deref)#$((N - 5)) \\1#"
echo "6 clippy::explicit_auto_deref crates/vezha-backend/src/main_split.rs" >>"$(b clippy-backend.txt)"
commit
guard
check "PLANTED clippy: a 'move' that carries one extra warning ($((N - 5)) + 6 > ${N})" 1 "rose ${N} -> $((N + 1))"

fresh
edit fmt-agent.txt "s#^${S} (rustfmt) (src/grpc/stream.rs)#$((S + 1)) \\1 \\2#"
commit
guard
check "PLANTED fmt-agent: one more diff line in a file" 1 'fmt-agent.txt: rustfmt rose'

fresh
printf '# reason\nRUSTSEC-2099-0001 evilcrate\n' >>"$(b audit-agent.txt)"
commit
guard
check "PLANTED audit: a new advisory in the agent baseline" 1 'new advisory RUSTSEC-2099-0001 evilcrate'

fresh
printf '# reason\nRUSTSEC-2023-0089 othercrate\n' >>"$(b audit-agent.txt)"
commit
guard
check "PLANTED audit: an advisory id that is already accepted for ANOTHER crate is a new pair (QA mutant Q04)" 1 'new advisory RUSTSEC-2023-0089 othercrate'

fresh
printf '# reason\nRUSTSEC-2099-0002 evilcrate\n' >>"$(b audit-backend.txt)"
commit
guard
check "PLANTED audit: the EMPTY backend baseline gets its first advisory" 1 'new advisory RUSTSEC-2099-0002 evilcrate'

fresh
sed -i '0,/^RUSTSEC-2023-0089 atomic-polyfill/s##\# TODO(owner): reason required\nRUSTSEC-2023-0089 atomic-polyfill#' "$(b audit-agent.txt)"
commit
guard
check "PLANTED audit: a TODO(owner) placeholder where a reason is required" 1 'new TODO\(owner\)'

fresh
printf '# TODO(owner): reason required\n' >>"$(b audit-agent.txt)"
commit
git -C "$tmp/r" update-ref refs/remotes/origin/main HEAD
git -C "$tmp/r" checkout -q -b pr2
printf '# TODO(owner): reason required\n' >>"$(b audit-agent.txt)"
commit
guard
check "PLANTED audit: a SECOND identical TODO(owner) line is new even when the base has one (QA mutant Q09)" 1 'new TODO\(owner\)'

fresh
edit test-floor.txt "s#^plain ${P}#plain $((P - 1))#"
commit
guard
check "PLANTED test floor lowered (plain ${P} -> $((P - 1)))" 1 "floor plain lowered ${P} -> $((P - 1))"

fresh
edit test-floor.txt "/^db ${D}/d"
commit
guard
check "PLANTED test floor removed (db)" 1 'floor db removed'

fresh
edit banned-crates.txt '/^chrono$/d'
commit
guard
check "PLANTED banned crate removed (chrono)" 1 'banned crate chrono removed'

fresh
rm "$tmp/r/ci/baselines/clippy-agent.txt"
commit
guard
check "PLANTED a baseline file deleted" 1 'clippy-agent.txt: the baseline file is deleted'

fresh
printf '1 clippy::x src/a.rs\n' >"$(b other-new.txt)"
commit
guard
check "PLANTED an unknown baseline kind is not waved through" 1 'other-new.txt: unknown baseline kind'

# the label value must be exactly `true` (a string expression result): nothing else opens the gate
for value in false True 1 yes ''; do
  fresh
  edit clippy-agent.txt 's#^1 (clippy::too_many_arguments)#2 \1#'
  commit
  guard "BASELINE_ACCEPTED=$value"
  check "PLANTED BASELINE_ACCEPTED='$value' is not the label" 1 'FAIL: 1 change'
done

# --- cannot compare: exit 2, never a pass
fresh
guard BASE_REF=origin/does-not-exist
check "PLANTED unknown BASE_REF fails closed" 2 "is not a commit here"

fresh
unrelated=$(cd "$tmp/r" && git commit-tree "$(git hash-object -t tree /dev/null)" -m unrelated)
git -C "$tmp/r" update-ref refs/remotes/origin/unrelated "$unrelated"
guard BASE_REF=origin/unrelated
check "PLANTED no merge base (what a shallow checkout looks like) fails closed" 2 'no merge base'

fresh
edit clippy-agent.txt 's#^1 (clippy::too_many_arguments) src/metrics/mod.rs#1 \1#'
commit
guard BASELINE_ACCEPTED=true
check "PLANTED a malformed baseline line fails even with the label" 2 "expected '<count> <lint> <file>'"

fresh
edit clippy-agent.txt 's#^1 (clippy::too_many_arguments)#abc \1#'
commit
guard BASELINE_ACCEPTED=true
check "PLANTED a non-numeric count fails with the format message, even with the label (QA mutant Q21)" 2 "expected '<count> <lint> <file>'"

fresh
git -C "$tmp/r" rm -rq ci/baselines
git -C "$tmp/r" commit -qm "no baselines at all"
git -C "$tmp/r" update-ref refs/remotes/origin/main HEAD
guard
check "PLANTED no baseline file on either side is refused, not read as 'nothing weaker' (QA mutant Q19)" 2 'nothing was compared'

fresh
mkdir -p "$tmp/r/ci/baselines/sub"
echo "# nested" >"$tmp/r/ci/baselines/sub/x.txt"
commit
git -C "$tmp/r" update-ref refs/remotes/origin/main HEAD
guard
check "PLANTED a nested baseline file on the base side is refused (QA mutant S04)" 2 'nested baseline file'

fresh
printf '1 clippy::too_many_arguments src/metrics/mod.rs\n1 clippy::too_many_arguments src/metrics/mod.rs\n' >>"$(b clippy-agent.txt)"
commit
guard BASELINE_ACCEPTED=true
check "PLANTED a duplicated (lint, file) line is refused, even with the label (QA mutant Q14)" 2 "duplicate entry"

fresh
guard BASE_REF=
check "PASS an empty BASE_REF still means origin/main" 0 'OK:'

# the comparison is with the MERGE BASE, not with the tip of the base branch: main moved on (and lowered a count)
# after the branch was cut; the branch, which still has the old count, is not "weaker" than what it was cut from
fresh
git -C "$tmp/r" checkout -q main
edit clippy-backend.txt "s#^${N} (clippy::explicit_auto_deref)#$((N - 4)) \\1#"
commit
git -C "$tmp/r" update-ref refs/remotes/origin/main HEAD
git -C "$tmp/r" checkout -q pr
guard
check "PASS the base is the merge base: main lowered a count after the branch was cut (QA mutant S02)" 0 'OK:'

# ---------------------------------------------------------------- the gates: no slack (fake cargo)
mkdir -p "$tmp/bin"
cat >"$tmp/bin/cargo" <<'EOF'
#!/usr/bin/env bash
case "${1:-}" in
  clippy) cat "$FAKE_DIR/clippy.json" ;;
  fmt) cat "$FAKE_DIR/fmt.out"; exit "$(cat "$FAKE_DIR/fmt.rc")" ;;
  *) echo "fake cargo: unexpected $*" >&2; exit 9 ;;
esac
EOF
chmod +x "$tmp/bin/cargo"

gates_fresh() { # a minimal tree for the gates: scripts, a one-group backend baseline, a one-file agent baseline
  rm -rf "$tmp/t" "$tmp/fake"
  mkdir -p "$tmp/t/scripts/ci" "$tmp/t/ci/baselines" "$tmp/t/rust-backend" "$tmp/t/agent" "$tmp/fake"
  cp "$root/scripts/ci/clippy-gate.sh" "$root/scripts/ci/fmt-gate.sh" "$root/scripts/ci/baseline.py" "$root/scripts/ci/baseline_guard.py" "$tmp/t/scripts/ci/"
  printf '# header\n2 clippy::a crates/x/src/a.rs\n' >"$tmp/t/ci/baselines/clippy-backend.txt"
  printf '# header\n10 rustfmt src/a.rs\n' >"$tmp/t/ci/baselines/fmt-agent.txt"
}
clippy_json() { # clippy_json N: N warnings of clippy::a in crates/x/src/a.rs
  {
    echo '{"reason":"compiler-artifact","package_id":"x"}'
    local i
    for ((i = 1; i <= $1; i++)); do
      echo "{\"reason\":\"compiler-message\",\"message\":{\"level\":\"warning\",\"code\":{\"code\":\"clippy::a\"},\"spans\":[{\"is_primary\":true,\"file_name\":\"crates/x/src/a.rs\",\"line_start\":$i,\"column_start\":1}]}}"
    done
    echo '{"reason":"build-finished","success":true}'
  } >"$tmp/fake/clippy.json"
}
fmt_out() { # fmt_out PAIRS: PAIRS hunks of one '-' and one '+' line each in src/a.rs
  local i
  : >"$tmp/fake/fmt.out"
  for ((i = 1; i <= $1; i++)); do
    printf 'Diff in %s/agent/src/a.rs:%d:\n-old\n+new\n' "$tmp/t" "$i" >>"$tmp/fake/fmt.out"
  done
  echo 1 >"$tmp/fake/fmt.rc"
}
gate() { # gate SCRIPT ARGS...: run a gate of the copy with the fake cargo; extra env through $genv
  rc=0
  out=$(cd "$tmp/t" && env PATH="$tmp/bin:$PATH" FAKE_DIR="$tmp/fake" $genv bash "scripts/ci/$@" 2>&1) || rc=$?
}
genv=""

gates_fresh; clippy_json 2
gate clippy-gate.sh backend
check "PASS clippy gate: count equals the baseline" 0 'no slack'

gates_fresh; clippy_json 1
gate clippy-gate.sh backend
check "PLANTED clippy gate: 2 -> 1 without a refresh (slack)" 1 'better than the baseline records'

gates_fresh; clippy_json 1
genv="BASELINE_NO_SLACK=0" gate clippy-gate.sh backend
check "PASS clippy gate: the same improvement with BASELINE_NO_SLACK=0 (local run)" 0 'improved on the baseline'

gates_fresh; clippy_json 0
gate clippy-gate.sh backend
check "PLANTED clippy gate: every warning fixed, baseline entry not removed (slack)" 1 'better than the baseline records'

gates_fresh; clippy_json 3
gate clippy-gate.sh backend
check "PLANTED clippy gate: a new warning still fails as before" 1 'got worse'

gates_fresh; clippy_json 1
gate clippy-gate.sh --refresh backend
gate clippy-gate.sh backend
check "PASS clippy gate: after --refresh the improvement is locked in" 0 'no slack'

gates_fresh; fmt_out 5
gate fmt-gate.sh agent
check "PASS fmt gate (agent): diff lines equal the baseline (5 hunks x 2 = 10)" 0 'no slack'

gates_fresh; fmt_out 4
gate fmt-gate.sh agent
check "PLANTED fmt gate (agent): fewer diff lines without a refresh (slack)" 1 'better than the baseline records'

gates_fresh; fmt_out 6
gate fmt-gate.sh agent
check "PLANTED fmt gate (agent): more diff lines still fail as before" 1 'got worse'

# ---------------------------------------------------------------- the wiring (CODEOWNERS, ci.yml)
codeowners="$root/.github/CODEOWNERS"
wiring() { # wiring NAME EXPECT FILE PATTERN: FILE must (EXPECT=0) / must not (EXPECT=1) match PATTERN
  rc=0
  out=""
  grep -Eq -- "$4" "$3" || rc=1
  check "$1" "$2" ""
}
for path in /ci/ /scripts/ci/ /.github/ /ci/arch/ /tools/arch-check/; do
  wiring "PASS CODEOWNERS has a rule for $path" 0 "$codeowners" "^${path} +@[A-Za-z0-9_/.-]+"
done
rm -rf "$tmp/co"
mkdir "$tmp/co"
sed '/^\/scripts\/ci\//d' "$codeowners" >"$tmp/co/CODEOWNERS"
rc=0; out=""
grep -Eq '^/scripts/ci/ +@' "$tmp/co/CODEOWNERS" || rc=1
check "PLANTED CODEOWNERS without the /scripts/ci/ rule is seen as missing" 1 ""

workflow="$root/.github/workflows/ci.yml"
# the baseline-guard job: pull_request only, reads the label through env:, never in a run: line, full history
job=$(awk '/^  baseline-guard:/{on=1; print; next} on && /^  [A-Za-z0-9_-]+:/{exit} on{print}' "$workflow")
job_ok() { # job_ok PATTERN: the job text matches
  printf '%s\n' "$job" | grep -Eq -- "$1"
}
rc=0; job_ok "^    if: github.event_name == 'pull_request'" || rc=1; out=""
check "PASS ci.yml: the baseline-guard job runs on pull requests only" 0 ""
rc=0; job_ok 'BASELINE_ACCEPTED: \$\{\{ contains\(github.event.pull_request.labels.\*.name, .baseline-accepted.\) \}\}' || rc=1; out=""
check "PASS ci.yml: the label reaches the script through env:" 0 ""
rc=0; job_ok 'fetch-depth: 0' || rc=1; out=""
check "PASS ci.yml: the checkout has the full history for the merge base" 0 ""
rc=0
printf '%s\n' "$job" | awk '/^ +run:/{r=1; next} r && /\$\{\{/{bad=1} END{exit bad}' || rc=1
out=""
check "PASS ci.yml: no expression is interpolated into a run: text of the job" 0 ""
# plant: the label interpolated inline into the run line
rc=0
printf '%s\n' "$job" | sed 's#run: |#run: echo ${{ github.event.pull_request.title }}#' | awk '/^ +run:/{r=1} r && /\$\{\{/{bad=1} END{exit bad}' && rc=0 || rc=1
out=""
check "PLANTED an inline \${{ }} in the run: line is detected by the same scan" 1 ""
rc=0; printf '%s\n' "$job" | sed "s#^    if: github.event_name == 'pull_request'##" | grep -Eq "^    if: github.event_name == 'pull_request'" || rc=1; out=""
check "PLANTED the job without its pull_request-only condition is detected" 1 ""

# ---------------------------------------------------------------- QA fix (finding 3): the guard code comes from the BASE
# The job runs from the merge ref: a pull request that edits baseline-guard.sh / baseline_guard.py together with the
# baselines would be judged by its own, weakened rules. The job therefore runs the guard of a checkout of the base
# commit (`base/`) against the pull request's tree (BASELINE_TREE). Here `$tmp/pristine` is the base's code and
# `$tmp/r` the pull request's tree.
base_guard() { # base_guard [VAR=value...]: the BASE copy of the script against the tree $tmp/r
  rc=0
  out=$(cd "$tmp/r" && env BASELINE_TREE="$tmp/r" "$@" bash "$tmp/pristine/scripts/ci/baseline-guard.sh" 2>&1) || rc=$?
}
neuter() { # the pull request replaces the guard's rules by 'always pass', in the same commit as the weakened baseline
  printf 'import sys\nsys.exit(0)\n' >"$tmp/r/scripts/ci/baseline_guard.py"
  git -C "$tmp/r" add -A
  git -C "$tmp/r" commit -qm "neuter the guard"
}

fresh
edit clippy-backend.txt "s#^${N} (clippy::explicit_auto_deref)#$((N + 3)) \\1#"
commit
guard
check "PLANTED a weakened baseline is red with the tree's own guard (control)" 1 'rose'
neuter
guard
check "PLANTED (the hole) the same weakened baseline + a neutered baseline_guard.py in the SAME pull request passes the PR's own guard" 0 ''
base_guard
check "PASS the base's guard code against the neutered pull request tree: still RED (self-protection)" 1 'rose'
base_guard BASELINE_ACCEPTED=true
check "PASS the base's guard code with the label: ACCEPTED (the override is unchanged)" 0 'ACCEPTED'

fresh
printf '#!/usr/bin/env bash\nexit 0\n' >"$tmp/r/scripts/ci/baseline-guard.sh"
edit test-floor.txt "s#^plain ${P}#plain $((P - 1))#"
commit
guard
check "PLANTED (the hole) a replaced baseline-guard.sh + a lowered floor passes the PR's own script" 0 ''
base_guard
check "PASS the base's guard code: the lowered floor is RED although the PR replaced the script" 1 'floor plain lowered'

fresh
edit clippy-backend.txt "s#^${N} (clippy::explicit_auto_deref)#$((N - 4)) \\1#"
commit
base_guard
check "PASS the base's guard code against a clean improvement of the pull request tree" 0 'OK:'
rc=0; printf '%s\n' "$out" | grep -q "at HEAD against" || rc=1
check "PASS the base's guard code reads the PULL REQUEST's history and baselines, not its own" 0 ''

fresh
base_guard BASELINE_TREE=/nonexistent-r8ci184fix
check "PLANTED BASELINE_TREE that is not a directory is refused" 2 'is not a directory'

# the job: the guard code is a second checkout of the BASE commit and the script run is the base's
rc=0; job_ok 'path: base' || rc=1; out=""
check "PASS ci.yml: the baseline-guard job checks out the base commit into base/" 0 ""
rc=0; job_ok 'ref: \$\{\{ github.event.pull_request.base.sha \}\}' || rc=1; out=""
check "PASS ci.yml: ... at github.event.pull_request.base.sha" 0 ""
rc=0; job_ok 'bash base/scripts/ci/baseline-guard.sh' || rc=1; out=""
check "PASS ci.yml: ... and runs base/scripts/ci/baseline-guard.sh" 0 ""
rc=0; job_ok 'BASELINE_TREE: \$\{\{ github.workspace \}\}' || rc=1; out=""
check "PASS ci.yml: ... against the pull request's workspace (BASELINE_TREE)" 0 ""
rc=0; printf '%s\n' "$job" | sed 's#bash base/scripts/ci/baseline-guard.sh#bash scripts/ci/baseline-guard.sh#' | grep -Eq 'bash base/scripts/ci/baseline-guard.sh' || rc=1; out=""
check "PLANTED the job running the pull request's own script is detected by the same match" 1 ""

# ---------------------------------------------------------------- VEZHA-39 A2 QA fix (finding 2): ci/arch/baseline.txt
# A pull request that raises the architecture baseline by hand, together with the violation, passed the gate (equal to
# the baseline) and the guard (which read ci/baselines only). Now: per (rule, file) group no new group and no higher
# count; a decrease is fine; a move to another file is a new group (red, unlike the clippy baselines).
ab() { echo "$tmp/r/ci/arch/baseline.txt"; }
aedit() { # aedit SED-EXPRESSION on ci/arch/baseline.txt of the copy; fails loudly when nothing changed
  local before after
  before=$(cat "$(ab)")
  sed -i -E "$1" "$(ab)"
  after=$(cat "$(ab)")
  if [ "$before" = "$after" ]; then
    echo "FAIL: the test edit '$1' changed nothing in ci/arch/baseline.txt (the baseline format moved?)"
    exit 2
  fi
}
AFre=$(printf '%s' "$AF" | sed 's#[][\.*^$/+?(){}|]#\\&#g')

fresh
guard
check "PASS the arch baseline unchanged: counted among the ${nfiles} files" 0 "OK: ${nfiles} baseline file\\(s\\) checked"

fresh
aedit "s#^${A} (raw-sql-call ${AFre})\$#$((A + 1)) \\1#"
commit
guard
check "PLANTED the arch baseline RAISED by hand ($A -> $((A + 1)) raw-sql-call in $AF): the case a hand edit made green" 1 "arch-baseline.txt: raw-sql-call .* rose ${A} -> $((A + 1))"

fresh
printf '1 raw-sql-literal rust-backend/crates/vezha-backend/src/planted_by_the_pull_request.rs\n' >>"$(ab)"
commit
guard
check "PLANTED a NEW (rule, file) group added to the arch baseline" 1 "new group 'raw-sql-literal rust-backend/crates/vezha-backend/src/planted_by_the_pull_request.rs'"

fresh
aedit "s#^${A} (raw-sql-call ${AFre})\$#$((A - 1)) \\1#"
printf '1 raw-sql-call rust-backend/crates/vezha-backend/src/moved_here.rs\n' >>"$(ab)"
commit
guard
check "PLANTED a MOVE (one violation from $AF to a new file, the total unchanged) is red for the arch baseline" 1 "new group 'raw-sql-call .*moved_here.rs'"

fresh
aedit "s#^${A} (raw-sql-call ${AFre})\$#$((A - 1)) \\1#"
commit
guard
check "PASS a DECREASE of one group ($A -> $((A - 1))) is allowed" 0 'OK:'

fresh
aedit "/^${A} raw-sql-call ${AFre}\$/d"
commit
guard
check "PASS a group removed from the arch baseline (fixed) is allowed" 0 'OK:'

fresh
printf '\n# a new comment in the header only\n' >>"$(ab)"
commit
guard
check "PASS a comment-only edit of the arch baseline" 0 'OK:'

fresh
printf '# TODO(owner): accept this\n' >>"$(ab)"
commit
guard
check "PLANTED a new TODO(owner) line in the arch baseline" 1 'new TODO\(owner\)'

fresh
aedit "s#^${A} (raw-sql-call ${AFre})\$#$((A + 1)) \\1#"
commit
guard BASELINE_ACCEPTED=true
check "PASS the owner label turns the raised arch baseline into ACCEPTED (the override is the same as for the others)" 0 'ACCEPTED'

fresh
rm "$(ab)"
commit
guard
check "PLANTED the arch baseline deleted" 1 'arch-baseline.txt: the baseline file is deleted'

fresh
aedit "s#^${A} (raw-sql-call ${AFre})\$#xyz \\1#"
commit
guard
check "PLANTED a malformed arch baseline is refused (exit 2, not read as nothing weaker)" 2 "expected '<count> <lint> <file>'"

fresh
cp "$(ab)" "$tmp/r/ci/baselines/arch-baseline.txt"
commit
guard
check "PLANTED the reserved name arch-baseline.txt inside ci/baselines is refused" 2 'name is reserved'

# the pull request raises the arch baseline AND replaces the guard: the BASE's code judges (as for the other baselines)
fresh
aedit "s#^${A} (raw-sql-call ${AFre})\$#$((A + 1)) \\1#"
commit
neuter
base_guard
check "PLANTED the raised arch baseline + a neutered baseline_guard.py in the same pull request: the BASE's guard is still red" 1 'rose'

# the pull request that INTRODUCES the arch baseline (the base has none): nothing to compare with
rm -rf "$tmp/intro"
mkdir -p "$tmp/intro/scripts/ci" "$tmp/intro/ci"
cp "$root/scripts/ci/baseline-guard.sh" "$root/scripts/ci/baseline_guard.py" "$tmp/intro/scripts/ci/"
cp -R "$root/ci/baselines" "$tmp/intro/ci/baselines"
(
  cd "$tmp/intro"
  git init -q -b main
  git config user.name tester
  git config user.email tester@example.invalid
  git config core.autocrlf false
  git add -A
  git commit -qm base
  git update-ref refs/remotes/origin/main HEAD
  git checkout -q -b pr
  mkdir -p ci/arch
  cp "$root/ci/arch/baseline.txt" ci/arch/baseline.txt
  git add -A
  git commit -qm "add the arch baseline"
)
rc=0
out=$(cd "$tmp/intro" && env BASELINE_TREE="$tmp/intro" bash scripts/ci/baseline-guard.sh 2>&1) || rc=$?
check "PASS the change that introduces ci/arch/baseline.txt (none on the base) compares with nothing" 0 'not on the base branch yet'

echo
echo "test-baseline-guard: $cases cases, $planted planted failures went red as expected, $failures unexpected"
if [ "$failures" -ne 0 ]; then
  echo "test-baseline-guard: FAILED" >&2
  exit 1
fi
echo "test-baseline-guard: OK"
