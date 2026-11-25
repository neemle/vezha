#!/usr/bin/env bash
# Self-test of the path filter of the macOS / Windows agent builds and of the cargo-audit cache key
# (VEZHA-184, cost item and F7).
#
#   test-ci-paths.sh
#
# A. scripts/ci/changed-paths.sh: which changed files turn `agent=true`, an empty or unrelated diff
#    `agent=false`, and the FAIL-OPEN cases (no git, unknown base ref) that must answer `true`.
# B. .github/workflows/ci.yml, read as text (no YAML library): the job-level `if:` / `needs:` of
#    build-agent-macos and build-agent-windows are evaluated for every event the workflow has (a push
#    to main, a push to another branch, a pull request) against every possible output of job `changes`,
#    and compared with the rule BEFORE the filter (`github.event_name == 'pull_request'`): a push (to main
#    or not) runs exactly what it ran before (these builds never ran on a push), a pull request runs them
#    exactly when `changes` says agent=true, and nothing ever runs MORE than before.
# C. the cargo-audit cache key: the version sed of the audit job reads CARGO_AUDIT_VERSION= from
#    scripts/ci/audit-gate.sh, and the cache step keys on it.
#
# PLANTED cases mutate the expression, the needs list or the script and must go red. Everything lives in a
# mktemp directory; the tree is never touched. Needs bash, git, python3 (standard library), sed, awk.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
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

# ---------------------------------------------------------------- A. changed-paths.sh
mkdir -p "$tmp/t/scripts/ci"
cp "$root/scripts/ci/changed-paths.sh" "$tmp/t/scripts/ci/"
paths() { # paths FILES [VAR=value...]: run the script on a newline-separated list; stdout in $out
  local files=$1
  shift
  rc=0
  : >"$tmp/gh_output"
  out=$(cd "$tmp/t" && env CHANGED_FILES="$files" GITHUB_OUTPUT="$tmp/gh_output" "$@" bash scripts/ci/changed-paths.sh agent 2>&1) || rc=$?
}
nl=$'\n'
for f in agent/src/main.rs agent/Cargo.toml proto/vezha.proto ci/RUST_VERSION scripts/ci/rust-version.sh .github/workflows/ci.yml docker/Dockerfile.agent-linux docker/Dockerfile.agent-windows; do
  paths "$f"
  check "PASS $f turns the agent builds on" 0 'agent=true'
done
paths "frontend/src/app.ts${nl}rust-backend/crates/vezha-backend/src/main.rs${nl}README.md"
check "PASS frontend, backend and README only: agent=false" 0 'agent=false'
paths "frontend/src/app.ts${nl}agent/src/lib.rs"
check "PASS one agent file among others: agent=true" 0 'agent=true'
paths ""
check "PASS an empty diff: agent=false" 0 'agent=false'
paths "docker/Dockerfile.agent-linux${nl}"
check "PASS a trailing blank line does not matter" 0 'agent=true'
paths "agent/src/main.rs"
rc=0; grep -qx 'agent=true' "$tmp/gh_output" || rc=1; out=$(cat "$tmp/gh_output")
check "PASS the answer is appended to GITHUB_OUTPUT" 0 ''
paths "rust-backend/Cargo.lock${nl}scripts/ci/audit-gate.sh${nl}agent-notes.md${nl}docker/keycloak/Dockerfile"
check "PASS near-misses (backend lock, other ci scripts, a root file and a Dockerfile that only look like agent paths) do not match" 0 'agent=false'

# planted: a wrong answer must be noticed by the same checks
paths "frontend/src/app.ts"
rc=0; printf '%s\n' "$out" | grep -q 'agent=true' || rc=1
check "PLANTED a frontend-only change must NOT be read as agent=true (the check goes red when it is)" 1 ''
paths "agent/src/main.rs"
rc=0; printf '%s\n' "$out" | grep -q 'agent=false' || rc=1
check "PLANTED an agent change must NOT be read as agent=false (the check goes red when it is)" 1 ''

# fail open
rm -rf "$tmp/nogit"
mkdir -p "$tmp/nogit/scripts/ci"
cp "$root/scripts/ci/changed-paths.sh" "$tmp/nogit/scripts/ci/"
rc=0
out=$(cd "$tmp/nogit" && env GITHUB_OUTPUT="$tmp/gh_output" GIT_CEILING_DIRECTORIES="$tmp" bash scripts/ci/changed-paths.sh agent 2>&1) || rc=$?
check "PASS FAIL-OPEN: no git work tree -> agent=true" 0 'failing open'
rc=0; printf '%s\n' "$out" | grep -qx 'agent=true' || rc=1
check "PASS FAIL-OPEN: ... and the answer line is agent=true" 0 ''

rm -rf "$tmp/g"
mkdir -p "$tmp/g/scripts/ci" "$tmp/g/frontend"
cp "$root/scripts/ci/changed-paths.sh" "$tmp/g/scripts/ci/"
(
  cd "$tmp/g"
  git init -q -b main
  git config user.name tester
  git config user.email tester@example.invalid
  echo a >frontend/a.ts
  git add -A
  git commit -qm base
  git update-ref refs/remotes/origin/main HEAD
  git checkout -q -b pr
)
gitpaths() { # gitpaths [VAR=value...]: the real `git diff` path (no CHANGED_FILES)
  rc=0
  : >"$tmp/gh_output"
  out=$(cd "$tmp/g" && env GITHUB_OUTPUT="$tmp/gh_output" "$@" bash scripts/ci/changed-paths.sh agent 2>&1) || rc=$?
}
echo b >"$tmp/g/frontend/b.ts"
git -C "$tmp/g" add -A
git -C "$tmp/g" commit -qm frontend
gitpaths
check "PASS real git diff against origin/main: a frontend-only branch is agent=false" 0 'agent=false'
mkdir -p "$tmp/g/agent/src"
echo fn >"$tmp/g/agent/src/main.rs"
git -C "$tmp/g" add -A
git -C "$tmp/g" commit -qm agent
gitpaths
check "PASS real git diff against origin/main: after an agent/ commit it is agent=true" 0 'agent=true'
gitpaths BASE_REF=origin/does-not-exist
check "PASS FAIL-OPEN: an unknown BASE_REF -> agent=true" 0 'failing open'
unrelated=$(cd "$tmp/g" && git commit-tree "$(git hash-object -t tree /dev/null)" -m unrelated)
git -C "$tmp/g" update-ref refs/remotes/origin/unrelated "$unrelated"
gitpaths BASE_REF=origin/unrelated
check "PASS FAIL-OPEN: no merge base (a shallow checkout) -> agent=true" 0 'failing open'
rc=0
out=$(cd "$tmp/g" && bash scripts/ci/changed-paths.sh frontend 2>&1) || rc=$?
check "PLANTED an unknown filter name is a usage error" 2 'usage:'

# QA of VEZHA-184 (run8-ci184-qa): `git diff --name-only` prints only the NEW name of a renamed file, and quotes a
# non-ASCII name ("agent/\303\274.rs", leading quote): a branch that moves a file OUT of agent/, or touches only an
# agent file with a non-ASCII name, would have read as agent=false and skipped the macOS / Windows builds.
rm -rf "$tmp/g2"
mkdir -p "$tmp/g2/scripts/ci" "$tmp/g2/agent/src" "$tmp/g2/shared"
cp "$root/scripts/ci/changed-paths.sh" "$tmp/g2/scripts/ci/"
(
  cd "$tmp/g2"
  git init -q -b main
  git config user.name tester
  git config user.email tester@example.invalid
  printf 'fn main() {}\nline 2\nline 3\nline 4\nline 5\n' >agent/src/moved.rs
  printf 'x\n' >"agent/src/ünï.rs"
  git add -A
  git commit -qm base
  git update-ref refs/remotes/origin/main HEAD
  git checkout -q -b pr
  git mv agent/src/moved.rs shared/moved.rs
  git commit -qm "move a file out of agent/"
)
rc=0
: >"$tmp/gh_output"
out=$(cd "$tmp/g2" && env GITHUB_OUTPUT="$tmp/gh_output" bash scripts/ci/changed-paths.sh agent 2>&1) || rc=$?
check "PASS a file moved OUT of agent/ (a rename) still counts: agent=true" 0 'agent/src/moved.rs is watched'
git -C "$tmp/g2" checkout -q -b pr2 main
printf 'y\n' >"$tmp/g2/agent/src/ünï.rs"
git -C "$tmp/g2" add -A
git -C "$tmp/g2" commit -qm "touch an agent file with a non-ASCII name"
rc=0
: >"$tmp/gh_output"
out=$(cd "$tmp/g2" && env GITHUB_OUTPUT="$tmp/gh_output" bash scripts/ci/changed-paths.sh agent 2>&1) || rc=$?
check "PASS a non-ASCII agent file name is not shown quoted: agent=true" 0 'agent=true'

# ---------------------------------------------------------------- B. the if: / needs: of the agent builds
workflow="$root/.github/workflows/ci.yml"
job_field() { # job_field FILE JOB FIELD: the job-level one-line value of FIELD (if / needs), '' when absent
  awk -v job="$2" -v field="$3" '
    $0 ~ "^  " job ":[ \t]*$" { on = 1; next }
    on && /^  [A-Za-z0-9_-]+:/ { exit }
    on && $0 ~ "^    " field ":" { v = $0; sub("^    " field ":[ \t]*", "", v); sub(/[ \t]+$/, "", v); print v; exit }
  ' "$1"
}
cat >"$tmp/eval.py" <<'EOF'
import itertools, re, sys

def evaluate(expr, event, flag):
    """GitHub's `if:` for the two operators and two contexts the filter uses; anything else is an error."""
    if flag is None:  # job `changes` was skipped: its outputs are empty
        flag = ""
    text = expr.strip()
    if not re.fullmatch(r"[A-Za-z0-9_.'=! &|()-]*", text):
        raise SystemExit(f"unsupported character in: {expr}")
    text = text.replace("github.event_name", repr(event)).replace("needs.changes.outputs.agent", repr(flag))
    text = text.replace("&&", " and ").replace("||", " or ")
    try:
        return bool(eval(text, {"__builtins__": {}}))
    except (NameError, SyntaxError, TypeError):
        raise SystemExit(f"unsupported expression (only ==, !=, and/or over the event name and the changes output): {expr}")

def runs(expr, needs, event, flag):
    """Does the job run? `changes` runs only on pull requests; a skipped need skips the job (implicit success())."""
    changes_skipped = event != "pull_request"
    if "changes" in needs and changes_skipped:
        return False
    if expr == "":
        return True
    if "needs.changes" in expr and "changes" not in needs:
        raise SystemExit("the expression reads needs.changes but the job does not need it")
    return evaluate(expr, event, None if changes_skipped else flag)

expr, needs_text = sys.argv[1], sys.argv[2]
needs = re.findall(r"[A-Za-z0-9_-]+", needs_text)
bad = []
for event, flag in itertools.product(["push-main", "push-branch", "pull_request"], ["true", "false"]):
    # the real event name of both pushes is `push`; the branch is irrelevant to these jobs
    name = "pull_request" if event == "pull_request" else "push"
    before = name == "pull_request"           # the rule before VEZHA-184
    now = runs(expr, needs, name, flag)
    if now and not before:
        bad.append(f"{event}/agent={flag}: runs but did not before (more than before)")
    if name == "push" and now != before:
        bad.append(f"{event}: a push must behave as before (skipped), it does not")
    if name == "pull_request" and now != (flag == "true"):
        bad.append(f"pull_request/agent={flag}: runs={now}, expected {flag == 'true'}")
if bad:
    print("\n".join(bad))
    sys.exit(1)
print(f"ok: pushes skipped as before, pull requests follow `changes` ({expr})")
EOF
evaluate() { # evaluate EXPR NEEDS
  rc=0
  out=$(python3 -I "$tmp/eval.py" "$1" "$2" 2>&1) || rc=$?
}
for job in build-agent-macos build-agent-windows; do
  expr=$(job_field "$workflow" "$job" if)
  needs=$(job_field "$workflow" "$job" needs)
  rc=0; out="$job if: '$expr' needs: '$needs'"; [ -n "$expr" ] || rc=1
  check "PASS ci.yml: $job has a job-level if:" 0 ''
  evaluate "$expr" "$needs"
  check "PASS ci.yml: $job on push (main or branch) as before, on a pull request by agent=true/false" 0 'pushes skipped as before'
  rc=0; case "$needs" in *test-backend*changes* | *changes*test-backend*) ;; *) rc=1 ;; esac; out="needs: $needs"
  check "PASS ci.yml: $job needs test-backend and changes" 0 ''
done
changes_if=$(job_field "$workflow" changes if)
rc=0; [ "$changes_if" = "github.event_name == 'pull_request'" ] || rc=1; out="changes if: '$changes_if'"
check "PASS ci.yml: job changes runs on pull requests only (a push skips it, and with it the builds)" 0 ''

evaluate "github.event_name == 'pull_request' || needs.changes.outputs.agent == 'true'" "test-backend, changes"
check "PLANTED '||' instead of '&&': a pull request without agent changes would run the builds" 1 'agent=false: runs=True, expected False'
evaluate "" "[test-backend, changes]"
check "PLANTED the if: removed (the builds would run on every pull request, filter ignored)" 1 'pull_request/agent=false'
evaluate "github.event_name == 'pull_request' && needs.changes.outputs.agent == 'true'" "[test-backend]"
check "PLANTED the changes job dropped from needs: the expression reads an output it cannot have" 1 'does not need it'
evaluate "github.event_name != 'schedule' && needs.changes.outputs.agent == 'true'" "[test-backend]"
check "PLANTED an if: that lets a push through when the builds do not need changes" 1 'does not need it|more than before'
evaluate "github.event_name == 'pull_request' && needs.changes.outputs.agent == 'true' && contains(x)" "[test-backend, changes]"
check "PLANTED an unsupported function in the expression is refused, not guessed" 1 'unsupported'

# ---------------------------------------------------------------- B2. the aggregator `agent-builds-ok` (QA fix, finding 4)
# A skipped matrix job reports an unexpanded check name, so the build checks cannot be required; the job
# agent-builds-ok is. Its run: text is extracted from ci.yml and executed for EVERY event type x changes result x
# agent flag x test-backend result x build outcome, with the build results DERIVED from the real if: / needs: of the
# two build jobs (a skipped build is what the workflow would produce), and compared with the rule it must keep.
run_text() { # run_text FILE: the `run: |` block of the first step of job agent-builds-ok, dedented
  awk '
    /^  agent-builds-ok:[ \t]*$/ { on = 1; next }
    on && /^  [A-Za-z0-9_-]+:/ { exit }
    on && /^        run: \|[ \t]*$/ { inrun = 1; next }
    inrun { if ($0 ~ /^          / || $0 ~ /^[ \t]*$/) { sub(/^          /, ""); print } else { exit } }
  ' "$1"
}
cat >"$tmp/agg.py" <<'EOF'
import itertools, os, re, subprocess, sys

# the expression evaluator of eval.py, kept in one place by exec'ing its function definitions
src = open(sys.argv[1]).read().split("expr, needs_text = sys.argv[1], sys.argv[2]")[0]
exec(src)

script, mac_if, mac_needs, win_if, win_needs = sys.argv[2:7]

def build(expr, needs_text, event, tb, changes_result, flag, outcome):
    needs = re.findall(r"[A-Za-z0-9_-]+", needs_text)
    if "test-backend" in needs and tb != "success":
        return "skipped"
    if "changes" in needs and changes_result != "success":
        return "skipped"
    return outcome if runs(expr, needs, event, flag) else "skipped"

def run_script(env):
    full = dict(os.environ)
    full.update(env)
    p = subprocess.run(["bash", script], env=full, capture_output=True, text=True)
    return p.returncode

wrong = []
count = 0
for event in ["push", "pull_request"]:
    for tb in ["success", "failure"]:
        for flag in ["true", "false"]:
            for changes_result in (["success", "failure", "cancelled"] if event == "pull_request" else ["skipped"]):
                for mac_out, win_out in itertools.product(["success", "failure", "cancelled"], repeat=2):
                    mac = build(mac_if, mac_needs, event, tb, changes_result, flag, mac_out)
                    win = build(win_if, win_needs, event, tb, changes_result, flag, win_out)
                    agent = "" if event != "pull_request" or changes_result != "success" else flag
                    # the rule: what must be true for the aggregate to be green
                    if event == "pull_request" and changes_result != "success":
                        want = False
                    elif event == "pull_request" and agent == "true":
                        want = mac == "success" and win == "success"
                    else:
                        want = mac in ("success", "skipped") and win in ("success", "skipped")
                    got = run_script({"EVENT_NAME": event, "CHANGES_RESULT": changes_result, "AGENT_CHANGED": agent,
                                      "MACOS_RESULT": mac, "WINDOWS_RESULT": win}) == 0
                    count += 1
                    if got != want:
                        wrong.append(f"{event} changes={changes_result} agent={agent!r} test-backend={tb} macOS={mac} windows={win}: aggregate {'green' if got else 'red'}, must be {'green' if want else 'red'}")
# robustness: EVERY raw combination of the five inputs, not only those the workflow can produce (a result the
# conditions never give today, such as a failed build when nothing changed, must still be red)
results = ["success", "failure", "cancelled", "skipped"]
for event in ["push", "pull_request"]:
    for changes_result in results:
        for agent in ["true", "false", "", "maybe", "TRUE"]:
            for mac, win in itertools.product(results, repeat=2):
                if event == "pull_request":
                    if changes_result != "success":
                        want = False
                    elif agent == "true":
                        want = mac == "success" and win == "success"
                    elif agent == "false":
                        want = mac in ("success", "skipped") and win in ("success", "skipped")
                    else:
                        want = False
                else:
                    want = changes_result == "skipped" and mac in ("success", "skipped") and win in ("success", "skipped")
                got = run_script({"EVENT_NAME": event, "CHANGES_RESULT": changes_result, "AGENT_CHANGED": agent,
                                  "MACOS_RESULT": mac, "WINDOWS_RESULT": win}) == 0
                count += 1
                if got != want:
                    wrong.append(f"raw {event} changes={changes_result} agent={agent!r} macOS={mac} windows={win}: aggregate {'green' if got else 'red'}, must be {'green' if want else 'red'}")
unique = sorted(set(wrong))
if unique:
    print(f"{len(unique)} wrong verdict(s) of {count}:")
    print("\n".join(unique[:40]))
    sys.exit(1)
print(f"ok: {count} combinations of event, changes result, agent flag, test-backend and build outcomes: the aggregate is green exactly when it must be")
EOF
agg_run() { # agg_run SCRIPT-FILE: all combinations against the real build if:/needs:
  rc=0
  out=$(python3 -I "$tmp/agg.py" "$tmp/eval.py" "$1" "$(job_field "$workflow" build-agent-macos if)" "$(job_field "$workflow" build-agent-macos needs)" \
    "$(job_field "$workflow" build-agent-windows if)" "$(job_field "$workflow" build-agent-windows needs)" 2>&1) || rc=$?
}
run_text "$workflow" >"$tmp/agg-run.sh"
rc=0; [ "$(wc -l <"$tmp/agg-run.sh")" -ge 15 ] || rc=1; out="extracted $(wc -l <"$tmp/agg-run.sh") lines of the aggregator's run: block"
check "PASS ci.yml: job agent-builds-ok has a run: block to test" 0 ''
agg_run "$tmp/agg-run.sh"
check "PASS agent-builds-ok: green exactly when the builds ran green or were skipped for a reason (push, pull request, every outcome)" 0 'the aggregate is green exactly when it must be'
agg_if=$(job_field "$workflow" agent-builds-ok if)
rc=0; [ "$agg_if" = '${{ always() }}' ] || rc=1; out="agent-builds-ok if: '$agg_if'"
check "PASS ci.yml: agent-builds-ok runs always() (a skipped or failed need must not skip the aggregate)" 0 ''
agg_needs=$(job_field "$workflow" agent-builds-ok needs)
rc=0; for n in changes build-agent-macos build-agent-windows; do case "$agg_needs" in *"$n"*) ;; *) rc=1 ;; esac; done; out="agent-builds-ok needs: $agg_needs"
check "PASS ci.yml: agent-builds-ok needs changes and both agent builds" 0 ''
rc=0
for line in 'EVENT_NAME: ${{ github.event_name }}' 'CHANGES_RESULT: ${{ needs.changes.result }}' 'AGENT_CHANGED: ${{ needs.changes.outputs.agent }}' \
  'MACOS_RESULT: ${{ needs.build-agent-macos.result }}' 'WINDOWS_RESULT: ${{ needs.build-agent-windows.result }}'; do
  grep -Fxq "      $line" "$workflow" || { rc=1; echo "missing env wiring: $line"; }
done
out="env wiring of agent-builds-ok"
check "PASS ci.yml: the five env: values of agent-builds-ok read the right needs.<job>.result / output" 0 ''
rc=0; sed -n '/^  agent-builds-ok:/,/^  [a-z-]*:$/p' "$workflow" | grep -q 'continue-on-error' && rc=1; out="no continue-on-error in agent-builds-ok"
check "PASS ci.yml: agent-builds-ok has no continue-on-error" 0 ''

# planted: each mutation of the aggregator (or of the builds' conditions) must be noticed by the same matrix
sed '/agent files changed and the macOS builds are/d' "$tmp/agg-run.sh" >"$tmp/agg-m1.sh"
agg_run "$tmp/agg-m1.sh"
check "PLANTED agent changed but the macOS result is no longer checked: a failed macOS build passes" 1 'macOS=failure.*aggregate green, must be red'
sed 's/\[ "\${CHANGES_RESULT}" = success \] || fail .*$/true/' "$tmp/agg-run.sh" >"$tmp/agg-m2.sh"
agg_run "$tmp/agg-m2.sh"
check "PLANTED the changes result no longer checked: a failed path filter passes" 1 'changes=failure.*aggregate green, must be red'
printf 'exit 0\n' >"$tmp/agg-m3.sh"
agg_run "$tmp/agg-m3.sh"
check "PLANTED an aggregate that always succeeds" 1 'aggregate green, must be red'
printf 'exit 1\n' >"$tmp/agg-m4.sh"
agg_run "$tmp/agg-m4.sh"
check "PLANTED an aggregate that always fails: a skipped build (no agent change) would block every pull request" 1 'aggregate red, must be green'
sed 's/success | skipped) ;; \*) fail "the Windows build is \${WINDOWS_RESULT}" ;; esac/*) ;; esac/' "$tmp/agg-run.sh" >"$tmp/agg-m5.sh"
cmp -s "$tmp/agg-run.sh" "$tmp/agg-m5.sh" && { echo "FAIL: planted edit m5 changed nothing"; exit 2; }
agg_run "$tmp/agg-m5.sh"
check "PLANTED the Windows result accepts anything when no agent file changed" 1 'windows=(failure|cancelled).*aggregate green, must be red'
sed 's/true)$/yes)/' "$tmp/agg-run.sh" >"$tmp/agg-m6.sh"
agg_run "$tmp/agg-m6.sh"
check "PLANTED the agent=true branch renamed: a changed agent with skipped builds passes through the fail-closed branch (red) so green cases go red" 1 'aggregate red, must be green'

# ---------------------------------------------------------------- C. the cargo-audit cache key
sed_cmd="sed -n 's/^CARGO_AUDIT_VERSION=//p' scripts/ci/audit-gate.sh"
version_of() { # version_of FILE: what the workflow step reads from FILE
  sed -n 's/^CARGO_AUDIT_VERSION=//p' "$1"
}
rc=0; grep -Fq "$sed_cmd" "$workflow" || rc=1; out="the workflow must run: $sed_cmd"
check "PASS ci.yml reads the version with exactly the sed this test checks" 0 ''
v=$(version_of "$root/scripts/ci/audit-gate.sh")
rc=0; [[ $v =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || rc=1; out="read '$v'"
check "PASS audit-gate.sh pins CARGO_AUDIT_VERSION as MAJOR.MINOR.PATCH" 0 ''
rc=0; grep -Eq 'key: cargo-audit-.*steps\.audit-version\.outputs\.version' "$workflow" || rc=1; out=""
check "PASS ci.yml: the cache key holds the pinned version" 0 ''
rc=0; grep -Eq '^ +path: ~/\.cargo/bin/cargo-audit$' "$workflow" || rc=1; out=""
check "PASS ci.yml: the cached path is the cargo-audit binary only" 0 ''
sed 's/^CARGO_AUDIT_VERSION=/CARGO_AUDIT_VER=/' "$root/scripts/ci/audit-gate.sh" >"$tmp/audit-renamed.sh"
v=$(version_of "$tmp/audit-renamed.sh")
rc=0; [[ $v =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || rc=1; out="read '$v'"
check "PLANTED the variable renamed in audit-gate.sh: the key would be empty, the step must see it" 1 ''
sed 's/^CARGO_AUDIT_VERSION=\(.*\)$/CARGO_AUDIT_VERSION="\1"/' "$root/scripts/ci/audit-gate.sh" >"$tmp/audit-quoted.sh"
v=$(version_of "$tmp/audit-quoted.sh")
rc=0; [[ $v =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || rc=1; out="read '$v'"
check "PLANTED the version quoted in audit-gate.sh: the key would carry the quotes, the format check goes red" 1 ''
sed 's/^\( *key: cargo-audit-\).*$/\1fixed/' "$workflow" >"$tmp/ci-fixedkey.yml"
rc=0; grep -Eq 'key: cargo-audit-.*steps\.audit-version\.outputs\.version' "$tmp/ci-fixedkey.yml" || rc=1; out=""
check "PLANTED a fixed cache key (a version bump would keep restoring the old binary)" 1 ''

echo
echo "test-ci-paths: $cases cases, $planted planted failures went red as expected, $failures unexpected"
if [ "$failures" -ne 0 ]; then
  echo "test-ci-paths: FAILED" >&2
  exit 1
fi
echo "test-ci-paths: OK"
