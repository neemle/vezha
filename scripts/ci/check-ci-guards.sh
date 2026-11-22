#!/usr/bin/env bash
# Meta-check: the CI guards cannot be removed silently (VEZHA-243).
#
#   check-ci-guards.sh
#
# check-toolchain-pin.sh (the pin guard) and test-toolchain-pin.sh (its self-test) only protect
# anything while something runs them. Deleting their steps from ci.yml is invisible to actionlint
# and to every other check, and a drifted Dockerfile then passes CI. This script is that something:
# setup-rust.sh runs it (and the pin guard) at its start, so EVERY job that installs the toolchain
# (test-backend, lint-rust, test-agent, audit-rust) fails when one of the following is missing:
#
#   1. .github/workflows/ci.yml, job lint-rust: a step `run: bash scripts/ci/<name>` (one line, no
#      trailing `|| true` or comment, no continuation line) for each of check-toolchain-pin.sh,
#      test-toolchain-pin.sh and check-ci-guards.sh, and in each of test-backend, lint-rust,
#      test-agent and audit-rust a step `run: bash scripts/ci/setup-rust.sh` (the step that runs the
#      guards). Such a step may carry only the keys name, id and timeout-minutes: any other key
#      (if, continue-on-error, shell, working-directory, env, with, a duplicate run, whatever the
#      spelling or quoting) makes it count as missing, because it could be skipped, made non-fatal or
#      run something else. The job may have no job-level if / continue-on-error / needs /
#      strategy / container / defaults, nor may the workflow have top-level defaults, and the job
#      key may appear once;
#   2. scripts/ci/setup-rust.sh: before the first command that does anything else, `set -euo
#      pipefail`, then the exact lines `bash "$root/scripts/ci/check-toolchain-pin.sh"` and
#      `bash "$root/scripts/ci/check-ci-guards.sh"`, and nothing but the bash check, `set -euo
#      pipefail` and `root=...` ahead of them: the calls cannot sit in an `if false`, a function, a
#      heredoc, behind an `exit`, after a `set +e` or after a shadowing `bash()`;
#   3. the clippy canaries: rust-backend/clippy.toml sets `large-error-threshold = N` (one line) and
#      crates/vezha-backend/tests/clippy_threshold_canary.rs holds `#[expect(clippy::result_large_err)]`
#      directly above `pub fn canary() -> Result<(), [u8; N]>` with the SAME N, and no cfg/ignore
#      attribute that compiles the canary out. A raised threshold (or a deleted canary) would silence
#      the lint for larger errors and the baseline gate, which only fails on NEW warnings, would not
#      notice. A deliberate move changes both files. The same holds for the host agent
#      (agent/clippy.toml + agent/tests/clippy_threshold_canary.rs, VEZHA-246) once one of the two
#      exists; both are required (require_agent_canary=1 below, set when VEZHA-246 was merged), so
#      the absence of either is an error.
#
# What it cannot do (review, CODEOWNERS and the required status checks, see ci/README.md): stop one
# commit that removes a guard and this script's own checks together; notice a step that runs a
# guard script whose content was emptied (test-toolchain-pin.sh then fails, unless it was emptied
# too); notice an `env:` PATH trick on a job that is not one of the guard steps; read YAML that is
# not plain block style (a flow-style step `- {run: ...}` or an anchor/alias counts as missing, which
# fails closed).
#
# The self-test (test-toolchain-pin.sh) plants each of these deletions in a copy of the tree.
# Fails closed: a missing file is an error. Exit 0 and a summary line otherwise. Needs bash, grep,
# sed and awk only; plain bash 3.2 compatible (the macOS runners), POSIX awk (mawk, gawk, BSD).
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"

# VEZHA-246 added agent/clippy.toml and the agent canary, so both are required (1). The switch
# stays so that the self-test can show both states; 0 would make a tree without both pass (while
# one of the two exists, both must, and agree).
require_agent_canary=1

status=0
report() {
  echo "check-ci-guards: $*" >&2
  status=1
}

workflow=.github/workflows/ci.yml
guard_job=lint-rust
setup=scripts/ci/setup-rust.sh

# the awk program: does JOB of the workflow have exactly-one-line, unconditional step `run: bash
# scripts/ci/SCRIPT` (a step with no key besides name/id/timeout-minutes)? exit 0 yes, 1 no (with a
# reason on stdout). Block-style YAML with any indentation width; CRLF tolerated.
# shellcheck disable=SC2016
step_awk='
function ind(s,   t) { t = s; sub(/[^ ].*$/, "", t); return length(t) }
function keyof(s,   k) {
  k = s; sub(/^ +(- +)?/, "", k)
  if (k !~ ("^(\"[^\"]*\"|" SQ "[^" SQ "]*" SQ "|[A-Za-z0-9_.-]+)[ \t]*:([ \t]|$)")) return ""
  sub(/[ \t]*:([ \t].*)?$/, "", k)
  gsub("^[\"" SQ "]|[\"" SQ "]$", "", k)
  return k
}
function flush() {
  if (instep && hasrun) { if (bad || nrun != 1 || cont) badstep = 1; else good = 1 }
  instep = 0; hasrun = 0; bad = 0; nrun = 0; cont = 0; lastrun = 0
}
BEGIN {
  SQ = "\047"
  allowed["name"] = 1; allowed["id"] = 1; allowed["timeout-minutes"] = 1
  badjob["if"] = 1; badjob["continue-on-error"] = 1; badjob["needs"] = 1
  badjob["strategy"] = 1; badjob["container"] = 1; badjob["defaults"] = 1
  jobind = -1; jkind = -1; stepind = -1; keyind = -1
}
{
  sub(/\r$/, "")
  # a tab in the indentation counts as one column (a tab-indented workflow is rejected by GitHub)
  if (match($0, /^[ \t]+/)) { lead = substr($0, 1, RLENGTH); gsub(/\t/, " ", lead); $0 = lead substr($0, RLENGTH + 1) }
}
/^[[:space:]]*(#.*)?$/ { next }
{
  i = ind($0)
  if (i == 0) {
    flush(); isjob = 0; insteps = 0
    injobs = ($0 ~ /^jobs:[ \t]*$/)
    if ($0 ~ /^defaults[ \t]*:/) wfbad = 1
    next
  }
  if (!injobs) next
  if (jobind < 0) jobind = i
  if (i == jobind) {
    flush(); insteps = 0; stepind = -1; jkind = -1
    isjob = (keyof($0) == job)
    if (isjob) jobseen++
    next
  }
  if (!isjob) next
  if (jkind < 0) jkind = i
  dash = ($0 ~ /^ +-([ \t]|$)/)
  if (i == jkind && !(insteps && dash)) {
    flush(); insteps = 0; stepind = -1
    k = keyof($0)
    if (k in badjob) jobbad = k
    if (k == "steps") insteps = 1
    next
  }
  if (!insteps) next
  if (stepind < 0) stepind = i
  if (i == stepind && dash) {
    flush(); instep = 1
    t = $0; sub(/^ +-[ ]*/, "", t); keyind = length($0) - length(t)
  } else if (!instep) {
    next
  } else if (i > keyind) {
    if (lastrun) cont = 1
    next
  } else if (i != keyind) {
    next
  }
  k = keyof($0)
  lastrun = 0
  if (k == "") { bad = 1; next }
  if (k == "run") {
    nrun++
    v = $0; sub(/^[^:]*:[ \t]*/, "", v); sub(/[ \t]+$/, "", v)
    if (v == "bash scripts/ci/" script) hasrun = 1
    lastrun = (v != "")
    next
  }
  if (!(k in allowed)) bad = 1
}
END {
  flush()
  if (wfbad) { print "the workflow has top-level defaults: (a default shell can turn every run: into a no-op)"; exit 1 }
  if (!jobseen) { print "job " job " not found"; exit 1 }
  if (jobseen > 1) { print "job " job " is defined more than once"; exit 1 }
  if (jobbad != "") { print "job " job " has a job-level " jobbad ":"; exit 1 }
  if (!good) {
    if (badstep) print "the step that runs " script " has a key besides name/id/timeout-minutes, a second run:, or a continuation line"
    else print "no step `run: bash scripts/ci/" script "` in job " job
    exit 1
  }
}'

step_ok() { # step_ok JOB SCRIPT: 0 when the step is there and unconditional; reason in $step_why
  step_why=$(awk -v job="$1" -v script="$2" "$step_awk" "$workflow") && return 0 || return 1
}

# 1. the guard steps of ci.yml
steps=0
setups=0
if [ ! -f "$workflow" ]; then
  report "$workflow is missing (nothing was checked)"
else
  for script in check-toolchain-pin.sh test-toolchain-pin.sh check-ci-guards.sh; do
    if step_ok "$guard_job" "$script"; then
      steps=$((steps + 1))
    else
      report "$workflow: $step_why (the guard cannot be dropped, skipped or made non-fatal; see ci/README.md)"
    fi
  done
  # every job that installs the toolchain runs setup-rust.sh, which runs the guards: that step is
  # part of the guarantee, so a job that stops calling it (a new or edited Rust job) is flagged too
  for job in test-backend lint-rust test-agent audit-rust; do
    if step_ok "$job" setup-rust.sh; then
      setups=$((setups + 1))
    else
      report "$workflow: $step_why [setup-rust.sh in job $job: that step runs the pin guard and this check]"
    fi
  done
fi

# 2. setup-rust.sh runs the guards first (every Rust job runs it) and stops on a failure
calls=0
if [ ! -f "$setup" ]; then
  report "$setup is missing (nothing was checked)"
else
  # shellcheck disable=SC2016 # the lines are compared literally: $root and $0 are not expanded here
  pin_call='bash "$root/scripts/ci/check-toolchain-pin.sh"'
  # shellcheck disable=SC2016
  meta_call='bash "$root/scripts/ci/check-ci-guards.sh"'
  stage=0
  sawset=0
  why=""
  cr=$(printf '\r')
  while IFS= read -r line || [ -n "$line" ]; do
    line=${line%"$cr"}
    # blank lines and comments (indented ones too)
    trimmed=${line#"${line%%[![:space:]]*}"}
    case "$trimmed" in
      ''|'#'*) continue ;;
    esac
    case "$stage" in
      0)
        # shellcheck disable=SC2016
        case "$line" in
          'set -euo pipefail') sawset=1 ;;
          '[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }') ;;
          'root=$(cd "$(dirname "$0")/../.." && pwd)') ;;
          "$pin_call")
            if [ "$sawset" -ne 1 ]; then why="'set -euo pipefail' must come before the guards"; break; fi
            stage=1; calls=1 ;;
          *) why="'$line' comes before the guards (only the bash check, set -euo pipefail and root=... may)"; break ;;
        esac
        ;;
      1)
        if [ "$line" = "$meta_call" ]; then stage=2; calls=2; else why="'$line' sits between the two guard calls"; fi
        break
        ;;
    esac
  done <"$setup"
  if [ "$stage" -ne 2 ] && [ -z "$why" ]; then why="the two guard calls are not there"; fi
  if [ -n "$why" ]; then
    # shellcheck disable=SC2016
    report "$setup: $why; it must start (after the bash check, set -euo pipefail and root=...) with: $pin_call, then $meta_call, one per line, so every Rust job stops failing on drift"
  fi
fi

# 3. the clippy canaries: each crate's threshold and its canary's array length agree
canaries=""
check_canary() { # check_canary LABEL TOML CANARY CARGO-TOML REQUIRED(0|1): sets $threshold on success
  local label=$1 toml=$2 canary=$3 cargo=$4 required=$5 after len
  threshold=""
  if [ ! -f "$toml" ] && [ ! -f "$canary" ] && [ "$required" -eq 0 ]; then
    return 0 # optional and absent (VEZHA-246 not merged yet)
  fi
  if [ ! -f "$toml" ]; then
    report "$toml is missing (the large-error-threshold that the $label canary pins is gone)"
  else
    threshold=$(tr -d '\r' <"$toml" | sed -n -E 's/^large-error-threshold[[:space:]]*=[[:space:]]*([0-9]+)[[:space:]]*(#.*)?$/\1/p')
    case "$threshold" in
      ''|*[!0-9]*) report "$toml: no single 'large-error-threshold = N' line (found '$threshold')"; threshold="" ;;
    esac
  fi
  if [ ! -f "$canary" ]; then
    report "$canary is missing (nothing pins the $label large-error-threshold any more)"
  else
    # CR-tolerant (a CRLF checkout on Windows): the files are read through tr; no grep -q on a pipe
    # (an early exit would make the pipeline fail under pipefail)
    after=$(tr -d '\r' <"$canary" | grep -A1 -xF '#[expect(clippy::result_large_err)]' || true)
    case "$after" in
      *'pub fn canary()'*) ;;
      *) report "$canary: '#[expect(clippy::result_large_err)]' is not directly above 'pub fn canary()'" ;;
    esac
    if tr -d '\r' <"$canary" | grep -E '^[[:space:]]*#!?\[[[:space:]]*(cfg|cfg_attr|ignore)([^A-Za-z0-9_]|$)' >/dev/null; then
      report "$canary: a cfg / cfg_attr / ignore attribute (the canary would be compiled out)"
    fi
    len=$(tr -d '\r' <"$canary" | sed -n -E 's/^pub fn canary\(\) -> Result<\(\), \[u8; ([0-9]+)\]> *\{$/\1/p')
    case "$len" in
      ''|*[!0-9]*) report "$canary: 'pub fn canary() -> Result<(), [u8; N]> {' not found" ;;
      *)
        if [ -n "$threshold" ] && [ "$len" != "$threshold" ]; then
          report "$canary: the canary error is $len bytes but $toml says large-error-threshold = $threshold (change both together)"
        fi
        ;;
    esac
  fi
  if grep -Eq '^[[:space:]]*autotests[[:space:]]*=[[:space:]]*false' "$cargo" 2>/dev/null; then
    report "$cargo sets autotests = false (the $label canary would no longer compile)"
  fi
  canaries="${canaries}${canaries:+, }$label ${threshold:-?}"
}
threshold=""
check_canary backend rust-backend/clippy.toml rust-backend/crates/vezha-backend/tests/clippy_threshold_canary.rs rust-backend/crates/vezha-backend/Cargo.toml 1
check_canary agent agent/clippy.toml agent/tests/clippy_threshold_canary.rs agent/Cargo.toml "$require_agent_canary"
[ -f agent/clippy.toml ] || [ -f agent/tests/clippy_threshold_canary.rs ] || canaries="${canaries}, agent not present"

if [ "$status" -ne 0 ]; then
  echo "check-ci-guards: FAILED" >&2
  exit 1
fi
echo "check-ci-guards: OK: $steps guard steps and $setups setup-rust.sh steps unconditional in $workflow; $setup runs $calls guards first; clippy canaries agree with large-error-threshold ($canaries)"
