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
#      test-agent, audit-rust and arch-gate a step `run: bash scripts/ci/setup-rust.sh` (the step
#      that runs the guards). The architecture gate (VEZHA-39 A2) is called the same way as the audit
#      gate below: arch-gate.sh and test-arch-gate.sh in job arch-gate, plain calls, no option; the job has no job-level
#      env:, the workflow no top-level env: naming ARCH_GATE_* / ARCH_CHECK_* / BASELINE_NO_SLACK and no trigger a
#      paths / paths-ignore filter, no branches / branches-ignore / types filter under pull_request and no push filter other than
#      `branches: ["**"]` (arch_env_awk below), and the job has exactly the bound step list checkout, setup-rust.sh, rust-cache,
#      test-arch-gate.sh, arch-gate.sh (arch_steps_awk below, VEZHA-39 A2 TL fix). Such a step may carry only the keys name, id and timeout-minutes: any other key
#      (if, continue-on-error, shell, working-directory, env, with, a duplicate run, whatever the
#      spelling or quoting) makes it count as missing, because it could be skipped, made non-fatal or
#      run something else. The job may have no job-level if / continue-on-error / needs /
#      strategy / container / defaults, nor may the workflow have top-level defaults, and the job
#      key may appear once;
#      VEZHA-59 M3: job export-standalone (the public export builds and tests standalone) is held the same way: a
#      setup-rust.sh step, the plain call `bash scripts/ci/export-standalone.sh`, no job-level env: and exactly the bound
#      step list checkout, setup-rust.sh, rust-cache, export-standalone.sh (the shared awk programs take the list as a parameter);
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
#      the absence of either is an error;
#   4. every `uses:` in .github/**/*.yml|*.yaml (workflows and composite actions) is pinned by
#      commit (VEZHA-245): `uses: owner/repo[/path]@<40 lowercase hex>`. A tag or a branch
#      (@v4, @master, @main) is mutable: whoever controls the upstream repo can move it, and every
#      run then executes the moved code with this repo's token. Exempt, because they carry no
#      mutable remote ref: local actions and reusable workflows of this repo under .github/
#      (`uses: ./.github/...`: they are scanned too, and reviewed in the same commit as the
#      workflow that calls them); a local path elsewhere or one with `..` fails, because its steps
#      would not be scanned (symlinked *.yml under .github are scanned, a dangling one fails). `docker://image` is NOT exempt:
#      a tag of an image is as mutable as a git tag, so it passes only with a digest
#      (`docker://image@sha256:<64 hex>`). Anything the scan cannot read (an empty or multi-line
#      value, a flow-style `{uses: ...}`, an expression, an alias, a ref-less name) fails closed. The
#      check lives in this script, so it is as hard to drop as the others (setup-rust.sh runs it in
#      every Rust job, lint-rust runs it as a step, both guarded above). It does not prove that the
#      SHA belongs to the tag in the trailing comment, nor that it is on the upstream's default
#      history: ci/README.md ("GitHub Actions pins") has the gh commands that do.
#
#   5. the frontend audit gate (VEZHA-23 QA-fix batch 2): ci.yml has exactly one `npm audit` step, a
#      one-line `run: [cd DIR && ]npm audit ...` with `--omit=dev` and `--audit-level=high`, nothing
#      after the command that could make it pass (`|| true`, `; true`, a pipe), and neither `if:` nor
#      `continue-on-error` on the step or its job. A weakened level, a dropped flag or a deleted step
#      was invisible to every other check.
#
# What it cannot do (review, CODEOWNERS and the required status checks, see ci/README.md): stop one
# commit that removes a guard and this script's own checks together; notice a step that runs a
# guard script whose content was emptied (test-toolchain-pin.sh then fails, unless it was emptied
# too); notice an `env:` PATH trick on a job that is not one of the guard steps; read YAML that is
# not plain block style (a flow-style step `- {run: ...}` or an anchor/alias counts as missing, which
# fails closed).
#
#   (7 to 9, in the body below: the runner and token of the two export-gating jobs, the pins of
#   export-standalone.sh, and, VEZHA-59 M5b, scripts/ci/check-conformance-changes.sh: a frame of proto/conformance that changed or
#   disappeared needs a new CONTRACT_VERSION and a row in proto/conformance/CHANGES.md; skipped where there is no base.)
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

# Item 14, first part (VEZHA-36 O1a QA): this script has no `exit` / `return` at column 0. It sits HERE, before every check, because a
# bare exit placed above any of the blocks below would skip them (and the second part of item 14, at the end, with them). The rest of
# item 14 is at the end of the script.
if grep -v '^[[:space:]]*#' "$root/scripts/ci/check-ci-guards.sh" | grep -Eq '^(exit|return)([[:space:]]|$)'; then
  # not `report`: a bare exit later in the file would also skip the final status check, so this one fails at once
  echo "check-ci-guards: this script has an exit or return at column 0 (item 14: it would skip the checks below it)" >&2
  echo "check-ci-guards: FAILED" >&2
  exit 1
fi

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

# VEZHA-184 (coordinator item): the audit gate and the waiver-scope checks are enforced only while the workflow
# CALLS them: scripts/ci/audit-gate.sh and check-waiver-scope.sh in job audit-rust, test-waiver-scope.sh in
# job lint-rust. call_ok JOB SCRIPT is true when some step of the job has a command line
# `bash scripts/ci/SCRIPT [plain words]` (a one-line `run:` or one line of a `run: |` block) and that step has
# no key besides name, id, timeout-minutes and run (so no continue-on-error, if, shell, env, working-directory),
# no other mention of the script (`|| true`, `; true`, `echo`, a comment-out in the same line) and no `set +e`,
# `exit 0` or `trap` line in the same run block; the job has no job-level continue-on-error or if. Block-style YAML
# only, like the checks above; anything else fails closed.
# shellcheck disable=SC2016
call_awk='
function ind(s,   t) { t = s; sub(/[^ ].*$/, "", t); return length(t) }
function keyof(s,   k) {
  k = s; sub(/^ +(- +)?/, "", k)
  if (k !~ ("^(\"[^\"]*\"|" SQ "[^" SQ "]*" SQ "|[A-Za-z0-9_.-]+)[ \t]*:([ \t]|$)")) return ""
  sub(/[ \t]*:([ \t].*)?$/, "", k)
  gsub("^[\"" SQ "]|[\"" SQ "]$", "", k)
  return k
}
function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
# WHITELIST (VEZHA-184 QA fix): every line of the run: text of the step that holds the call must be one of
#   set -e | set -eu | set -euo pipefail | set -o pipefail        (strict-mode lines)
#   bash scripts/ci/<name>.sh [plain words]                       (a plain call; words are [A-Za-z0-9_.]+, so no
#                                                                  --refresh or other option)
# Anything else (an `if false; then`, `if :`, a heredoc, `cat <<EOF`, `|| true` or `&&` on a line of its own, a
# trailing backslash, `exit` in any spelling, `trap`, `set +e`, a bare `:`) makes the step not count. Spaces are
# collapsed and quotes dropped first (exit  0, exit "0"). A folded `run: >` scalar joins its lines, so it never counts.
function norm(s) { gsub(/[ \t]+/, " ", s); sub(/^ /, "", s); sub(/ $/, "", s); return s }
function runline(v,   p, n, t) {
  v = trim(v)
  if (v == "") return
  n = norm(v)
  t = n; gsub(/["\047]/, "", t)
  if (t ~ /(^|[^A-Za-z0-9_])exit([^A-Za-z0-9_]|$)/ || t ~ /(^|[^A-Za-z0-9_])trap([^A-Za-z0-9_]|$)/ || t ~ /(^| )set \+/) { stepbad = 1; return }
  if (t ~ /\\$/ || t ~ /^(\|\||&&|\||;|&|\)|\})/) { stepbad = 1; return }
  if (n ~ /^set -(e|eu|euo pipefail|o pipefail)$/) return
  if (n ~ /^bash scripts\/ci\/[A-Za-z0-9_.-]+\.sh( [A-Za-z0-9_.]+)*$/) {
    p = "bash scripts/ci/" script
    if (args != "") { if (n == p " " args) hit++; return }
    if (n == p || substr(n, 1, length(p) + 1) == p " ") hit++
    return
  }
  stepbad = 1
}
# any invocation of the script anywhere in the job (bash/sh/source/exec/. SCRIPT, or SCRIPT at a command position):
# the step that holds the call must be the ONLY one, so a clean decoy step cannot stand next to a
# continue-on-error step that does the real run. Reading the file (sed, cat, grep) is not an invocation.
function mention(line,   esc, a, b) {
  esc = "scripts/ci/" script; gsub(/\./, "\\.", esc)
  # (batch integration 3) with ARGS the call is "bash scripts/ci/SCRIPT ARGS": the script is run once per case group, each group in a step of its
  # own, so only an invocation with the same word counts as a second call of the command of this step
  if (args != "") esc = esc "[ \t]+" args
  a = "(^|[^A-Za-z0-9_/.-])(bash|sh|source|exec|\\.)[ \t]+[^|;&#]*" esc "([^A-Za-z0-9_.-]|$)"
  b = "(^|[;&|(])[ \t]*(\\./)?" esc "([^A-Za-z0-9_.-]|$)"
  return (line ~ a || line ~ b)
}
function flush() {
  if (instep) { if (hit && !stepbad && !folded && nrun == 1) good = 1; else if (hit) badstep = 1 }
  instep = 0; hit = 0; stepbad = 0; inblock = 0; lastrun = 0; folded = 0; nrun = 0
}
BEGIN {
  SQ = "\047"
  allowed["name"] = 1; allowed["id"] = 1; allowed["timeout-minutes"] = 1; allowed["run"] = 1
  jobind = -1; jkind = -1; stepind = -1; keyind = -1
}
{
  sub(/\r$/, "")
  if (match($0, /^[ \t]+/)) { lead = substr($0, 1, RLENGTH); gsub(/\t/, " ", lead); $0 = lead substr($0, RLENGTH + 1) }
}
/^[[:space:]]*(#.*)?$/ { next }
{
  i = ind($0)
  if (i == 0) { flush(); isjob = 0; insteps = 0; injobs = ($0 ~ /^jobs:[ \t]*$/); next }
  if (!injobs) next
  if (jobind < 0) jobind = i
  if (i == jobind) {
    flush(); insteps = 0; stepind = -1; jkind = -1
    isjob = (keyof($0) == job)
    if (isjob) jobseen++
    next
  }
  if (!isjob) next
  if (mention($0)) inv++
  if (jkind < 0) jkind = i
  dash = ($0 ~ /^ +-([ \t]|$)/)
  if (i == jkind && !(insteps && dash)) {
    flush(); insteps = 0; stepind = -1
    k = keyof($0)
    if (k == "continue-on-error" || k == "if") jobbad = k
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
    if (inblock) runline($0); else if (lastrun) stepbad = 1
    next
  } else if (i != keyind) {
    next
  }
  k = keyof($0)
  inblock = 0; lastrun = 0
  if (k == "") { stepbad = 1; next }
  if (!(k in allowed)) stepbad = 1
  if (k == "run") {
    nrun++
    v = $0; sub(/^[^:]*:[ \t]*/, "", v); v = trim(v)
    if (v ~ /^[|>][-+0-9]*$/) { inblock = 1; if (v ~ /^>/) folded = 1 }
    else { runline(v); lastrun = (v != "") }
  }
}
END {
  flush()
  if (!jobseen) { print "job " job " not found"; exit 1 }
  if (jobseen > 1) { print "job " job " is defined more than once"; exit 1 }
  if (jobbad != "") { print "job " job " has a job-level " jobbad ":"; exit 1 }
  if (!good) {
    if (badstep) print "the step that calls " script (args != "" ? " " args : "") " in job " job " has a key besides name/id/timeout-minutes/run (continue-on-error, if, shell, env ...), a second run:, a folded run: > scalar, another form of the call (|| true, a pipe, a comment, an option such as --refresh), a line that is not a plain bash scripts/ci/<name>.sh call (if, heredoc, exit, trap, set +e ...), or a continuation line"
    else print "no step of job " job " calls `bash scripts/ci/" script (args != "" ? " " args : "") "`"
    exit 1
  }
  if (inv != 1) { print "job " job " invokes " script (args != "" ? " " args : "") " " inv " times (it must be exactly once, in the step that is checked: a clean decoy next to the real run would hide a continue-on-error step)"; exit 1 }
}'

call_ok() { # call_ok JOB SCRIPT [ARGS]: 0 when the workflow calls the script (with exactly the one word ARGS, when given) from the job, unconditionally and fatally
  call_why=$(awk -v job="$1" -v script="$2" -v args="${3:-}" "$call_awk" "$workflow") && return 0 || return 1
}

# VEZHA-39 A2 QA fix (finding 1): nothing around the architecture gate may skip it or switch it off. The one-line
# steps of job arch-gate allow no env: key, but an `env:` of the JOB or of the WORKFLOW reaches the step all the same
# (ARCH_GATE_MODE=report makes arch-gate.sh exit 0 whatever it found, BASELINE_NO_SLACK=0 / ARCH_GATE_ROOT / ARCH_GATE_BIN
# point it elsewhere), and a `paths:` / `paths-ignore:` filter of the pull_request / push trigger skips the whole
# workflow for a change that touches only the filtered files (a baseline edit under ci/**). arch_env_awk fails when:
#   * the job JOB has any job-level `env:` (the gate needs none; arch-gate.sh refuses report mode in GitHub Actions
#     as well, this is the earlier and louder net),
#   * the workflow has a top-level `env:` that names ARCH_GATE_*, ARCH_CHECK_* or BASELINE_NO_SLACK (a top-level env
#     for other things is fine),
#   * the `on:` block (any trigger) has a `paths` or `paths-ignore` key, in block or flow style,
#   * (VEZHA-39 A2 TL fix) `pull_request` has a `branches`, `branches-ignore` or `types` filter, `push` has a
#     `branches-ignore` or a `branches` other than exactly `["**"]` (the shape of ci.yml today, with `tags-ignore`, which
#     stays allowed), the `on:` block is flow-style (a `{..}` mapping or an inline value: not readable here, refused)
#     or has no `pull_request` trigger at all.
# Block-style YAML only, like the checks above (a flow-style `env: {..}` on one line is read as text).
# shellcheck disable=SC2016
arch_env_awk='
function ind(s,   t) { t = s; sub(/[^ ].*$/, "", t); return length(t) }
function keyof(s,   k) {
  k = s; sub(/^ +(- +)?/, "", k)
  if (k !~ ("^(\"[^\"]*\"|" SQ "[^" SQ "]*" SQ "|[A-Za-z0-9_.-]+)[ \t]*:([ \t]|$)")) return ""
  sub(/[ \t]*:([ \t].*)?$/, "", k)
  gsub("^[\"" SQ "]|[\"" SQ "]$", "", k)
  return k
}
BEGIN { SQ = "\047"; names = "ARCH_GATE|ARCH_CHECK|BASELINE_NO_SLACK"; jobind = -1; jkind = -1; section = ""; onind = -1
  allbranches = "^ +branches:[ \t]*\\[[ \t]*(\"\\*\\*\"|" SQ "\\*\\*" SQ ")[ \t]*\\][ \t]*(#.*)?$" }
{
  sub(/\r$/, "")
  if (match($0, /^[ \t]+/)) { lead = substr($0, 1, RLENGTH); gsub(/\t/, " ", lead); $0 = lead substr($0, RLENGTH + 1) }
}
/^[[:space:]]*(#.*)?$/ { next }
{
  i = ind($0)
  if (i == 0) {
    section = keyof($0); isjob = 0; injobs = ($0 ~ /^jobs:[ \t]*$/)
    if (section == "env" && $0 ~ names) wfenv = 1
    if (section == "on" && $0 ~ /paths/) trigger = "paths"
    if (section == "on") { v = $0; sub(/^[^:]*:[ \t]*/, "", v); if (v != "" && v !~ /^#/) flowon = 1 }
    next
  }
  if (section == "env") { if ($0 ~ names) wfenv = 1; next }
  if (section == "on") {
    k = keyof($0)
    if (k == "paths" || k == "paths-ignore") trigger = k
    if (onind < 0) onind = i
    if ($0 ~ /:[ \t]*\{/) flowon = 1
    if (i == onind) { trig = k; seen[k] = 1 }
    else if (i > onind) {
      # VEZHA-39 A2 TL fix (finding 3): a branches / branches-ignore / types filter of pull_request skips the whole
      # workflow for a pull request into a branch (or of an activity type) it does not name; branches-ignore of push too.
      # What ci.yml has today stays allowed, nothing else: push `branches: ["**"]` (every branch) and `tags-ignore`.
      if (trig == "pull_request" && (k == "branches" || k == "branches-ignore" || k == "types")) prfilter = k
      if (trig == "push" && k == "branches-ignore") pushfilter = k
      if (trig == "push" && k == "branches" && $0 !~ allbranches) pushfilter = "branches (only [\"**\"] is allowed)"
    }
    next
  }
  if (!injobs) next
  if (jobind < 0) jobind = i
  if (i == jobind) { isjob = (keyof($0) == job); if (isjob) jobseen++; jkind = -1; next }
  if (!isjob) next
  if (jkind < 0) jkind = i
  if (i == jkind && $0 !~ /^ +-([ \t]|$)/ && keyof($0) == "env") jobenv = 1
}
END {
  if (!jobseen) { print "job " job " not found"; exit 1 }
  if (jobenv) { print "job " job " has a job-level env: (the gate needs none, and ARCH_GATE_MODE=report / BASELINE_NO_SLACK=0 there would turn it into a no-op)"; exit 1 }
  if (wfenv) { print "the workflow has a top-level env: that names ARCH_GATE_*, ARCH_CHECK_* or BASELINE_NO_SLACK (it reaches the gate step and can switch the gate off)"; exit 1 }
  if (trigger != "") { print "the on: block has a " trigger " filter (a pull request that touches only the filtered files would skip the whole workflow, the architecture gate with it)"; exit 1 }
  if (prfilter != "") { print "the on: block has a " prfilter " filter under pull_request (a pull request into another branch, or of another activity type, would run no job at all, the architecture gate with it; ci.yml has `pull_request:` with no filter)"; exit 1 }
  if (pushfilter != "") { print "the on: block has a " pushfilter " filter under push (the allowed shape is `branches: [\"**\"]` and `tags-ignore`; anything that narrows it can skip the gate)"; exit 1 }
  if (flowon) { print "the on: block is flow-style (a `{..}` mapping or an inline value): this check reads block style only, so it cannot see the filters; write the triggers as a block"; exit 1 }
  if (!seen["pull_request"]) { print "the on: block has no pull_request trigger (no pull request would run any job, the architecture gate with it)"; exit 1 }
}'

arch_env_ok() { # arch_env_ok JOB: 0 when no env: / paths filter can skip or downgrade the job; reason in $arch_env_why
  arch_env_why=$(awk -v job="$1" "$arch_env_awk" "$workflow") && return 0 || return 1
}

# VEZHA-39 A2 TL fix (finding 3c): the step list of job arch-gate is BOUND. A step before the gate that writes
# $GITHUB_ENV / $GITHUB_PATH (ARCH_GATE_BIN=/bin/true, a PATH with a fake cargo) or edits scripts/ci/arch-gate.sh would
# make the one-line gate step a no-op while every other check stays green. The job may have exactly these steps, in this
# order, and nothing else (no step before, between or after; a `run:` is the one plain line, a `uses:` is the named action
# with at most a `with:` block):
#   1 uses actions/checkout            2 run bash scripts/ci/setup-rust.sh      3 uses Swatinem/rust-cache
#   4 run bash scripts/ci/test-arch-gate.sh                                      5 run bash scripts/ci/arch-gate.sh
# A step may carry only the keys name, id, timeout-minutes, run (run steps) or uses, with (uses steps): no if, env, shell,
# continue-on-error, working-directory. Block-style YAML only; anything the awk cannot read counts as a different step.
# shellcheck disable=SC2016
arch_steps_awk='
function ind(s,   t) { t = s; sub(/[^ ].*$/, "", t); return length(t) }
function keyof(s,   k) {
  k = s; sub(/^ +(- +)?/, "", k)
  if (k !~ ("^(\"[^\"]*\"|" SQ "[^" SQ "]*" SQ "|[A-Za-z0-9_.-]+)[ \t]*:([ \t]|$)")) return ""
  sub(/[ \t]*:([ \t].*)?$/, "", k)
  gsub("^[\"" SQ "]|[\"" SQ "]$", "", k)
  return k
}
function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
function flush(   sig) {
  if (!instep) return
  n++
  if (stepbad || (uses != "" && run != "") || (uses == "" && run == "") || block) sig = "a step with a key, a form or a multi-line run: this check cannot bind (" (uses != "" ? "uses " uses : "run " run) ")"
  else if (uses != "") { sig = uses; sub(/@.*$/, "", sig); sig = "uses " sig }
  else sig = "run " run
  step[n] = sig
  instep = 0; uses = ""; run = ""; block = 0; stepbad = 0
}
BEGIN {
  SQ = "\047"; jobind = -1; jkind = -1; stepind = -1; keyind = -1
  want[1] = "uses actions/checkout"; want[2] = "run bash scripts/ci/setup-rust.sh"; want[3] = "uses Swatinem/rust-cache"
  want[4] = "run bash scripts/ci/test-arch-gate.sh"; want[5] = "run bash scripts/ci/arch-gate.sh"; nwant = 5
  if (wants != "") { for (q in want) delete want[q]; nwant = split(wants, wl, "|"); for (q = 1; q <= nwant; q++) want[q] = wl[q] }
  ok["name"] = 1; ok["id"] = 1; ok["timeout-minutes"] = 1; ok["run"] = 1; ok["uses"] = 1; ok["with"] = 1
}
{
  sub(/\r$/, "")
  if (match($0, /^[ \t]+/)) { lead = substr($0, 1, RLENGTH); gsub(/\t/, " ", lead); $0 = lead substr($0, RLENGTH + 1) }
}
/^[[:space:]]*(#.*)?$/ { next }
{
  i = ind($0)
  if (i == 0) { flush(); isjob = 0; insteps = 0; injobs = ($0 ~ /^jobs:[ \t]*$/); next }
  if (!injobs) next
  if (jobind < 0) jobind = i
  if (i == jobind) { flush(); insteps = 0; stepind = -1; jkind = -1; isjob = (keyof($0) == job); if (isjob) jobseen++; next }
  if (!isjob) next
  if (jkind < 0) jkind = i
  dash = ($0 ~ /^ +-([ \t]|$)/)
  if (i == jkind && !(insteps && dash)) { flush(); insteps = 0; stepind = -1; if (keyof($0) == "steps") insteps = 1; next }
  if (!insteps) next
  if (stepind < 0) stepind = i
  if (i == stepind && dash) {
    flush(); instep = 1
    t = $0; sub(/^ +-[ ]*/, "", t); keyind = length($0) - length(t)
  } else if (!instep) {
    next
  } else if (i > keyind) {
    if (lastk == "run") block = 1
    next
  } else if (i != keyind) {
    next
  }
  k = keyof($0); lastk = k
  if (k == "" || !(k in ok)) { stepbad = 1; next }
  v = $0; sub(/^[^:]*:[ \t]*/, "", v); v = trim(v)
  if (k == "run") { if (run != "") stepbad = 1; run = norm(v); if (v ~ /^[|>][-+0-9]*$/) run = "|block"; if (v == "") stepbad = 1 }
  if (k == "uses") { if (uses != "") stepbad = 1; uses = v; if (v == "") stepbad = 1 }
}
function norm(s) { gsub(/[ \t]+/, " ", s); return s }
END {
  flush()
  if (!jobseen) { print "job " job " not found"; exit 1 }
  if (jobseen > 1) { print "job " job " is defined more than once"; exit 1 }
  bound = ""
  for (j = 1; j <= nwant; j++) bound = bound (j > 1 ? ", " : "") want[j]
  for (j = 1; j <= n || j <= nwant; j++) {
    if (step[j] != want[j]) {
      print "step " j " of job " job " is `" (j <= n ? step[j] : "(none)") "` but the bound step list expects `" (j <= nwant ? want[j] : "(nothing)") "` there (the list is: " bound "; any other step could write GITHUB_ENV / GITHUB_PATH or edit the scripts before the gate)"
      exit 1
    }
  }
}'

# arch_steps_ok JOB [WANTS]: 0 when the step list of the job is exactly the bound one; reason in $arch_steps_why.
# WANTS is the bound list as `sig|sig|...` (default: the list of job arch-gate); job export-standalone passes its own.
arch_steps_ok() {
  arch_steps_why=$(awk -v job="$1" -v wants="${2:-}" "$arch_steps_awk" "$workflow") && return 0 || return 1
}

# VEZHA-184 (QA fix): the three jobs that make the pull-request checks mean something stay in ci.yml and stay fatal:
# `baseline-guard` (baselines only get stricter), `changes` (the path filter) and `agent-builds-ok` (the ONE check to
# require for the macOS / Windows builds). job_ok JOB WANT_IF WANT_NEEDS MUSTS passes when the job exists exactly once,
# has no continue-on-error anywhere (job or step), has the job-level `if:` WANT_IF (compared without the ${{ }} wrapper
# and spaces; '' = not compared), has every word of WANT_NEEDS in its `needs:`, no step-level `if:`, no ${{ }} inside
# a run: text (a value reaches a script through env:, never by interpolation: a label or a branch name is attacker-
# chosen text), reads github.event.pull_request.labels only as the value of an env: entry, and contains every line of
# MUSTS (newline separated, comment lines do not count) as a substring. Block-style YAML only, like the checks above.
# shellcheck disable=SC2016
job_awk='
function ind(s,   t) { t = s; sub(/[^ ].*$/, "", t); return length(t) }
function keyof(s,   k) {
  k = s; sub(/^ +(- +)?/, "", k)
  if (k !~ ("^(\"[^\"]*\"|" SQ "[^" SQ "]*" SQ "|[A-Za-z0-9_.-]+)[ \t]*:([ \t]|$)")) return ""
  sub(/[ \t]*:([ \t].*)?$/, "", k)
  gsub("^[\"" SQ "]|[\"" SQ "]$", "", k)
  return k
}
function eff(s,   t) { t = s; if (t ~ /^ +-([ \t]|$)/) { sub(/^ +-[ ]*/, "", t); return length(s) - length(t) } return ind(s) }
function squash(s) { gsub(/\$\{\{|\}\}|[ \t]/, "", s); return s }
function valueof(s,   v) { v = s; sub(/^[^:]*:[ \t]*/, "", v); sub(/[ \t]+#.*$/, "", v); sub(/[ \t]+$/, "", v); return v }
BEGIN {
  SQ = "\047"
  jobind = -1; jkind = -1; inrun = 0
}
{
  sub(/\r$/, "")
  if (match($0, /^[ \t]+/)) { lead = substr($0, 1, RLENGTH); gsub(/\t/, " ", lead); $0 = lead substr($0, RLENGTH + 1) }
}
/^[[:space:]]*(#.*)?$/ { next }
{
  i = ind($0)
  if (i == 0) { isjob = 0; injobs = ($0 ~ /^jobs:[ \t]*$/); inrun = 0; next }
  if (!injobs) next
  if (jobind < 0) jobind = i
  if (i == jobind) {
    isjob = (keyof($0) == job)
    if (isjob) jobseen++
    inrun = 0
    for (x in stack) delete stack[x]
    next
  }
  if (!isjob) next
  if (inrun) {
    if (i > runind) { if (index($0, "${{") > 0) exprinrun = 1; text = text "\n" $0; next }
    inrun = 0
  }
  text = text "\n" $0
  e = eff($0)
  if (jkind < 0) jkind = e
  k = keyof($0)
  if (k == "") {
    if (index($0, "pull_request.labels") > 0) labelbad = 1
    if (inneeds && $0 ~ /^ +-[ \t]/) { t = $0; sub(/^ +-[ \t]+/, "", t); needsval = needsval " " t }
    next
  }
  for (x in stack) if (x + 0 >= e) delete stack[x]
  parent = ""; pi = -1
  for (x in stack) if (x + 0 < e && x + 0 > pi) { pi = x + 0; parent = stack[x] }
  stack[e] = k
  if (e == jkind) inneeds = 0
  if (k == "continue-on-error") coe = 1
  if (k == "if") { if (e == jkind) { jobif = valueof($0); hasif = 1 } else stepif = 1 }
  if (k == "needs" && e == jkind) { needsval = valueof($0); inneeds = 1 }
  if (k == "run") {
    v = valueof($0)
    if (v ~ /^[|>][-+0-9]*$/) { inrun = 1; runind = e }
    else if (index(v, "${{") > 0) exprinrun = 1
  }
  if (index($0, "pull_request.labels") > 0 && parent != "env") labelbad = 1
}
END {
  if (!jobseen) { print "job " job " not found"; exit 1 }
  if (jobseen > 1) { print "job " job " is defined more than once"; exit 1 }
  if (coe) { print "job " job " has a continue-on-error (on the job or on a step): it could never fail the workflow"; exit 1 }
  wif = ENVIRON["WANT_IF"]
  if (wif != "" && (!hasif || squash(jobif) != squash(wif))) { print "job " job " must have the job-level if: " wif " (it has: " (hasif ? jobif : "none") ")"; exit 1 }
  if (stepif) { print "a step of job " job " has an if: (every step of this job must run)"; exit 1 }
  if (exprinrun) { print "job " job " interpolates a ${{ }} expression into a run: text (pass it through env:)"; exit 1 }
  if (labelbad) { print "job " job " reads github.event.pull_request.labels outside an env: entry (a label name is attacker-chosen text)"; exit 1 }
  nw = split(ENVIRON["WANT_NEEDS"], want, " ")
  for (w = 1; w <= nw; w++) {
    if (want[w] == "") continue
    n = split(needsval, have, /[^A-Za-z0-9_-]+/); okneed = 0
    for (h = 1; h <= n; h++) if (have[h] == want[w]) okneed = 1
    if (!okneed) { print "job " job " does not need " want[w] " (needs: " needsval ")"; exit 1 }
  }
  nm = split(ENVIRON["MUSTS"], must, "\n")
  for (m = 1; m <= nm; m++) {
    if (must[m] == "") continue
    if (index(text, must[m]) == 0) { print "job " job " lost the line: " must[m]; exit 1 }
  }
}'

job_ok() { # job_ok JOB WANT_IF WANT_NEEDS MUSTS: 0 when the job passes every check above; reason in $job_why
  job_why=$(WANT_IF=$2 WANT_NEEDS=$3 MUSTS=$4 awk -v job="$1" "$job_awk" "$workflow") && return 0 || return 1
}

# 1. the guard steps of ci.yml
steps=0
setups=0
audit_calls=0
pr_jobs=0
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
  # the audit gate and the waiver-scope checks (VEZHA-224 / VEZHA-191, merged 7eb455dc) are only as good as the
  # step that calls them: job:script pairs (+ the architecture gate and its self-test, VEZHA-39 A2: arch-gate.sh is
  # called without an option, its default mode IS the ratchet, so the one-line call cannot be weakened by an env or flag)
  for pair in audit-rust:audit-gate.sh audit-rust:check-waiver-scope.sh lint-rust:test-waiver-scope.sh arch-gate:arch-gate.sh arch-gate:test-arch-gate.sh export-standalone:export-standalone.sh; do
    if call_ok "${pair%%:*}" "${pair#*:}"; then
      audit_calls=$((audit_calls + 1))
    else
      report "$workflow: $call_why [${pair#*:} in job ${pair%%:*}: it must be called there without continue-on-error, if, || true or set +e]"
    fi
  done
  # no env: of the job or the workflow and no paths filter of the triggers may switch the architecture gate off or skip it
  if ! arch_env_ok arch-gate; then
    report "$workflow: $arch_env_why [job arch-gate: see ci/README.md, Architecture gate]"
  fi
  # the step list of the job is exactly the bound one: nothing may run before the gate that edits its environment or scripts
  if ! arch_steps_ok arch-gate; then
    report "$workflow: $arch_steps_why [job arch-gate: see ci/README.md, Architecture gate]"
  fi
  # VEZHA-59 M3: the standalone-export job is held the same way: no env:, an exact step list (nothing may change what
  # the one-line step exports or builds), an unconditional fatal call (the pair above), and the setup-rust.sh step (below)
  if ! arch_env_ok export-standalone; then
    report "$workflow: $arch_env_why [job export-standalone: see ci/README.md, Standalone export]"
  fi
  if ! arch_steps_ok export-standalone "uses actions/checkout|run bash scripts/ci/setup-rust.sh|uses Swatinem/rust-cache|run bash scripts/ci/export-standalone.sh"; then
    report "$workflow: $arch_steps_why [job export-standalone: see ci/README.md, Standalone export]"
  fi
  # the pull-request jobs of VEZHA-184 (see job_awk): present, fatal, no expression interpolated into a run: text
  pr_if="github.event_name == 'pull_request'"
  # shellcheck disable=SC2016
  must_baseline='path: base
ref: ${{ github.event.pull_request.base.sha }}
bash base/scripts/ci/baseline-guard.sh
BASELINE_TREE: ${{ github.workspace }}
BASELINE_ACCEPTED: ${{ contains(github.event.pull_request.labels.*.name, '"'"'baseline-accepted'"'"') }}'
  # shellcheck disable=SC2016
  must_changes='run: bash scripts/ci/changed-paths.sh agent'
  # shellcheck disable=SC2016
  must_aggregate='CHANGES_RESULT: ${{ needs.changes.result }}
MACOS_RESULT: ${{ needs.build-agent-macos.result }}
WINDOWS_RESULT: ${{ needs.build-agent-windows.result }}'
  pr_job_ok() { # pr_job_ok JOB WANT_IF WANT_NEEDS MUSTS
    if job_ok "$1" "$2" "$3" "$4"; then
      pr_jobs=$((pr_jobs + 1))
    else
      report "$workflow: $job_why [job $1: it must stay, run fatally and read nothing attacker-chosen through run:; see ci/README.md]"
    fi
  }
  pr_job_ok baseline-guard "$pr_if" "" "$must_baseline"
  pr_job_ok changes "$pr_if" "" "$must_changes"
  # shellcheck disable=SC2016
  pr_job_ok agent-builds-ok '${{ always() }}' "changes build-agent-macos build-agent-windows" "$must_aggregate"
  # every job that installs the toolchain runs setup-rust.sh, which runs the guards: that step is
  # part of the guarantee, so a job that stops calling it (a new or edited Rust job) is flagged too
  for job in test-backend lint-rust test-agent audit-rust arch-gate export-standalone; do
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

# 4. every third-party `uses:` is pinned by a 40-hex commit SHA (VEZHA-245). Line-based scan of the
# block-style YAML under .github (plain POSIX awk; no `{40}` interval, mawk 1.3.3 lacks it): the
# `uses:` key at the start of a (list item) line is parsed, a `uses` key anywhere else on a line
# (flow mapping) is refused because it cannot be read reliably. Comment lines are skipped; text in a
# `run: |` script that looks like a `uses:` line is flagged too (fails closed, rename it).
# shellcheck disable=SC2016
pins_awk='
function fail(msg) { print FILENAME ":" FNR ": " msg; bad++ }
function nothex(s) { return (length(s) == 0 || s ~ /[^0-9a-f]/) }
BEGIN { SQ = "\047" }
{ sub(/\r$/, "") }
/^[ \t]*#/ { next }
{
  line = $0
  if (line ~ ("[{,][ \t]*[\"" SQ "]?uses[\"" SQ "]?[ \t]*:")) { fail("a flow-style uses: cannot be read (use block style): " line); next }
  if (line !~ ("^[ \t]*(-[ \t]+)*[\"" SQ "]?uses[\"" SQ "]?[ \t]*:")) next
  v = line
  sub(/^[^:]*:[ \t]*/, "", v)
  sub(/^#.*$/, "", v); sub(/[ \t]+#.*$/, "", v); sub(/[ \t]+$/, "", v)
  if (v ~ /^".*"$/ || v ~ ("^" SQ ".*" SQ "$")) v = substr(v, 2, length(v) - 2)
  if (v == "") { fail("uses: has no value on its line (multi-line values cannot be read)"); next }
  if (substr(v, 1, 2) == "./") {
    # a local action is read from this checkout, but only the files under .github are scanned here: a
    # local path elsewhere (or one that climbs out with ..) would hide an unpinned composite step
    if (substr(v, 1, 10) != "./.github/" || v ~ /(^|\/)\.\.(\/|$)/) { fail("uses: " v " is a local action outside .github/ (its steps would not be scanned; move it under .github/actions)"); next }
    nlocal++; next
  }
  if (substr(v, 1, 9) == "docker://") {
    i = index(v, "@sha256:")
    if (i == 0 || length(substr(v, i + 8)) != 64 || nothex(substr(v, i + 8))) { fail("uses: " v " is a docker image without an @sha256:<64 hex> digest"); next }
    pinned++; next
  }
  n = index(v, "@")
  if (n == 0) { fail("uses: " v " has no @<commit sha>"); next }
  name = substr(v, 1, n - 1); ref = substr(v, n + 1)
  if (name ~ /(^|\/)\.\.(\/|$)/ || name !~ /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(\/[^@ \t]+)?$/) { fail("uses: " v " is not owner/repo[/path]@sha (or ./local, docker://image@sha256:...)"); next }
  if (length(ref) != 40 || nothex(ref)) { fail("uses: " name "@" ref " is not pinned by a 40-hex lowercase commit SHA (a tag or branch can be moved upstream; see ci/README.md, GitHub Actions pins)"); next }
  pinned++
}
END { print "COUNT " pinned + 0 " " nlocal + 0 " " bad + 0 }'

pins=0
locals=0
if [ ! -d .github/workflows ]; then
  report ".github/workflows is missing (the action pins were not checked)"
else
  # -type l too: a symlinked workflow or action.yml is read by the runner; a dangling one makes awk
  # fail, which is reported below (fails closed)
  yml_files=$(find .github \( -type f -o -type l \) \( -name '*.yml' -o -name '*.yaml' \) | sort)
  if [ -z "$yml_files" ]; then
    report ".github holds no *.yml / *.yaml (the action pins were not checked)"
  else
    pin_rc=0
    # shellcheck disable=SC2086 # the names come from find over .github: no spaces or globs
    pin_out=$(awk "$pins_awk" $yml_files) || pin_rc=$?
    if [ "$pin_rc" -ne 0 ]; then
      report "the action pin scan failed to run (awk exit $pin_rc)"
    else
      # awk prints each violation as it reads, and ONE summary line (COUNT pinned local violations) at the end
      pin_counts=$(printf '%s\n' "$pin_out" | sed -n 's/^COUNT //p')
      case "$pin_counts" in
        *[!0-9\ ]*|'') report "the action pin scan printed no summary (awk too old?): $pin_out" ;;
        *)
          # shellcheck disable=SC2086
          set -- $pin_counts
          pins=$1; locals=$2
          printf '%s\n' "$pin_out" | sed -n '/^COUNT /!p' | while IFS= read -r v; do echo "check-ci-guards: $v" >&2; done
          if [ "$3" -ne 0 ]; then
            report "$3 uses: line(s) not pinned by a 40-hex commit SHA (listed above; pin them, see ci/README.md, GitHub Actions pins)"
          elif [ "$pins" -eq 0 ]; then
            report "no pinned uses: found under .github (the scan would then check nothing; is the workflow format unreadable?)"
          fi
          ;;
      esac
    fi
  fi
fi

# 5. the frontend dependency audit gate (VEZHA-23 QA-fix batch 2): ci.yml has exactly one step that
# runs `npm audit`; it is a single-line `run:` of the form `[cd DIR && ]npm audit <flags>` (no shell
# operator after the command: `|| true`, `; true`, a pipe or `&` would make it unable to fail), the
# flags include `--omit=dev` (the production bundle) and `--audit-level=high` (never critical: a
# High advisory must fail, never absent: the default is noisy and easy to drop), and neither the step
# nor its job carries `if:` or `continue-on-error`. Deleting the step, weakening the level, dropping
# --omit=dev or making it non-fatal was invisible to every other check (the frontend spec
# ci-audit-gate.spec.ts guards the same facts from the test-frontend job).
# shellcheck disable=SC2016
audit_awk='
function ind(s,   t) { t = s; sub(/[^ ].*$/, "", t); return length(t) }
function keyof(s,   k) {
  k = s; sub(/^ +(- +)?/, "", k)
  if (k !~ /^[A-Za-z0-9_.-]+[ \t]*:([ \t]|$)/) return ""
  sub(/[ \t]*:([ \t].*)?$/, "", k)
  return k
}
function flush(   v, pre, rest, p) {
  if (instep && runv != "" && runv ~ /npm[ \t]+audit/) {
    n++
    v = runv
    p = match(v, /npm[ \t]+audit/)
    pre = substr(v, 1, p - 1); rest = substr(v, p + RLENGTH)
    if (pre != "" && pre !~ /^cd [A-Za-z0-9_.\/-]+[ \t]+&&[ \t]+$/) why = why "the step runs something before npm audit (" pre "); "
    if (rest !~ /^[-A-Za-z0-9=_. \t]*$/) why = why "a shell operator or quote follows npm audit, the step may not be able to fail; "
    if ((" " rest " ") !~ /[ \t]--omit=dev[ \t]/) why = why "no --omit=dev; "
    if ((" " rest " ") !~ /[ \t]--audit-level=high[ \t]/) why = why "no --audit-level=high; "
    if (haskey["continue-on-error"] || haskey["if"]) why = why "the step has if: or continue-on-error:; "
    if (jobbad[job] != "") why = why "its job has a job-level " jobbad[job] ":; "
  }
  instep = 0; runv = ""; delete haskey
}
{ sub(/\r$/, "") }
/^[ \t]*(#.*)?$/ { next }
{
  i = ind($0)
  if (i == 0) { flush(); injobs = ($0 ~ /^jobs:[ \t]*$/); jobind = -1; next }
  if (!injobs) next
  if (jobind < 0) jobind = i
  if (i == jobind) { flush(); insteps = 0; stepind = -1; jkind = -1; job = keyof($0); next }
  if (jkind < 0) jkind = i
  dash = ($0 ~ /^ +-([ \t]|$)/)
  if (i == jkind && !(insteps && dash)) {
    flush(); insteps = 0; stepind = -1
    k = keyof($0)
    if (k == "if" || k == "continue-on-error") jobbad[job] = k
    if (k == "steps") insteps = 1
    next
  }
  if (!insteps) next
  if (stepind < 0) stepind = i
  if (i == stepind && dash) {
    flush(); instep = 1
    t = $0; sub(/^ +-[ ]*/, "", t); keyind = length($0) - length(t)
  } else if (!instep || i != keyind) {
    next
  }
  k = keyof($0)
  if (k == "") next
  haskey[k] = 1
  if (k == "run") { v = $0; sub(/^[^:]*:[ \t]*/, "", v); sub(/[ \t]+$/, "", v); runv = v }
}
END {
  flush()
  if (n != 1) why = "ci.yml has " n+0 " npm audit steps, expected exactly one; " why
  if (why != "") { print why; exit 1 }
}'
audit_ok=0
if [ -f "$workflow" ]; then
  if audit_why=$(awk "$audit_awk" "$workflow"); then
    audit_ok=1
  else
    report "$workflow: the npm audit gate is missing or weakened: $audit_why (it must be one step: run: [cd frontend && ]npm audit --omit=dev --audit-level=high, with no if / continue-on-error and nothing after the command; see ci/README.md)"
  fi
fi

# 6. the Rust image tags of Dockerfile.production, docker/Dockerfile.agent-linux and Dockerfile.tests
# are major.minor-equal to ci/RUST_VERSION (VEZHA-184, F10/F11; scripts/ci/check-rust-version.sh).
if [ ! -f scripts/ci/check-rust-version.sh ]; then
  report "scripts/ci/check-rust-version.sh is missing (the Dockerfile Rust tags were not compared with ci/RUST_VERSION)"
elif ! bash scripts/ci/check-rust-version.sh; then
  report "check-rust-version.sh failed (listed above; the Dockerfile Rust tags must match ci/RUST_VERSION)"
fi

# 7. (VEZHA-59 QA Q5) the runner and the token of the jobs that gate the public export: `runs-on` is a GitHub-hosted
# Linux label (a `self-hosted` or macOS runner would run the gate on a machine whose tools and network are not the
# reviewed ones) and the job has its OWN `permissions:` block with exactly `contents: read` (a job-level `write-all`
# or any write scope would give the job, and every action it uses, a writable token even though the workflow default is
# read-only). Block style only, like the checks above; a missing key, a flow-style value or any other content fails.
# shellcheck disable=SC2016
job_cfg_awk='
function ind(s,   t) { t = s; sub(/[^ ].*$/, "", t); return length(t) }
BEGIN { jobind = -1; jkind = -1 }
{
  sub(/\r$/, "")
  if (match($0, /^[ \t]+/)) { lead = substr($0, 1, RLENGTH); gsub(/\t/, " ", lead); $0 = lead substr($0, RLENGTH + 1) }
}
/^[[:space:]]*(#.*)?$/ { next }
{
  i = ind($0)
  if (i == 0) { injobs = ($0 ~ /^jobs:[ \t]*$/); isjob = 0; next }
  if (!injobs) next
  if (jobind < 0) jobind = i
  if (i == jobind) { k = $0; sub(/^ +/, "", k); sub(/[ \t]*:.*$/, "", k); isjob = (k == job); if (isjob) seen++; inperm = 0; next }
  if (!isjob) next
  if (jkind < 0) jkind = i
  if (i == jkind) {
    inperm = 0
    k = $0; sub(/^ +/, "", k); v = k; sub(/[ \t]*:.*$/, "", k)
    sub(/^[^:]*:[ \t]*/, "", v); sub(/[ \t]+#.*$/, "", v); sub(/[ \t]+$/, "", v)
    if (k == "runs-on") { nruns++; runs = v }
    if (k == "permissions") { nperm++; permval = v; inperm = 1 }
    next
  }
  if (inperm) { t = $0; sub(/^ +/, "", t); sub(/[ \t]+#.*$/, "", t); sub(/[ \t]+$/, "", t); perm = perm t ";" }
}
END {
  if (!seen) { print "job " job " not found"; exit 1 }
  if (nruns != 1 || runs !~ /^(ubuntu-latest|ubuntu-24\.04|ubuntu-22\.04)$/) { print "job " job " must have exactly one job-level runs-on that is a GitHub-hosted Ubuntu label (ubuntu-latest, ubuntu-24.04 or ubuntu-22.04), it has: " (nruns ? runs : "none")  " (a self-hosted or macOS runner is not the reviewed environment)"; exit 1 }
  if (nperm != 1 || permval != "" || perm != "contents: read;") { print "job " job " must have its own block-style job-level `permissions:` with exactly `contents: read` (a missing block inherits the workflow default, anything wider gives the job a writable token); it has: " (nperm ? (permval != "" ? permval : perm) : "none"); exit 1 }
}'
job_cfg_ok() { # job_cfg_ok JOB: 0 when runs-on and permissions of the job are the bound ones; reason in $job_cfg_why
  job_cfg_why=$(awk -v job="$1" "$job_cfg_awk" "$workflow") && return 0 || return 1
}
if [ -f "$workflow" ]; then
  for job in export-standalone arch-gate; do
    if ! job_cfg_ok "$job"; then
      report "$workflow: $job_cfg_why [job $job: see ci/README.md, Standalone export]"
    fi
  done
fi

# 8. (VEZHA-59 QA Q3) the SCRIPT that the job calls is bound, not only the call: scripts/ci/export-standalone.sh keeps the
# commands that make its verdict mean something. Comment lines do not count (a commented-out command is no command).
# Each pin is a fixed string that must appear, or a pattern that must not. A deliberate change of the script changes
# the pin in the same commit (the pins ARE the review point). The self-test plants one defect per pin
# (test-ci-guard-calls.sh).
exp_script=scripts/ci/export-standalone.sh
if [ ! -f "$exp_script" ]; then
  report "$exp_script is missing (the standalone export gate was not checked)"
else
  exp_body=$(grep -vE '^[[:space:]]*#' "$exp_script" || true)
  exp_pin() { # exp_pin WHY FIXED-STRING: the string must be in the script
    # a here-string, not `printf | grep -q`: under `set -o pipefail` grep -q leaves at its first match and a printf that is still
    # writing dies of SIGPIPE (141), which read as "no match" on a loaded host (the O3 QA measured 7 false reds in 40 runs)
    grep -qF -- "$2" <<<"$exp_body" || report "$exp_script lost required text: $2 ($1)"
  }
  exp_forbid() { # exp_forbid WHY ERE: no line of the script may match
    if grep -qE -- "$2" <<<"$exp_body"; then report "$exp_script has a forbidden line matching /$2/ ($1)"; fi
  }
  exp_pin "a failing script must stop at the first error" 'set -euo pipefail'
  exp_pin "the export step must be fatal" 'fail "export.sh failed'
  exp_pin "the golden file list must be compared and a difference must be fatal" 'cmp -s "$work/files.expected" "$work/files.actual"'
  exp_pin "a different file set than the reviewed one must be fatal" 'fail "the export publishes another file set'
  exp_pin "a floor drift must be fatal" 'fail "floor drift:'
  exp_pin "the pinned toolchain must be required" 'fail "rustc is'
  exp_pin "a caller PROTOC must be dropped so that the vendored protoc is what is tested" 'unset PROTOC'
  exp_pin "step 4 builds with --locked and a build error is fatal" 'cargo build --locked) || fail "cargo build --locked failed in the export"'
  exp_pin "a failing protoc must be first on PATH for the build" 'PATH="$work/noprotoc:$PATH" timeout --kill-after=15 1500 cargo build --locked'
  exp_pin "the shim protoc must fail" 'exit 99'
  exp_pin "the agent tests run inside the export, with the failing protoc first on PATH" '(cd "$tree" && PATH="$work/noprotoc:$PATH" bash scripts/ci/agent-tests.sh)'
  exp_pin "a failing agent test run must be fatal" 'fail "the agent tests of the export are not green'
  exp_pin "an agent-tests run without its OK line (floor) must be fatal" "grep -q '^agent-tests: OK: ' \"\$work/agent-tests.log\" || fail"
  exp_pin "the exported fmt gate must run and be fatal (it reads fmt-agent.txt, baseline.py, baseline_guard.py)" 'bash scripts/ci/fmt-gate.sh agent) >"$work/fmt-gate.log" 2>&1 || {'
  exp_pin "a failing fmt gate must fail the script" 'fail "fmt-gate.sh agent failed in the export'
  exp_pin "the exported clippy gate must run and be fatal (it reads clippy.toml, clippy-agent.txt, clippy-gate.sh, baseline_guard.py)" 'bash scripts/ci/clippy-gate.sh agent) >"$work/clippy-gate.log" 2>&1 || {'
  exp_pin "a failing clippy gate must fail the script" 'fail "clippy-gate.sh agent failed in the export'
  exp_pin "the target directory is fresh per run (QA Q1: a stale artefact must not decide the verdict)" 'target_dir=$(mktemp -d)'
  exp_pin "the build uses the fresh target directory, not the caller's" 'export CARGO_TARGET_DIR="$target_dir"'
  exp_pin "the fresh target directory is removed by the exit trap" 'cleanup() { rm -rf "$work" "$target_dir"; }'
  exp_pin "the cleanup trap must be installed" 'trap cleanup EXIT'
  if printf '%s\n' "$exp_body" | grep -E '(^|[^A-Za-z_-])cargo[[:space:]]+(build|test|clippy|check|run)([[:space:]]|\)|$)' | grep -vq -- '--locked'; then
    report "$exp_script runs a cargo build/test/clippy/check/run without --locked (QA Q3: the exported Cargo.lock must be what is built)"
  fi
  # the two reviewed greps that may end in `|| true`: the proto list and the golden list with no entry
  if printf '%s\n' "$exp_body" | grep -E '\|\|[[:space:]]*true' | grep -vqE '^protos=\$\(grep |^grep -vE .* "\$manifest" \|'; then
    report "$exp_script ignores a failure with || true (only the proto-list grep and the golden-list grep may; QA Q3)"
  fi
  exp_forbid "set +e switches off the error exit" 'set \+e'
  exp_forbid "a CARGO_TARGET_DIR default taken from the caller (stale artefacts) or another value" 'CARGO_TARGET_DIR=("?\$\{CARGO_TARGET_DIR|[^"$])'
  exp_forbid "a PROTOC value set for the build" '(^|[[:space:];])(export[[:space:]]+)?PROTOC='
  exp_forbid "cargo must not be told to skip the lock or the network checks (--offline hides a missing dependency, --frozen is not --locked)" 'cargo[^|;&]*(--frozen|--offline)'
  exp_forbid "a bare true line (a no-op that hides a failure)" '^[[:space:]]*true[[:space:]]*$'
  # (TL review) the pins above are strings: these forbid the usual ways to keep the text and kill the effect
  exp_forbid "the export must run its scan and its overlay (a skipped scan or overlay is a green gate that checks nothing)" '(^|[[:space:](])--(no-scan|no-overlay)([[:space:])]|$)'
  exp_forbid "a no-op fallback or a dead condition hides a failure" '\|\|[[:space:]]*(:|\[ ?1 ?\])([[:space:];)]|$)|&&[[:space:]]*false([[:space:];)]|$)'
  exp_forbid "an exit 0 that is not a bare line (a skip inside a case or a one-liner)" 'exit 0[[:space:]]*(;|&|\|)'
  exp_forbid "the script must not branch on the CI environment" 'GITHUB_ACTIONS|\$\{?CI[:}]'
  exp_forbid "errexit may not be switched off" 'set[[:space:]]+\+o'
  exp_forbid "the golden list copies must not be overwritten from the export" '(cp|mv|ln|tee)[[:space:]].*files\.(expected|actual)'
  [ "$(printf '%s\n' "$exp_body" | grep -cE '^[[:space:]]*target_dir=')" -eq 1 ] || report "$exp_script assigns target_dir more than once (QA Q1: the directory must be the fresh one)"
  exp_pin "step 3: the self-tests of the exported tooling must be fatal" 'fail "$t failed inside the export"'
  exp_pin "step 3: the toolchain pin check must be fatal" 'fail "check-toolchain-pin.sh failed inside the export"'
  exp_pin "step 2: a leak of other floor tiers must be fatal" 'fail "the exported ci/baselines/test-floor.txt carries lines of other tiers'
  exit0=$(printf '%s\n' "$exp_body" | grep -cE '^[[:space:]]*exit 0[[:space:]]*$' || true)
  [ "$exit0" -le 2 ] || report "$exp_script has $exit0 bare 'exit 0' lines (the reviewed ones are --check-only and --update-manifest)"
fi


# 9. (VEZHA-59 M5b) a frame of the wire conformance set cannot change in silence: proto/conformance is the one copy of the
# recorded frames (the backend records them there, the agent and the backend tests read them), so a careless re-recording
# would move the evidence together with the code it is meant to catch. scripts/ci/check-conformance-changes.sh compares
# the directory with the base of the change (the merge base with the main branch, else the previous commit) and fails when
# an existing frame changed or disappeared without a new proto/CONTRACT_VERSION and a new row in
# proto/conformance/CHANGES.md (a new frame needs neither). Where there is no base (a shallow clone, a tree that is not a
# git work tree: the partial copies the other self-tests run this script on) it would skip, and in CI it would FAIL
# (VEZHA-59 M5c, Q9); this section sets VEZHA_CONFORMANCE_BASE_SKIP_OK=1 because the pull request job baseline-guard, which
# has the full history, runs the guard through baseline-guard.sh with an explicit base and is where it cannot skip. A skip
# is not silent here: the guard's SKIPPED line goes to this job's log. Its own self-test is
# scripts/ci/test-conformance-changes.sh. A tree WITHOUT proto/conformance is no longer a skip (Q4): the guard runs
# wherever the directory or the script exists, and fails when the base has frames and the tree has none.
conf_script=scripts/ci/check-conformance-changes.sh
if [ -d proto/conformance ] || [ -f "$conf_script" ]; then
  if [ ! -f "$conf_script" ]; then
    report "$conf_script is missing (a changed wire frame would pass unnoticed)"
  else
    conf_rc=0
    conf_out=$(VEZHA_CONFORMANCE_BASE_SKIP_OK=1 bash "$conf_script" 2>&1) || conf_rc=$?
    if [ "$conf_rc" -ne 0 ]; then
      report "a frame of proto/conformance changed or went missing without a contract version and a CHANGES.md row: $(printf '%s\n' "$conf_out" | grep -v 'FAILED' | head -n 5 | tr '\n' ';')"
    elif grep -q 'SKIPPED' <<<"$conf_out"; then
      printf '%s\n' "$conf_out" | grep 'SKIPPED' | while IFS= read -r v; do echo "check-ci-guards: note: $v" >&2; done
    fi
  fi
fi

# 10. (VEZHA-34 D1) the dependency rule of the domain crate: rust-backend/crates/vezha-domain depends on time, uuid, serde and,
# behind the optional feature postgres (exception E1), postgres-types and bytes, nothing else (manifest, feature default and
# the Cargo.lock entry; scripts/ci/check-domain-deps.sh has the rule and the --cargo-tree proof). The check is static, so
# it runs in every Rust job through setup-rust.sh. A tree without the crate (the partial copies of the other self-tests)
# is skipped by the script itself; the script missing while the crate exists is a failure.
domain_manifest=rust-backend/crates/vezha-domain/Cargo.toml
domain_script=scripts/ci/check-domain-deps.sh
if [ -f "$domain_manifest" ]; then
  if [ ! -f "$domain_script" ]; then
    report "$domain_script is missing (the dependency rule of the domain crate was not checked)"
  elif ! domain_out=$(bash "$domain_script" 2>&1); then
    report "the domain crate breaks its dependency rule: $(printf '%s\n' "$domain_out" | head -n 3 | tr '\n' ';')"
  fi
fi

# 11. (VEZHA-36 O0) the dependency rule of the application crate: rust-backend/crates/vezha-application depends on vezha-domain,
# async-trait, bytes and uuid, nothing else: no runtime, no driver, no framework, no integration client, no feature that
# widens that (manifest, [features], the Cargo.lock entry, the inherited workspace entries and the text of the source;
# scripts/ci/check-application-deps.sh has the rule and the --cargo-tree proof). Static, so it runs in every Rust job through
# setup-rust.sh; a tree without the crate is skipped by the script itself, the script missing while the crate exists fails.
application_manifest=rust-backend/crates/vezha-application/Cargo.toml
application_script=scripts/ci/check-application-deps.sh
if [ -f "$application_manifest" ]; then
  if [ ! -f "$application_script" ]; then
    report "$application_script is missing (the dependency rule of the application crate was not checked)"
  elif ! application_out=$(bash "$application_script" 2>&1); then
    report "the application crate breaks its dependency rule: $(printf '%s\n' "$application_out" | head -n 3 | tr '\n' ';')"
  fi
fi

# 12. (VEZHA-35 PG0b) the dependency rule of the Postgres adapter crate: rust-backend/crates/vezha-adapter-postgres is the one crate that
# may name the ORM (diesel, diesel-async) and its pool (deadpool), at their pinned feature sets, with no chrono, no libpq, no TLS
# connector and no second client or ORM; no other workspace crate names them (manifest, workspace entries, the Cargo.lock entry and
# the lock-wide bans; scripts/ci/check-adapter-postgres-deps.sh has the rule and the --cargo-tree proof). Static (needs python3
# with tomllib), so it runs in every Rust job through setup-rust.sh. A tree without the crate is skipped by the script itself; the
# script missing while the crate exists is a failure.
adapter_manifest=rust-backend/crates/vezha-adapter-postgres/Cargo.toml
adapter_script=scripts/ci/check-adapter-postgres-deps.sh
if [ -f "$adapter_manifest" ]; then
  if [ ! -f "$adapter_script" ]; then
    report "$adapter_script is missing (the dependency rule of the Postgres adapter crate was not checked)"
  elif ! adapter_out=$(bash "$adapter_script" 2>&1); then
    report "the Postgres adapter crate breaks its dependency rule: $(printf '%s\n' "$adapter_out" | head -n 3 | tr '\n' ';')"
  fi
fi

# 13. (VEZHA-36 O1a) the dependency rule of the NATS adapter crate: rust-backend/crates/vezha-adapter-nats depends on vezha-application,
# vezha-domain, async-nats (at the workspace entry's feature set, the backend's), async-trait, bytes, futures-util, tokio and tracing,
# nothing else: no MAC code (hmac, sha2, rand, the envelope constants), no other integration client or ORM, no chrono, no C TLS stack;
# no other crate but the backend names async-nats or the adapter (manifest, workspace entries, the Cargo.lock entry, the text of the
# source; scripts/ci/check-adapter-nats-deps.sh has the rule and the --cargo-tree proof). Static (python3 with tomllib), so it runs in
# every Rust job through setup-rust.sh; a tree without the crate is skipped by the script itself, the script missing while the crate
# exists fails.
nats_adapter_manifest=rust-backend/crates/vezha-adapter-nats/Cargo.toml
nats_adapter_script=scripts/ci/check-adapter-nats-deps.sh
if [ -f "$nats_adapter_manifest" ]; then
  if [ ! -f "$nats_adapter_script" ]; then
    report "$nats_adapter_script is missing (the dependency rule of the NATS adapter crate was not checked)"
  elif ! nats_adapter_out=$(bash "$nats_adapter_script" 2>&1); then
    report "the NATS adapter crate breaks its dependency rule: $(printf '%s\n' "$nats_adapter_out" | head -n 3 | tr '\n' ';')"
  fi
fi

# 13b. (VEZHA-36 O2) the dependency rule of the Redis adapter crate: rust-backend/crates/vezha-adapter-redis depends on vezha-application, redis
# (at the workspace entry's pinned feature set, the backend's: tokio-comp and connection-manager), async-trait, bytes, tokio, tracing and uuid,
# nothing else: no other integration client or ORM, no chrono, no C TLS stack, no MAC or random crate; no other crate but the backend names redis
# or the adapter (manifest, workspace entries, the Cargo.lock entry); the key families are spelled in src/keys.rs only and the only commands are
# SET and GET (the text of the source; scripts/ci/check-adapter-redis-deps.sh has the rule and the --cargo-tree proof). Static (python3 with
# tomllib), so it runs in every Rust job through setup-rust.sh; a tree without the crate is skipped by the script itself, the script missing
# while the crate exists fails.
redis_adapter_manifest=rust-backend/crates/vezha-adapter-redis/Cargo.toml
redis_adapter_script=scripts/ci/check-adapter-redis-deps.sh
if [ -f "$redis_adapter_manifest" ]; then
  if [ ! -f "$redis_adapter_script" ]; then
    report "$redis_adapter_script is missing (the dependency rule of the Redis adapter crate was not checked)"
  elif ! redis_adapter_out=$(bash "$redis_adapter_script" 2>&1); then
    report "the Redis adapter crate breaks its dependency rule: $(printf '%s\n' "$redis_adapter_out" | head -n 3 | tr '\n' ';')"
  fi
fi

# 13b. (VEZHA-36 O3) the dependency rule of the Keycloak adapter crate: rust-backend/crates/vezha-adapter-keycloak depends on
# vezha-application, vezha-domain, the two clients reqwest and jsonwebtoken (each at the workspace entry's pinned feature set, the
# backend's: reqwest without default features, `json` + `rustls-tls`, the TLS provider ring), async-trait, serde, serde_json, tokio and
# tracing, nothing else: no second HTTP / TLS stack, no other integration client or ORM, no chrono, no C TLS stack; no code that turns
# certificate or signature verification off or follows a redirect to any host; no other crate but the backend names the clients or the
# adapter (manifest, workspace entries, the Cargo.lock entry, the text of the source; scripts/ci/check-adapter-keycloak-deps.sh has the
# rule and the --cargo-tree proof). Static (python3 with tomllib), so it runs in every Rust job through setup-rust.sh; a tree without the
# crate is skipped by the script itself, the script missing while the crate exists fails.
keycloak_adapter_manifest=rust-backend/crates/vezha-adapter-keycloak/Cargo.toml
keycloak_adapter_script=scripts/ci/check-adapter-keycloak-deps.sh
if [ -f "$keycloak_adapter_manifest" ]; then
  if [ ! -f "$keycloak_adapter_script" ]; then
    report "$keycloak_adapter_script is missing (the dependency rule of the Keycloak adapter crate was not checked)"
  elif ! keycloak_adapter_out=$(bash "$keycloak_adapter_script" 2>&1); then
    report "the Keycloak adapter crate breaks its dependency rule: $(printf '%s\n' "$keycloak_adapter_out" | head -n 3 | tr '\n' ';')"
  fi
fi

# 13c. (VEZHA-36 O4) the dependency rule of the SMTP adapter crate: rust-backend/crates/vezha-adapter-smtp depends on vezha-application,
# vezha-domain, lettre (at the workspace entry's closed feature set, the backend's: rustls with ring, no native-tls, no pool, no hostname,
# no tracing), async-trait, tokio and tracing, and in its tests rcgen, rustls and tokio-rustls (ring only); nothing else: no other
# integration client or ORM, no chrono, no C TLS stack; no code that switches certificate or host-name verification off, makes STARTTLS
# optional or logs more than the class word; no other crate but the backend names lettre or the adapter, and no production source names
# the loopback switch that turns TLS off (manifest, workspace entries, the Cargo.lock entry, the text of the source;
# scripts/ci/check-adapter-smtp-deps.sh has the rule and the --cargo-tree proof). Static (python3 with tomllib), so it runs in every
# Rust job through setup-rust.sh; a tree without the crate is skipped by the script itself, the script missing while the crate exists
# fails.
smtp_adapter_manifest=rust-backend/crates/vezha-adapter-smtp/Cargo.toml
smtp_adapter_script=scripts/ci/check-adapter-smtp-deps.sh
if [ -f "$smtp_adapter_manifest" ]; then
  if [ ! -f "$smtp_adapter_script" ]; then
    report "$smtp_adapter_script is missing (the dependency rule of the SMTP adapter crate was not checked)"
  elif ! smtp_adapter_out=$(bash "$smtp_adapter_script" 2>&1); then
    report "the SMTP adapter crate breaks its dependency rule: $(printf '%s\n' "$smtp_adapter_out" | head -n 3 | tr '\n' ';')"
  fi
fi

# 13d. (VEZHA-208 S0) the ports-and-adapters rule of the host agent: agent/src/ports imports nothing from adapters, the transport (grpc) or any
# subsystem, only the contract messages (crate::wire); adapters do not import grpc; grpc/stream.rs does not call the command families (docker,
# forensics, directory watches, file commands, upgrade, terminal / VNC sessions) and dispatches through the CommandExecutor port
# (scripts/ci/check-agent-ports.sh has the rule; it reads the TEXT of the sources). A tree with the agent's sources (agent/src/main.rs) runs it,
# and a tree that has lost agent/src/ports fails in the script (rule 1: the layer exists); the throw-away copies of the other self-tests have
# no agent sources and skip it, the script missing while the sources exist fails.
agent_ports_script=scripts/ci/check-agent-ports.sh
if [ -f agent/src/main.rs ] || [ -d agent/src/ports ]; then
  if [ ! -f "$agent_ports_script" ]; then
    report "$agent_ports_script is missing (the ports-and-adapters rule of the host agent was not checked)"
  elif ! agent_ports_out=$(bash "$agent_ports_script" 2>&1); then
    report "the host agent breaks its ports-and-adapters rule: $(printf '%s\n' "$agent_ports_out" | head -n 3 | tr '\n' ';')"
  fi
fi

# 13e. (VEZHA-208 S7a) the dependency and safety rule of the HTTP notification adapter crate: rust-backend/crates/vezha-adapter-notify-http depends on
# vezha-application, vezha-domain, reqwest (at the workspace entry's closed feature set, the backend's: rustls with ring, no native-tls, no
# hickory-dns, no cookies, no http2), async-trait, hex, hmac, serde_json, sha2, tokio, tracing and uuid, and in its tests tracing-subscriber; nothing else. The
# ONE client it builds is pinned (no redirect, no environment proxy, the guarded resolver, https only, one exchange per connection, the caller's
# timeouts, a cap on the answer, no reqwest error text in any message), the ONE tracing call names a class word and a fixed detail, and the override that
# loosens the address rules (`HttpPolicy::local_test`) appears in test code only, in this crate and in every other (manifest, workspace entries, the
# Cargo.lock entry, the text of the source; scripts/ci/check-adapter-notify-http-deps.sh has the rule and the --cargo-tree proof). Static (python3
# with tomllib), so it runs in every Rust job through setup-rust.sh; a tree without the crate is skipped by the script itself, the script missing while
# the crate exists fails.
notify_http_adapter_manifest=rust-backend/crates/vezha-adapter-notify-http/Cargo.toml
notify_http_adapter_script=scripts/ci/check-adapter-notify-http-deps.sh
if [ -f "$notify_http_adapter_manifest" ]; then
  if [ ! -f "$notify_http_adapter_script" ]; then
    report "$notify_http_adapter_script is missing (the dependency rule of the HTTP notification adapter crate was not checked)"
  elif ! notify_http_adapter_out=$(bash "$notify_http_adapter_script" 2>&1); then
    report "the HTTP notification adapter crate breaks its dependency rule: $(printf '%s\n' "$notify_http_adapter_out" | head -n 3 | tr '\n' ';')"
  fi
fi

# 13f. (VEZHA-208 S7b-2) the dependency and safety rule of the SECRET CIPHER crate: rust-backend/crates/vezha-adapter-crypto depends on base64, ring (at the workspace
# entry's closed feature set: alloc only), vezha-application and zeroize, and in its tests on vezha-application's test doubles; nothing else. It is the ONE crate
# that does application-layer cryptography (rulebook 810.1): no other crate may name ring or another cryptographic library, only the backend may name the crate, and
# the SHAPE of the cipher is pinned (AES-256-GCM only, a fresh SystemRandom nonce per seal that fails closed, the context and the key id in the additional data of
# every seal and open, keys derived with HKDF and wiped, no logging, no unsafe) (manifest, workspace entries, the Cargo.lock entry, the text of the source;
# scripts/ci/check-adapter-crypto-deps.sh has the rule and the --cargo-tree proof). Static (python3 with tomllib), so it runs in every Rust job through
# setup-rust.sh; a tree without the crate is skipped by the script itself, the script missing while the crate exists fails.
crypto_adapter_manifest=rust-backend/crates/vezha-adapter-crypto/Cargo.toml
crypto_adapter_script=scripts/ci/check-adapter-crypto-deps.sh
if [ -f "$crypto_adapter_manifest" ]; then
  if [ ! -f "$crypto_adapter_script" ]; then
    report "$crypto_adapter_script is missing (the dependency rule of the secret cipher crate was not checked)"
  elif ! crypto_adapter_out=$(bash "$crypto_adapter_script" 2>&1); then
    report "the secret cipher crate breaks its dependency rule: $(printf '%s\n' "$crypto_adapter_out" | head -n 3 | tr '\n' ';')"
  fi
fi

# 14. (VEZHA-36 O1a QA, the harness gap the PG0b integrator found) the guards of items 9 to 13 cannot be switched off in silence. Each of
# them is a block of THIS script that runs a guard script when its crate exists; every self-test of the guards runs on a partial copy
# that has no crate, so a block that was deleted, a call replaced by `true`, a guard script that was deleted with its crate, or a
# self-test line taken out of the workflow left every check green. For each guard of the table below this item requires, in the TEXT of
# this script (comment lines dropped): the assignment `<var>=scripts/ci/<guard>`, at column 0, and within the next 14 lines a call
# `bash "$<var>"`; scripts/ci/<guard> and scripts/ci/<self-test> exist; and ci.yml has the line `bash scripts/ci/<self-test>`, or `run: bash scripts/ci/<self-test>` (one plain
# call, nothing after it, not a comment). Every scripts/ci/check-*-deps.sh on disk must be in the table, so a new adapter's guard is
# wired in the slice that adds it or this item says so; and this script has no `exit` / `return` at column 0 (a bare exit above the
# blocks would skip them). Limits, as for the rest of this script: one commit that removes a guard AND its row here together is not
# caught (review is), and a self-test line that sits in a workflow step carrying `if:` / `continue-on-error` is not noticed.

guard_table="domain_script:check-domain-deps.sh:test-domain-deps.sh application_script:check-application-deps.sh:test-application-deps.sh adapter_script:check-adapter-postgres-deps.sh:test-adapter-postgres-deps.sh nats_adapter_script:check-adapter-nats-deps.sh:test-adapter-nats-deps.sh redis_adapter_script:check-adapter-redis-deps.sh:test-adapter-redis-deps.sh keycloak_adapter_script:check-adapter-keycloak-deps.sh:test-adapter-keycloak-deps.sh smtp_adapter_script:check-adapter-smtp-deps.sh:test-adapter-smtp-deps.sh agent_ports_script:check-agent-ports.sh:test-agent-ports.sh notify_http_adapter_script:check-adapter-notify-http-deps.sh:test-adapter-notify-http-deps.sh crypto_adapter_script:check-adapter-crypto-deps.sh:test-adapter-crypto-deps.sh conf_script:check-conformance-changes.sh:test-conformance-changes.sh"
guard_text=$(grep -v '^[[:space:]]*#' "$root/scripts/ci/check-ci-guards.sh" || true)
for row in $guard_table; do
  g_var=${row%%:*}
  g_rest=${row#*:}
  g_check=${g_rest%%:*}
  g_test=${g_rest#*:}
  # item 9 lets a partial copy have neither the frames nor the script (the other self-tests run this script on such copies)
  if [ "$g_var" = conf_script ] && [ ! -d proto/conformance ] && [ ! -f "scripts/ci/$g_check" ]; then
    continue
  fi
  [ -f "scripts/ci/$g_check" ] || report "scripts/ci/$g_check is missing (item 14: the guard of the table is gone)"
  [ -f "scripts/ci/$g_test" ] || report "scripts/ci/$g_test is missing (item 14: the self-test of the guard $g_check is gone)"
  g_block=$(printf '%s\n' "$guard_text" | awk -v want="${g_var}=scripts/ci/${g_check}" '
    $0 == want { found = 1; n = 0; next }
    found && n < 14 { print; n++ }
  ')
  if ! grep -qxF "${g_var}=scripts/ci/${g_check}" <<<"$guard_text"; then
    report "this script has no line ${g_var}=scripts/ci/${g_check} at column 0 (item 14: the block that runs $g_check was removed or changed)"
  elif ! grep -qF "bash \"\$${g_var}\"" <<<"$g_block"; then
    report "no call bash \"\$${g_var}\" within 14 lines after ${g_var}=scripts/ci/${g_check} (item 14: $g_check is no longer run)"
  fi
  g_words=
  [ "$g_test" = test-agent-ports.sh ] && g_words="( [A-Za-z0-9_]+)?"
  if [ -f "$workflow" ] && ! grep -Eq "^[[:space:]]+(run:[[:space:]]+)?bash scripts/ci/${g_test}${g_words}[[:space:]]*\$" "$workflow"; then
    report "$workflow has no plain step line 'bash scripts/ci/${g_test}' (item 14: the self-test of $g_check is not run)"
  fi
done
for g_file in scripts/ci/check-*-deps.sh scripts/ci/check-*-ports.sh; do
  [ -f "$g_file" ] || continue
  case " $guard_table " in
    *":${g_file##*/}:"*) ;;
    *) report "$g_file is a dependency-rule guard that item 14 does not list (add it to guard_table here, with its block above and its self-test line in $workflow)" ;;
  esac
done

# 15. (VEZHA-36 O2 / O3 integration) the self-tests of the CI scripts run in a step of their own. They were one `run: |` block in one
# step whose limit they could not fit (about 700 CPU seconds in a 5 then 8 minute step), and are now one step each in job lint-rust, so
# a red step names its guard and each step has a limit of its own. Item 14 holds the line of each dependency-rule guard's self-test
# (anywhere in the workflow); this item holds the STEP: for each script of the list below the job lint-rust has a step that calls it
# (`bash scripts/ci/<script>`), unconditionally and fatally (no key besides name, id, timeout-minutes and run, no `|| true`, no `exit`)
# and exactly once in the job (call_ok: the same rule as for the waiver-scope self-test). Deleting a split step, commenting its call
# out or adding `continue-on-error` / `if` to it is red here, for the six that item 14 does not list as well. The list is the set of
# self-tests that the one step carried before the split, none dropped.
selftest_steps=0
if [ -f "$workflow" ]; then
  for st in test-baseline-guard.sh test-check-rust-version.sh test-start-postgres.sh test-ci-paths.sh test-ci-guard-calls.sh \
    test-domain-deps.sh test-application-deps.sh test-adapter-postgres-deps.sh test-adapter-nats-deps.sh test-adapter-redis-deps.sh \
    test-adapter-keycloak-deps.sh test-adapter-smtp-deps.sh test-adapter-notify-http-deps.sh test-adapter-crypto-deps.sh test-conformance-changes.sh; do
    if call_ok lint-rust "$st"; then
      selftest_steps=$((selftest_steps + 1))
    else
      report "$workflow: $call_why [$st in job lint-rust (item 15): its self-test step must be there, without continue-on-error, if, || true or set +e]"
    fi
  done
  # 15b. (batch integration 3) the self-test of the agent ports guard (about 350 cases, over twenty minutes of one step at the load of a shared
  # builder) is split by rule into case groups of scripts/ci/test-agent-ports.sh, ONE STEP PER GROUP: `bash scripts/ci/test-agent-ports.sh GROUP`.
  # Every group of the list below must have its step (a missing group is a guard failure, like a missing self-test step above: deleting one
  # step would drop the cases of its rules from CI), and the list must be the one the self-test declares in its `agent_ports_groups` line, so a
  # group added to the script without its step, or a group removed from the list here, is red as well. A call without a group would run all
  # all the groups in one step and is not a substitute: only the exact `bash scripts/ci/test-agent-ports.sh GROUP` lines count.
  agent_ports_group_list="rules_1_2 rules_3_4 rules_3b_3e rules_4_6 rules_3f_3g rules_3i"
  ap_test=scripts/ci/test-agent-ports.sh
  ap_declared=
  if [ -f "$ap_test" ]; then
    ap_declared=$(sed -n 's/^agent_ports_groups="\([^"]*\)"[[:space:]]*\(#.*\)\{0,1\}$/\1/p' "$ap_test" | head -n 1)
    if [ "$ap_declared" != "$agent_ports_group_list" ]; then
      report "$ap_test declares the case groups '$ap_declared' in its agent_ports_groups line, item 15 requires exactly '$agent_ports_group_list' (a group of the self-test needs its step in $workflow and its name in this list)"
    fi
  fi
  for ap_group in $agent_ports_group_list; do
    if call_ok lint-rust test-agent-ports.sh "$ap_group"; then
      selftest_steps=$((selftest_steps + 1))
    else
      report "$workflow: $call_why [test-agent-ports.sh $ap_group in job lint-rust (item 15b): the step of the case group $ap_group must be there, without continue-on-error, if, || true or set +e]"
    fi
  done
fi

# 16. (VEZHA-26 R1, run8-ci-r1) the Windows agent test job runs the ALLOW-LISTED sets only. A Windows runner is a real Windows host:
# the whole agent suite (about 1 700 tests written for Linux) must never run there, because a test that reached the machine's own
# Remote Desktop settings, TermService, registry or firewall would change the runner. The job's one test step is
# `run: bash scripts/ci/windows-agent-tests.sh`, which runs one `cargo test --bin vezha-agent -- <the entries of a set of
# ci/windows-test-sets.txt>` per set and fails a set in which a test outside its entries ran (windows-agent-tests-check.sh; the self-test is
# test-agent-tests.sh, in lint-rust). This item holds the shape of the job in ci.yml (comment lines dropped): the job exists once; it has
# exactly one such step line; no line of it runs `cargo test` or `cargo nextest` directly (a bare one would run everything); no
# `continue-on-error`; and the workflow never sets VEZHA_CI_WINDOWS_SETS_FILE / VEZHA_CI_WINDOWS_FLOOR_FILE (they swap the allow-list and the
# floors for the self-test, and in the workflow would swap them for a list that names more). A job that is deleted or renamed is red: the
# coverage would be gone without a sound. Limits: a `cargo test` hidden in another script of the job's PATH, or a change of the sets file that
# widens the list, is caught by review, not here (the sets file is checked in test-agent-tests.sh: at least two path segments, no service,
# upgrade, terminal, process or Docker module).
if [ -f "$workflow" ]; then
  win_job=test-agent-windows
  win_text=$(tr -d '\r' <"$workflow" | grep -v '^[[:space:]]*#' || true)
  # the job's lines, whatever the indentation under `jobs:` (the self-test indents the whole file by two more columns)
  win_block=$(printf '%s\n' "$win_text" | awk -v job="$win_job" '
    function ind(s,   t) { t = s; sub(/[^ ].*$/, "", t); return length(t) }
    /^jobs:[ \t]*$/ { injobs = 1; jobind = -1; inj = 0; next }
    !injobs { next }
    /^[ \t]*$/ { if (inj) print; next }
    {
      i = ind($0)
      if (jobind < 0) jobind = i
      if (i < jobind) { injobs = 0; inj = 0; next }
      if (i == jobind) { inj = ($0 ~ "^ *" job ":[ \t]*$"); if (inj) { n++; keyind = -1 }; next }
      if (inj) {
        # the first line under the job header is a key of the JOB: an `if:` deeper than that belongs to a step
        if (keyind < 0) keyind = i
        if ($0 ~ /^ *(- +)?if:/ && i > keyind) print "@@STEPIF"
        print
      }
    }
    END { if (n != 1) print "@@JOBCOUNT " n + 0 }')
  if printf '%s\n' "$win_block" | grep -q '^@@JOBCOUNT'; then
    report "$workflow: the job $win_job is missing or appears more than once (item 16: the Windows agent tests would silently stop running)"
  else
    win_runs=$(printf '%s\n' "$win_block" | grep -Ec '^[[:space:]]+run:[[:space:]]+bash scripts/ci/windows-agent-tests\.sh[[:space:]]*$' || true)
    [ "$win_runs" = 1 ] || report "$workflow: the job $win_job has $win_runs steps 'run: bash scripts/ci/windows-agent-tests.sh', exactly one is required (item 16)"
    # QA (run8-ci-r1-qa): any `cargo` word, not only `cargo test`/`cargo nextest`: `cargo t` (the alias), `cargo +stable test`,
    # `cargo --locked test` and `cargo.exe test` all run the whole suite and none of them matched the narrower pattern
    if printf '%s\n' "$win_block" | grep -Eq '(^|[^[:alnum:]_/.-])cargo(\.exe|-nextest)?([[:space:]]|$)'; then
      report "$workflow: the job $win_job runs cargo test itself (item 16): it would run the whole agent suite on a Windows runner; the sets are run by scripts/ci/windows-agent-tests.sh from ci/windows-test-sets.txt (no line of the job may name cargo)"
    fi
    # QA (run8-ci-r1-qa): an `if:` on a STEP of the job (the job's own `if:` is the line under its header, one level in)
    # would switch the one test step off and the job would be green having run nothing
    if printf '%s\n' "$win_block" | grep -q '^@@STEPIF'; then
      report "$workflow: the job $win_job has an if: on a step (item 16): the test step could be skipped and the job would be green having run nothing"
    fi
    if printf '%s\n' "$win_block" | grep -q 'continue-on-error'; then
      report "$workflow: the job $win_job has a continue-on-error (item 16): the allow-list check could never fail it"
    fi
  fi
  if printf '%s\n' "$win_text" | grep -Eq 'VEZHA_CI_WINDOWS_(SETS|FLOOR)_FILE'; then
    report "$workflow sets VEZHA_CI_WINDOWS_SETS_FILE or VEZHA_CI_WINDOWS_FLOOR_FILE (item 16): they would swap the allow-list or the floors of the Windows job for another file"
  fi
  if [ ! -f scripts/ci/windows-agent-tests.sh ] || [ ! -f scripts/ci/windows-agent-tests-check.sh ]; then
    report "scripts/ci/windows-agent-tests.sh or scripts/ci/windows-agent-tests-check.sh is missing (item 16: the Windows job has nothing to run; ci/windows-test-sets.txt is checked by test-agent-tests.sh)"
  fi
fi

if [ "$status" -ne 0 ]; then
  echo "check-ci-guards: FAILED" >&2
  exit 1
fi
echo "check-ci-guards: OK: $steps guard steps, $setups setup-rust.sh steps and $audit_calls audit / waiver-scope / architecture-gate calls unconditional and $selftest_steps self-test steps (item 15) and $pr_jobs pull-request jobs (baseline-guard, changes, agent-builds-ok) intact in $workflow;$setup runs $calls guards first; clippy canaries agree with large-error-threshold ($canaries); $pins uses: pinned by commit SHA ($locals local); npm audit gate (--omit=dev --audit-level=high) present: $audit_ok"
