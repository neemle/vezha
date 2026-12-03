#!/usr/bin/env bash
# Self-test of the call check in check-ci-guards.sh (VEZHA-184, coordinator item): ci.yml must CALL
# scripts/ci/audit-gate.sh and check-waiver-scope.sh (job audit-rust), test-waiver-scope.sh (job lint-rust) and
# arch-gate.sh and test-arch-gate.sh (job arch-gate, VEZHA-39 A2),
# unconditionally and fatally. The real tree passes; each PLANTED edit of a copy of ci.yml (continue-on-error, an
# `if:`, `|| true`, a renamed script, a commented-out call, `set +e`, a `shell:` key, a job-level continue-on-error)
# makes check-ci-guards.sh fail naming the script and the job.
#
#   test-ci-guard-calls.sh
#
# The copy lives in a mktemp directory; the tree is never touched. Needs bash, sed (GNU), grep, awk.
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

fresh() {
  rm -rf "$tmp/g"
  mkdir -p "$tmp/g/ci" "$tmp/g/scripts/ci" "$tmp/g/docker" "$tmp/g/.github" "$tmp/g/rust-backend/crates/vezha-backend/tests" "$tmp/g/agent/tests"
  cp "$root/ci/RUST_VERSION" "$tmp/g/ci/"
  cp "$root/scripts/ci/"*.sh "$tmp/g/scripts/ci/"
  cp -R "$root/.github/." "$tmp/g/.github/"
  cp "$root/Dockerfile.production" "$root/Dockerfile.tests" "$tmp/g/"
  cp "$root/docker/Dockerfile.agent-linux" "$tmp/g/docker/"
  cp "$root/rust-backend/clippy.toml" "$tmp/g/rust-backend/"
  cp "$root/rust-backend/crates/vezha-backend/Cargo.toml" "$tmp/g/rust-backend/crates/vezha-backend/"
  cp "$root/rust-backend/crates/vezha-backend/tests/clippy_threshold_canary.rs" "$tmp/g/rust-backend/crates/vezha-backend/tests/"
  cp "$root/agent/clippy.toml" "$root/agent/Cargo.toml" "$tmp/g/agent/"
  cp "$root/agent/tests/clippy_threshold_canary.rs" "$tmp/g/agent/tests/"
  # the wire conformance frames and the version of the contract, which the base-diff guard of section 9 compares
  # (VEZHA-59 M5b; the copy has no git history, so the guard skips there until a case makes it a repository)
  mkdir -p "$tmp/g/proto/conformance"
  cp "$root/proto/conformance/"* "$tmp/g/proto/conformance/"
  cp "$root/proto/CONTRACT_VERSION" "$tmp/g/proto/"
}
wf() { echo "$tmp/g/.github/workflows/ci.yml"; }
edit() { # edit SED-EXPRESSION on the copy's ci.yml; fails loudly when nothing changed
  local before after
  before=$(cat "$(wf)")
  sed -i -E "$1" "$(wf)"
  after=$(cat "$(wf)")
  if [ "$before" = "$after" ]; then
    echo "FAIL: the test edit '$1' changed nothing in ci.yml (the workflow format moved?)"
    exit 2
  fi
}
guards() {
  rc=0
  out=$(cd "$tmp/g" && bash scripts/ci/check-ci-guards.sh 2>&1) || rc=$?
}

fresh; guards
check "PASS the real tree: 6 audit / waiver-scope / architecture-gate / export-standalone calls found" 0 "6 audit / waiver-scope / architecture-gate calls"
check "PASS the real tree: the 21 split self-test steps (item 15: 15 scripts and the 6 case groups of the agent ports self-test) found" 0 "21 self-test steps \(item 15\)"

# batch integration 3, item 15b: the agent ports self-test is split into case groups, ONE STEP PER GROUP (`bash scripts/ci/test-agent-ports.sh GROUP`)
AP='name: Agent ports guard self-test, rules'
fresh; edit "/${AP} 3b to 3e/,/run: bash scripts\\/ci\\/test-agent-ports\\.sh rules_3b_3e\$/d"; guards
check "PLANTED the step of one case group deleted (a missing group is a guard failure)" 1 'no step of job lint-rust calls `bash scripts/ci/test-agent-ports\.sh rules_3b_3e`'
fresh; edit "/${AP} 1 and 2/,/run: bash scripts\\/ci\\/test-agent-ports\\.sh rules_1_2\$/d"; guards
check "PLANTED the first group's step deleted" 1 'no step of job lint-rust calls `bash scripts/ci/test-agent-ports\.sh rules_1_2`'
fresh; edit "/${AP} 3f and 3g/,/run: bash scripts\\/ci\\/test-agent-ports\\.sh rules_3f_3g\$/d"; guards
check "PLANTED the S2 group's step deleted (the S2 rules)" 1 'no step of job lint-rust calls `bash scripts/ci/test-agent-ports\.sh rules_3f_3g`'
fresh; edit "/name: Agent ports guard self-test, rule 3i/,/run: bash scripts\\/ci\\/test-agent-ports\\.sh rules_3i\$/d"; guards
check "PLANTED the last group's step deleted (S4a, rule 3i: the declarative engine starts no program)" 1 'no step of job lint-rust calls `bash scripts/ci/test-agent-ports\.sh rules_3i`'
fresh; edit "s#^        run: bash scripts/ci/test-agent-ports\\.sh rules_3_4\$#        run: bash scripts/ci/test-agent-ports.sh rules_3_4 || true#"; guards
check "PLANTED '|| true' after one group's call" 1 'test-agent-ports\.sh rules_3_4 in job lint-rust'
fresh; edit "s#^        run: bash scripts/ci/test-agent-ports\\.sh rules_4_6\$#        run: \# bash scripts/ci/test-agent-ports.sh rules_4_6#"; guards
check "PLANTED one group's call commented out" 1 'no step of job lint-rust calls `bash scripts/ci/test-agent-ports\.sh rules_4_6`'
fresh; edit "/${AP} 4 to 6/a\\        continue-on-error: true"; guards
check "PLANTED continue-on-error on one group's step" 1 'test-agent-ports\.sh rules_4_6 in job lint-rust'
fresh; edit "/${AP} 3 and 4/a\\        if: always()"; guards
check "PLANTED an if: on one group's step" 1 'test-agent-ports\.sh rules_3_4 in job lint-rust'
fresh; edit 's#^        run: bash scripts/ci/test-agent-ports\.sh rules_1_2$#&\n\n      - name: A decoy\n        continue-on-error: true\n        run: bash scripts/ci/test-agent-ports.sh rules_1_2#'; guards
check "PLANTED a second step calling the same group (a decoy next to the real one)" 1 'invokes test-agent-ports\.sh rules_1_2 2 times'
fresh; edit 's#^        run: bash scripts/ci/test-agent-ports\.sh rules_3_4$#        run: bash scripts/ci/test-agent-ports.sh#'; guards
check "PLANTED a group's step that runs the script with no group (all groups in one step is not a step of the group)" 1 'no step of job lint-rust calls `bash scripts/ci/test-agent-ports\.sh rules_3_4`'
fresh; edit 's#^        run: bash scripts/ci/test-agent-ports\.sh rules_3_4$#        run: bash scripts/ci/test-agent-ports.sh rules_3_4 rules_4_6#'; guards
check "PLANTED two groups in one call (the exact one-word call is required)" 1 'no step of job lint-rust calls `bash scripts/ci/test-agent-ports\.sh rules_3_4`'
fresh; sed -i 's#^agent_ports_groups="rules_1_2 #agent_ports_groups="zz_new rules_1_2 #' "$tmp/g/scripts/ci/test-agent-ports.sh"; guards
check "PLANTED a group added to the self-test's agent_ports_groups line without a step" 1 "declares the case groups 'zz_new rules_1_2 "
fresh; sed -i 's#^agent_ports_groups="\(.*\) rules_3i"#agent_ports_groups="\1"#' "$tmp/g/scripts/ci/test-agent-ports.sh"; guards
check "PLANTED a group removed from the self-test's list (its step stays)" 1 "declares the case groups 'rules_1_2 rules_3_4 rules_3b_3e rules_4_6 rules_3f_3g' in its agent_ports_groups line"
fresh; sed -i 's#^agent_ports_groups=.*$#agent_ports_groups=rules_1_2#' "$tmp/g/scripts/ci/test-agent-ports.sh"; guards
check "PLANTED the agent_ports_groups line written another way (it must be read, or the check fails closed)" 1 "declares the case groups '' in its agent_ports_groups line"
fresh; edit 's#^        timeout-minutes: 15$#        timeout-minutes: 16#'; guards
check "PASS a changed limit of the group steps passes (the guard binds the calls, not the limits)" 0 'OK:'

fresh; edit 's#bash scripts/ci/audit-gate\.sh all#bash scripts/ci/audit-gate.sh backend#'; guards
check "PASS a call with another plain argument (backend) still counts" 0 'OK:'

fresh; edit '/name: cargo audit against the committed baselines/a\        continue-on-error: true'; guards
check "PLANTED continue-on-error on the audit-gate.sh step" 1 'audit-gate\.sh in job audit-rust'

fresh; edit 's#(run: bash scripts/ci/audit-gate\.sh all)#\1 || true#'; guards
check "PLANTED '|| true' after audit-gate.sh" 1 'audit-gate\.sh in job audit-rust'

fresh; edit 's#bash scripts/ci/audit-gate\.sh all#bash scripts/ci/audit-gate-x.sh all#'; guards
check "PLANTED the audit-gate.sh call renamed away (the gate is not called any more)" 1 'no step of job audit-rust calls `bash scripts/ci/audit-gate\.sh`'

fresh; edit '/name: Waiver scope against cargo tree/a\        if: always()'; guards
check "PLANTED an if: on the check-waiver-scope.sh step" 1 'check-waiver-scope\.sh in job audit-rust'

fresh; edit '/name: Waiver scope against cargo tree/a\        shell: bash {0}'; guards
check "PLANTED a shell: key on the check-waiver-scope.sh step (errexit can be dropped)" 1 'check-waiver-scope\.sh in job audit-rust'

fresh; edit 's#^(    timeout-minutes: 30)$#\1\n    continue-on-error: true#'; guards
check "PLANTED continue-on-error on the whole audit-rust job" 1 'job audit-rust has a job-level continue-on-error'

fresh; edit 's#^(    timeout-minutes: 30)$#\1\n    if: ${{ github.ref == '"'refs/heads/never'"' }}#'; guards
check "PLANTED a job-level if: on the whole audit-rust job" 1 'job audit-rust has a job-level if'

fresh; edit 's#^( +)bash scripts/ci/test-waiver-scope\.sh$#\1set +e\n\1bash scripts/ci/test-waiver-scope.sh#'; guards
check "PLANTED 'set +e' before test-waiver-scope.sh in its run block" 1 'test-waiver-scope\.sh in job lint-rust'

fresh; edit 's#^( +)bash scripts/ci/test-waiver-scope\.sh$#\1exit 0\n\1bash scripts/ci/test-waiver-scope.sh#'; guards
check "PLANTED 'exit 0' before test-waiver-scope.sh in its run block (QA mutant K06)" 1 'test-waiver-scope\.sh in job lint-rust'

fresh; edit 's#^( +)bash scripts/ci/test-waiver-scope\.sh$#\1\# bash scripts/ci/test-waiver-scope.sh#'; guards
check "PLANTED the test-waiver-scope.sh line commented out" 1 'no step of job lint-rust calls `bash scripts/ci/test-waiver-scope\.sh`'

fresh; edit 's#^( +)bash scripts/ci/test-waiver-scope\.sh$#\1bash scripts/ci/test-waiver-scope.sh || true#'; guards
check "PLANTED '|| true' after test-waiver-scope.sh in a run block" 1 'test-waiver-scope\.sh in job lint-rust'

fresh; edit '/name: Audit gate self-test/a\        continue-on-error: true'; guards
check "PLANTED continue-on-error on the step that runs test-waiver-scope.sh" 1 'test-waiver-scope\.sh in job lint-rust'

# ---------------------------------------------------------------- QA fix (finding 5): bypasses of the call requirement
# Each of these keeps a line that LOOKS like the call but does not run it fatally (or runs it elsewhere).
audit_line='run: bash scripts/ci/audit-gate.sh all'
as_block() { # as_block REPLACEMENT-LINES...: replace the one-line audit-gate.sh run: by `run: |` and the given lines
  local body="" l
  for l in "$@"; do
    l=${l//\\/\\\\} # a backslash and an & are special in a sed replacement
    l=${l//&/\\&}
    body="$body\\n\\1  $l"
  done
  edit "s#^( +)run: bash scripts/ci/audit-gate\\.sh all\$#\\1run: |$body#"
}
fresh; as_block 'cat <<EOF' 'bash scripts/ci/audit-gate.sh all' 'EOF'; guards
check "PLANTED the call inside a heredoc (cat <<EOF ... EOF): it never runs" 1 'audit-gate\.sh in job audit-rust'

fresh; as_block "cat <<'END'" 'bash scripts/ci/audit-gate.sh all' 'END'; guards
check "PLANTED the call inside a quoted heredoc" 1 'audit-gate\.sh in job audit-rust'

fresh; as_block 'if false; then' '  bash scripts/ci/audit-gate.sh all' 'fi'; guards
check "PLANTED the call inside 'if false; then ... fi'" 1 'audit-gate\.sh in job audit-rust'

fresh; as_block 'if :; then' '  bash scripts/ci/audit-gate.sh all' 'fi'; guards
check "PLANTED the call inside 'if :; then ... fi'" 1 'audit-gate\.sh in job audit-rust'

fresh; as_block 'if [ "$GITHUB_EVENT_NAME" = never ]; then' '  bash scripts/ci/audit-gate.sh all' 'fi'; guards
check "PLANTED the call inside an 'if [ ... ]' that never holds" 1 'audit-gate\.sh in job audit-rust'

fresh; as_block 'bash scripts/ci/audit-gate.sh all' '|| true'; guards
check "PLANTED '|| true' on the line after the call in a literal block (the shell joins them)" 1 'audit-gate\.sh in job audit-rust'

fresh; edit 's#^( +)run: bash scripts/ci/audit-gate\.sh all$#\1run: >\n\1  bash scripts/ci/audit-gate.sh all\n\1  || true#'; guards
check "PLANTED a folded 'run: >' scalar with '|| true' on the next line (folded into ONE command line)" 1 'audit-gate\.sh in job audit-rust'

fresh; edit 's#^( +)run: bash scripts/ci/audit-gate\.sh all$#\1run: >\n\1  bash scripts/ci/audit-gate.sh all#'; guards
check "PLANTED any folded 'run: >' scalar around the call (the lines are joined; not read)" 1 'audit-gate\.sh in job audit-rust'

fresh; as_block 'bash scripts/ci/audit-gate.sh all' 'exit    0'; guards
check "PLANTED 'exit    0' (several spaces) after the call" 1 'audit-gate\.sh in job audit-rust'

fresh; as_block ':; exit 0' 'bash scripts/ci/audit-gate.sh all'; guards
check "PLANTED ':; exit 0' before the call" 1 'audit-gate\.sh in job audit-rust'

fresh; as_block 'false || exit 0' 'bash scripts/ci/audit-gate.sh all'; guards
check "PLANTED 'false || exit 0' before the call" 1 'audit-gate\.sh in job audit-rust'

fresh; as_block 'exit "0"' 'bash scripts/ci/audit-gate.sh all'; guards
check "PLANTED 'exit \"0\"' (quoted) before the call" 1 'audit-gate\.sh in job audit-rust'

fresh; as_block 'bash scripts/ci/audit-gate.sh all' 'exit'; guards
check "PLANTED a bare 'exit' after the call" 1 'audit-gate\.sh in job audit-rust'

fresh; as_block 'bash scripts/ci/audit-gate.sh all \' '  || true'; guards
check "PLANTED a trailing backslash joining '|| true' to the call" 1 'audit-gate\.sh in job audit-rust'

fresh; as_block 'set +e' 'bash scripts/ci/audit-gate.sh all'; guards
check "PLANTED 'set +e' in a block with the call (spelled as a block, not one line)" 1 'audit-gate\.sh in job audit-rust'

fresh; as_block 'trap "" ERR' 'bash scripts/ci/audit-gate.sh all'; guards
check "PLANTED a 'trap' line in the block with the call" 1 'audit-gate\.sh in job audit-rust'

fresh; edit 's#bash scripts/ci/audit-gate\.sh all#bash scripts/ci/audit-gate.sh --refresh all#'; guards
check "PLANTED the --refresh argument (the gate rewrites its baseline instead of checking it)" 1 'audit-gate\.sh in job audit-rust'

fresh; edit 's#bash scripts/ci/audit-gate\.sh all#bash scripts/ci/audit-gate.sh all --refresh#'; guards
check "PLANTED a trailing --refresh argument" 1 'audit-gate\.sh in job audit-rust'

fresh; as_block 'set -euo pipefail' 'bash scripts/ci/audit-gate.sh all'; guards
check "PASS a block with 'set -euo pipefail' and the call is still the call" 0 'OK:'

fresh; as_block 'bash scripts/ci/audit-gate.sh all' 'bash scripts/ci/check-ci-guards.sh'; guards
check "PASS a block that also runs another plain scripts/ci call" 0 'OK:'

# the decoy: a clean step next to a continue-on-error step that does the real run
fresh; edit '/name: cargo audit against the committed baselines/i\      - name: decoy (clean call)\n        run: bash scripts/ci/audit-gate.sh all'
edit '/name: cargo audit against the committed baselines/a\        continue-on-error: true'; guards
check "PLANTED a clean decoy step next to a continue-on-error step that does the real run" 1 'audit-gate\.sh in job audit-rust'

fresh; edit '/name: Waiver scope against cargo tree/a\        continue-on-error: true'
edit '/name: Waiver scope against cargo tree/i\      - name: decoy (clean call)\n        run: bash scripts/ci/check-waiver-scope.sh'; guards
check "PLANTED the same decoy for check-waiver-scope.sh" 1 'check-waiver-scope\.sh in job audit-rust'

fresh; edit '/name: cargo audit against the committed baselines/i\      - name: second clean call\n        run: bash scripts/ci/audit-gate.sh all'; guards
check "PLANTED a second clean call of the same script (not the only occurrence)" 1 'audit-gate\.sh in job audit-rust'

# ---------------------------------------------------------------- QA fix (finding 3): the pull-request jobs
fresh; edit '/^  baseline-guard:/,/^  [a-z-]*:$/{/^    if: github\.event_name/d}'; guards
check "PLANTED the baseline-guard job loses its job-level if:" 1 'job baseline-guard must have the job-level if'

fresh; edit 's#^(  baseline-guard:)$#  baseline-guard-renamed:#'; guards
check "PLANTED the baseline-guard job renamed (the job is gone)" 1 'job baseline-guard not found'

fresh; edit '/^  baseline-guard:/,/^  [a-z-]*:$/s#^(    timeout-minutes: 10)$#\1\n    continue-on-error: true#'; guards
check "PLANTED continue-on-error on the baseline-guard job" 1 'job baseline-guard has a continue-on-error'

fresh; edit '/name: Baselines against the base branch/a\        continue-on-error: true'; guards
check "PLANTED continue-on-error on the step that runs the guard" 1 'job baseline-guard has a continue-on-error'

fresh; edit '/name: Baselines against the base branch/a\        if: always()'; guards
check "PLANTED a step-level if: in the baseline-guard job" 1 'a step of job baseline-guard has an if:'

fresh; edit 's#^(      BASELINE_ACCEPTED: )\$\{\{.*$#\1true#'; guards
check "PLANTED the label env replaced by a constant (the override always on is a loss of the lost line)" 1 'job baseline-guard lost the line: BASELINE_ACCEPTED'

fresh; edit 's#^( +)bash base/scripts/ci/baseline-guard\.sh$#\1BASELINE_ACCEPTED=${{ contains(github.event.pull_request.labels.*.name, '"'"'baseline-accepted'"'"') }} bash base/scripts/ci/baseline-guard.sh#'; guards
check "PLANTED the label read inside the run: text instead of env:" 1 'job baseline-guard interpolates a \$\{\{ \}\} expression into a run: text'

fresh; edit 's#^(      BASELINE_TREE: .*)$#\1\n      LABELS_COPY: ${{ toJSON(github.event.pull_request.labels) }}#'; guards
check "PASS an unrelated env value does not trip the label rule (control for the next case)" 0 'OK:'

fresh; edit 's#^(    if: github\.event_name == .pull_request.)$#\1 \&\& contains(github.event.pull_request.labels.*.name, '"'"'x'"'"')#'; guards
check "PLANTED the label read in an if: (outside env:)" 1 'must have the job-level if|outside an env'

fresh; edit '/^  baseline-guard:/,/^  [a-z-]*:$/s#bash base/scripts/ci/baseline-guard\.sh#bash scripts/ci/baseline-guard.sh#'; guards
check "PLANTED the guard run from the pull request's own tree again (base/ no longer used)" 1 'job baseline-guard lost the line: bash base/scripts/ci/baseline-guard\.sh'

fresh; edit 's#^( +)path: base$#\1path: other#'; guards
check "PLANTED the base checkout moved to another path" 1 'job baseline-guard lost the line: path: base'

fresh; edit 's#ref: \$\{\{ github\.event\.pull_request\.base\.sha \}\}#ref: ${{ github.event.pull_request.head.sha }}#'; guards
check "PLANTED the second checkout takes the PR head instead of the base commit" 1 'job baseline-guard lost the line: ref:'

fresh; edit '/^  changes:/,/^  [a-z-]*:$/s#^(    timeout-minutes: 5)$#\1\n    continue-on-error: true#'; guards
check "PLANTED continue-on-error on the changes job" 1 'job changes has a continue-on-error'

fresh; edit 's#^(  changes:)$#  changes-renamed:#'; guards
check "PLANTED the changes job renamed (the path filter is gone)" 1 'job changes not found'

fresh; edit '/^  agent-builds-ok:/,/^  [a-z-]*:$/{/^    if: /d}'; guards
check "PLANTED the aggregate job loses its always(): a failed need would skip it (and a skipped required check passes)" 1 'job agent-builds-ok must have the job-level if'

fresh; edit '/^  agent-builds-ok:/,/^  [a-z-]*:$/s#^(    needs: .*), build-agent-windows\]$#\1]#'; guards
check "PLANTED the aggregate job no longer needs the Windows build" 1 'job agent-builds-ok does not need build-agent-windows'

fresh; edit '/^  agent-builds-ok:/,/^  [a-z-]*:$/s#^(    timeout-minutes: 5)$#\1\n    continue-on-error: true#'; guards
check "PLANTED continue-on-error on the aggregate job" 1 'job agent-builds-ok has a continue-on-error'

fresh; edit 's#^(  agent-builds-ok:)$#  agent-builds-ok-x:#'; guards
check "PLANTED the aggregate job renamed (the required check would never report)" 1 'job agent-builds-ok not found'

# ---------------------------------------------------------------- VEZHA-39 A2: the architecture gate job (arch-gate)
fresh; edit '/name: Architecture gate \(ratchet/a\        continue-on-error: true'; guards
check "PLANTED continue-on-error on the arch-gate.sh step" 1 '\[arch-gate\.sh in job arch-gate'

fresh; edit 's#(run: bash scripts/ci/arch-gate\.sh)$#\1 || true#'; guards
check "PLANTED '|| true' after arch-gate.sh" 1 '\[arch-gate\.sh in job arch-gate'

fresh; edit 's#(run: bash scripts/ci/arch-gate\.sh)$#\1 --refresh#'; guards
check "PLANTED an option on the arch-gate.sh call (--refresh would rewrite the baseline and pass)" 1 '\[arch-gate\.sh in job arch-gate'

fresh; edit 's#(run: bash scripts/ci/)arch-gate\.sh$#\1arch-gate-x.sh#'; guards
check "PLANTED the arch-gate.sh call renamed away (the gate is not called any more)" 1 'no step of job arch-gate calls `bash scripts/ci/arch-gate\.sh`'

fresh; edit '/name: Architecture gate self-test/a\        if: always()'; guards
check "PLANTED an if: on the test-arch-gate.sh step" 1 '\[test-arch-gate\.sh in job arch-gate'

fresh; edit '/name: Architecture gate self-test/a\        continue-on-error: true'; guards
check "PLANTED continue-on-error on the test-arch-gate.sh step" 1 '\[test-arch-gate\.sh in job arch-gate'

fresh; edit '/^  arch-gate:$/,/^  test-frontend:$/s#^    steps:$#    if: false\n    steps:#'; guards
check "PLANTED a job-level if: on the whole arch-gate job" 1 'job arch-gate has a job-level if'

fresh; edit '/^  arch-gate:$/,/^  test-frontend:$/{/- name: Install pinned Rust toolchain/,/run: bash scripts\/ci\/setup-rust\.sh/d}'; guards
check "PLANTED the setup-rust.sh step deleted from arch-gate (the pin guard would not run there)" 1 'setup-rust\.sh in job arch-gate'

fresh; edit 's#^(  arch-gate:)$#  arch-gate-x:#'; guards
check "PLANTED the arch-gate job renamed (neither call is found)" 1 'job arch-gate not found'

# ---------------------------------------------------------------- VEZHA-39 A2 QA fix: env: and paths filters around the gate
AG='/^  arch-gate:$/,/^  test-frontend:$/'
fresh; edit "$AG s#^    timeout-minutes: 40\$#&\n    env:\n      ARCH_GATE_MODE: report#"; guards
check "PLANTED a job-level env: ARCH_GATE_MODE=report on arch-gate (the gate would exit 0 whatever it finds)" 1 'job arch-gate has a job-level env'

fresh; edit "$AG s#^    timeout-minutes: 40\$#&\n    env:\n      BASELINE_NO_SLACK: 0#"; guards
check "PLANTED a job-level env: BASELINE_NO_SLACK=0 on arch-gate" 1 'job arch-gate has a job-level env'

fresh; edit "$AG s#^    timeout-minutes: 40\$#&\n    env:\n      CARGO_TERM_COLOR: always#"; guards
check "PLANTED any other job-level env: on arch-gate (the gate needs none)" 1 'job arch-gate has a job-level env'

fresh; edit 's#^permissions:$#env:\n  ARCH_GATE_MODE: report\n\npermissions:#'; guards
check "PLANTED a workflow-level env: ARCH_GATE_MODE=report" 1 'top-level env: that names ARCH_GATE'

fresh; edit 's#^permissions:$#env:\n  BASELINE_NO_SLACK: 0\n\npermissions:#'; guards
check "PLANTED a workflow-level env: BASELINE_NO_SLACK=0" 1 'top-level env: that names'

fresh; edit 's#^permissions:$#env:\n  ARCH_GATE_ROOT: /tmp/empty\n\npermissions:#'; guards
check "PLANTED a workflow-level env: ARCH_GATE_ROOT (the gate would scan an empty tree)" 1 'top-level env: that names'

fresh; edit 's#^permissions:$#env: {ARCH_GATE_MODE: report}\n\npermissions:#'; guards
check "PLANTED a flow-style workflow-level env: {ARCH_GATE_MODE: report}" 1 'top-level env: that names'

fresh; edit 's#^permissions:$#env:\n  CARGO_TERM_COLOR: always\n\npermissions:#'; guards
check "PASS a workflow-level env: of unrelated variables is fine (control for the cases above)" 0 'OK:'

fresh; edit "$AG s#^    timeout-minutes: 40\$#&\n    concurrency: arch-gate-x#"; guards
check "PASS an unrelated job-level key on arch-gate is not refused by the env rule (control)" 0 'OK:'

fresh; edit 's#^  pull_request:$#  pull_request:\n    paths-ignore: ["ci/**"]#'; guards
check "PLANTED pull_request paths-ignore: ci/** (a change of the baseline would skip the gate)" 1 'on: block has a paths-ignore filter'

fresh; edit 's#^  pull_request:$#  pull_request:\n    paths: ["rust-backend/**"]#'; guards
check "PLANTED pull_request paths: [rust-backend/**] (a change of the baseline would skip the gate)" 1 'on: block has a paths filter'

fresh; edit 's#^  push:$#  push:\n    paths-ignore:\n      - "ci/**"#'; guards
check "PLANTED push paths-ignore (the same hole on push)" 1 'on: block has a paths-ignore filter'

fresh; edit 's#^on:$#on: {pull_request: {paths-ignore: ["ci/**"]}}#'; guards
check "PLANTED a flow-style on: with a paths-ignore filter" 1 'on: block has a paths filter'

# ---------------------------------------------------------------- VEZHA-39 A2 TL fix (finding 3b): branches / types filters
# ci.yml has `push: branches: ["**"], tags-ignore: ["**"]` and a bare `pull_request:`; exactly that shape stays allowed.
fresh; edit 's#^  pull_request:$#  pull_request:\n    branches: [no-such-branch]#'; guards
check "PLANTED pull_request branches: [no-such-branch] (no pull request into main runs any job)" 1 'branches filter under pull_request'

fresh; edit 's#^  pull_request:$#  pull_request:\n    branches: [main]#'; guards
check "PLANTED pull_request branches: [main] (a pull request into a release branch would skip the gate)" 1 'branches filter under pull_request'

fresh; edit 's#^  pull_request:$#  pull_request:\n    branches:\n      - main#'; guards
check "PLANTED pull_request branches as a block list" 1 'branches filter under pull_request'

fresh; edit 's#^  pull_request:$#  pull_request:\n    branches-ignore: [main]#'; guards
check "PLANTED pull_request branches-ignore: [main]" 1 'branches-ignore filter under pull_request'

fresh; edit 's#^  pull_request:$#  pull_request:\n    types: [labeled]#'; guards
check "PLANTED pull_request types: [labeled] (a plain push to a pull request would not run the jobs)" 1 'types filter under pull_request'

fresh; edit 's#^    tags-ignore: \["\*\*"\]$#&\n    branches-ignore: [main]#'; guards
check "PLANTED push branches-ignore: [main]" 1 'branches-ignore filter under push'

fresh; edit 's#^    branches: \["\*\*"\]$#    branches: [main]#'; guards
check "PLANTED push branches narrowed from [\"**\"] to [main]" 1 'branches \(only .*\) filter under push'

fresh; edit 's#^    branches: \["\*\*"\]$#    branches:\n      - "**"#'; guards
check "PLANTED push branches as a block list (not the exact allowed shape: refused, fail closed)" 1 'filter under push'

fresh; edit 's#^on:$#on: {push: {branches: ["**"]}, pull_request: {branches: [no-such-branch]}}#'; guards
check "PLANTED a flow-style on: with a pull_request branches filter (not readable here: refused)" 1 'on: block is flow-style'

fresh; edit '/^  pull_request:$/d'; guards
check "PLANTED the pull_request trigger removed (no pull request runs any job)" 1 'no pull_request trigger'

fresh; edit "s#^    branches: \\[\"\\*\\*\"\\]\$#    branches: ['**']#"; guards
check "PASS push branches: ['**'] (single quotes, same meaning) is the allowed shape" 0 'OK:'

fresh; edit 's#^    tags-ignore: \["\*\*"\]$#&\n    tags: ["v*"]#'; guards
check "PASS a push tags: filter does not narrow the branches (control)" 0 'OK:'

# ---------------------------------------------------------------- VEZHA-39 A2 TL fix (finding 3c): the step list of arch-gate is bound
# exactly: checkout, setup-rust.sh, rust-cache, test-arch-gate.sh, arch-gate.sh. Anything else could write GITHUB_ENV /
# GITHUB_PATH or edit the scripts before the gate runs.
GATE='^(      - name: Architecture gate \(ratchet against ci/arch/baseline\.txt\))$'
fresh; edit "$AG s#$GATE#      - name: tweak\n        run: echo \"ARCH_GATE_BIN=/bin/true\" >> \"\$GITHUB_ENV\"\n\n\\1#"; guards
check "PLANTED a step before the gate that writes ARCH_GATE_BIN=/bin/true to \$GITHUB_ENV" 1 'step 5 of job arch-gate is `run echo .*ARCH_GATE_BIN=/bin/true'

fresh; edit "$AG s#$GATE#      - name: tweak\n        run: echo \"/tmp/fake-bin\" >> \"\$GITHUB_PATH\"\n\n\\1#"; guards
check "PLANTED a step before the gate that writes a fake PATH to \$GITHUB_PATH" 1 'step 5 of job arch-gate is `run echo'

fresh; edit "$AG s#$GATE#      - name: tweak\n        run: sed -i 's/ratchet/report/' scripts/ci/arch-gate.sh\n\n\\1#"; guards
check "PLANTED a step before the gate that sed-edits scripts/ci/arch-gate.sh" 1 'step 5 of job arch-gate is `run sed -i'

fresh; edit "$AG s#$GATE#      - uses: actions/cache@0000000000000000000000000000000000000000\n        with:\n          path: x\n          key: y\n\n\\1#"; guards
check "PLANTED another action (uses: actions/cache) before the gate" 1 'step 5 of job arch-gate is `uses actions/cache`'

fresh; edit "$AG s#^(        run: bash scripts/ci/arch-gate\\.sh)\$#\\1\n\n      - name: after\n        run: echo done#"; guards
check "PLANTED a step AFTER the gate (the list is bound at both ends)" 1 'step 6 of job arch-gate is `run echo done` but the bound step list expects `\(nothing\)`'

fresh; edit "$AG{/^      - name: Architecture gate self-test/,/run: bash scripts\\/ci\\/test-arch-gate\\.sh\$/d}"; guards
check "PLANTED the self-test step deleted from arch-gate (the gate step moves up one place)" 1 'step 4 of job arch-gate is `run bash scripts/ci/arch-gate.sh`'

fresh; edit "$AG s#^(      - uses: Swatinem/rust-cache@[0-9a-f]{40}.*)\$#\\1\n        env:\n          ARCH_GATE_BIN: /bin/true#"; guards
check "PLANTED an env: key on the rust-cache step (a uses: step may carry name, id, timeout-minutes, with only)" 1 'step 3 of job arch-gate is `a step with a key'

fresh; edit "$AG s#^        run: bash scripts/ci/test-arch-gate\\.sh\$#        run: |\n          bash scripts/ci/test-arch-gate.sh\n          echo \"ARCH_GATE_BIN=/bin/true\" >> \"\$GITHUB_ENV\"#"; guards
check "PLANTED the self-test step turned into a multi-line run: that writes \$GITHUB_ENV" 1 'step 4 of job arch-gate is `a step with a key'

fresh; edit "$AG s#^(          key: arch-gate)\$#\\1-x#"; guards
check "PASS another rust-cache key is fine (control: only the list of steps is bound)" 0 'OK:'

fresh; edit "$AG s#^        timeout-minutes: 15\$#        timeout-minutes: 14#"; guards
check "PASS a changed timeout-minutes on the gate step is fine (control)" 0 'OK:'


# ---------------------------------------------------------------- VEZHA-59 M3: the standalone-export job (export-standalone)
# One-line call, setup-rust.sh step, no job-level env:, exactly the bound step list checkout, setup-rust.sh, rust-cache,
# export-standalone.sh. Like arch-gate (the awk programs are shared; the list is a parameter).
EX='/^  export-standalone:$/,/^  arch-gate:$/'
EXCALL='^(        run: bash scripts/ci/export-standalone\.sh)$'
fresh; edit "$EX s#$EXCALL#\\1 || true#"; guards
check "PLANTED '|| true' after export-standalone.sh (the export could rot unseen)" 1 '\[export-standalone\.sh in job export-standalone'

fresh; edit "$EX s#$EXCALL#\\1 --check-only#"; guards
check "PLANTED --check-only on the call (no cargo build would run)" 1 '\[export-standalone\.sh in job export-standalone'

fresh; edit "$EX s#^(        timeout-minutes: 30)\$#\\1\n        continue-on-error: true#"; guards
check "PLANTED continue-on-error on the export-standalone.sh step" 1 '\[export-standalone\.sh in job export-standalone'

fresh; edit "$EX s#^(        timeout-minutes: 30)\$#\\1\n        if: \${{ github.event_name == 'never' }}#"; guards
check "PLANTED an if: on the export-standalone.sh step" 1 '\[export-standalone\.sh in job export-standalone'

fresh; edit 's#(run: bash scripts/ci/)export-standalone\.sh$#\1export-standalone-x.sh#'; guards
check "PLANTED the export-standalone.sh call renamed away (job step missing)" 1 'no step of job export-standalone calls `bash scripts/ci/export-standalone\.sh`'

fresh; edit "$EX{/^      - name: Export the public tree, then build/,/run: bash scripts\\/ci\\/export-standalone\\.sh\$/d}"; guards
check "PLANTED the whole export-standalone step deleted from the job" 1 'no step of job export-standalone calls'

fresh; edit "$EX{/^      - name: Install pinned Rust toolchain/,/run: bash scripts\\/ci\\/setup-rust\\.sh\$/d}"; guards
check "PLANTED the setup-rust.sh step deleted from export-standalone (the pin guard would not run there)" 1 'setup-rust\.sh in job export-standalone'

fresh; edit 's#^(  export-standalone:)$#  export-standalone-x:#'; guards
check "PLANTED the export-standalone job renamed away" 1 'job export-standalone not found'

fresh; edit "$EX s#^    timeout-minutes: 40\$#&\n    env:\n      CARGO_TARGET_DIR: /nonexistent#"; guards
check "PLANTED a job-level env: on export-standalone (it reaches the one-line step)" 1 'job export-standalone has a job-level env'

fresh; edit "$EX s#^    timeout-minutes: 40\$#&\n    continue-on-error: true#"; guards
check "PLANTED continue-on-error on the whole export-standalone job" 1 'job export-standalone has a job-level continue-on-error'

fresh; edit "$EX s#^    timeout-minutes: 40\$#&\n    if: \${{ github.ref == 'refs/heads/never' }}#"; guards
check "PLANTED a job-level if: on the whole export-standalone job" 1 'job export-standalone has a job-level if'

EXSTEP='^(      - name: Export the public tree, then build and test it standalone)$'
fresh; edit "$EX s#$EXSTEP#      - name: tweak\n        run: echo \"PATH=/tmp/fake-bin:\$PATH\" >> \"\$GITHUB_ENV\"\n\n\\1#"; guards
check "PLANTED a step before the export step that writes a fake PATH to \$GITHUB_ENV" 1 'step 4 of job export-standalone is `run echo'

fresh; edit "$EX s#$EXSTEP#      - name: tweak\n        run: sed -i 's/proto/proto-x/' scripts/public-export/export.sh\n\n\\1#"; guards
check "PLANTED a step before the export step that edits export.sh" 1 'step 4 of job export-standalone is `run sed -i'

fresh; edit "$EX s#^(        run: bash scripts/ci/export-standalone\\.sh)\$#\\1\n\n      - name: after\n        run: echo done#"; guards
check "PLANTED a step AFTER the export step" 1 'step 5 of job export-standalone is `run echo done` but the bound step list expects `\(nothing\)`'

fresh; edit "$EX s#^(      - uses: Swatinem/rust-cache@[0-9a-f]{40}.*)\$#\\1\n        env:\n          CARGO_TARGET_DIR: /nonexistent#"; guards
check "PLANTED an env: key on the rust-cache step of export-standalone" 1 'step 3 of job export-standalone is `a step with a key'

fresh; edit "$EX s#^(          key: export-standalone)\$#\\1-x#"; guards
check "PASS another rust-cache key is fine on export-standalone (control)" 0 'OK:'

fresh; edit "$EX s#^        timeout-minutes: 30\$#        timeout-minutes: 29#"; guards
check "PASS a changed timeout-minutes on the export step is fine (control)" 0 'OK:'

# ---------------------------------------------------------------- VEZHA-59 QA Q5: runner and token of the gate jobs
# runs-on is a GitHub-hosted Ubuntu label and the job has its own block `permissions:` with exactly `contents: read`.
AG='/^  arch-gate:$/,/^  [a-z][a-z0-9-]*:$/'
for jobname in export-standalone arch-gate; do
  if [ "$jobname" = export-standalone ]; then R=$EX; else R=$AG; fi
  fresh; edit "$R s#^    runs-on: ubuntu-latest\$#    runs-on: self-hosted#"; guards
  check "PLANTED runs-on: self-hosted on $jobname" 1 "job $jobname must have exactly one job-level runs-on"
  fresh; edit "$R s#^    runs-on: ubuntu-latest\$#    runs-on: macos-latest#"; guards
  check "PLANTED runs-on: macos-latest on $jobname" 1 "job $jobname must have exactly one job-level runs-on"
  fresh; edit "$R s#^    runs-on: ubuntu-latest\$#    runs-on: \${{ matrix.runner }}#"; guards
  check "PLANTED runs-on from an expression on $jobname" 1 "job $jobname must have exactly one job-level runs-on"
  fresh; edit "$R s#^    runs-on: ubuntu-latest\$#    runs-on: ubuntu-24.04#"; guards
  check "PASS a pinned hosted label (ubuntu-24.04) on $jobname (control)" 0 'OK:'
  fresh; edit "$R{/^    permissions:\$/d;/^      contents: read\$/d}"; guards
  check "PLANTED the job-level permissions block removed from $jobname (the workflow default would apply)" 1 "job $jobname must have its own block-style job-level .permissions:."
  fresh; edit "$R s#^      contents: read\$#      contents: write#"; guards
  check "PLANTED contents: write on $jobname" 1 "job $jobname must have its own block-style job-level .permissions:."
  fresh; edit "$R s#^      contents: read\$#      contents: read\n      id-token: write#"; guards
  check "PLANTED a second scope (id-token: write) on $jobname" 1 "job $jobname must have its own block-style job-level .permissions:."
  fresh; edit "$R{s#^    permissions:\$#    permissions: write-all#;/^      contents: read\$/d}"; guards
  check "PLANTED permissions: write-all on $jobname" 1 "job $jobname must have its own block-style job-level .permissions:."
  fresh; edit "$R{s#^    permissions:\$#    permissions: { contents: read }#;/^      contents: read\$/d}"; guards
  check "PLANTED a flow-style permissions value on $jobname (not readable here: fails closed)" 1 "job $jobname must have its own block-style job-level .permissions:."
done

# ---------------------------------------------------------------- VEZHA-59 QA Q3: the SCRIPT export-standalone.sh is bound
# One planted defect per required command of its steps 1, 3 and 4; the real script passes (the first case of this file).
XS="$tmp/g/scripts/ci/export-standalone.sh"
edit_xs() { # edit_xs SED-EXPRESSION on the copy of export-standalone.sh; fails loudly when nothing changed
  local before after
  before=$(cat "$XS")
  sed -i -E "$1" "$XS"
  after=$(cat "$XS")
  if [ "$before" = "$after" ]; then
    echo "FAIL: the test edit '$1' changed nothing in export-standalone.sh (the script moved?)"
    exit 2
  fi
}
fresh; edit_xs 's#cargo build --locked\)#cargo build)#'; guards
check "PLANTED cargo build without --locked in export-standalone.sh" 1 'export-standalone\.sh lost required text: cargo build --locked'
fresh; edit_xs 's#^unset PROTOC$#true#'; guards
check "PLANTED unset PROTOC removed (a caller PROTOC would decide what is tested)" 1 'lost required text: unset PROTOC'
fresh; edit_xs 's#^unset PROTOC$#\# unset PROTOC#'; guards
check "PLANTED unset PROTOC commented out (a comment is no command)" 1 'lost required text: unset PROTOC'
fresh; edit_xs 's#(cargo build --locked\)) \|\| fail "cargo build --locked failed in the export"#\1 || true#'; guards
check "PLANTED a build failure ignored (|| true after the cargo build)" 1 'lost required text: cargo build --locked\) \|\| fail'
fresh; edit_xs 's#fail "the agent tests of the export are not green#echo "the agent tests of the export are not green#'; guards
check "PLANTED a failed agent test run that no longer fails the script" 1 'lost required text: fail "the agent tests of the export are not green'
fresh; edit_xs 's#\|\| fail "agent-tests\.sh exited 0#|| echo "agent-tests.sh exited 0#'; guards
check "PLANTED the agent-tests OK-line (floor) check removed" 1 'lost required text: grep -q'
fresh; edit_xs 's#^set -euo pipefail$#set -uo pipefail#'; guards
check "PLANTED set -e dropped from export-standalone.sh" 1 'lost required text: set -euo pipefail'
fresh; edit_xs 's#^set -euo pipefail$#set -euo pipefail\nset +e#'; guards
check "PLANTED set +e after set -euo pipefail" 1 'forbidden line matching /set'
fresh; edit_xs 's#^export CARGO_TARGET_DIR="\$target_dir"$#export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$root/agent/target}"#'; guards
check "PLANTED the target directory taken from the caller again (stale artefacts, QA Q1)" 1 'lost required text: export CARGO_TARGET_DIR='
fresh; edit_xs 's#^target_dir=\$\(mktemp -d\)$#target_dir=/var/tmp/export-standalone-target#'; guards
check "PLANTED a fixed, long-lived target directory instead of mktemp -d" 1 'lost required text: target_dir=\$\(mktemp -d\)'
fresh; edit_xs 's#rm -rf "\$work" "\$target_dir"#rm -rf "$work"#'; guards
check "PLANTED the per-run target directory no longer removed by the trap" 1 'lost required text: cleanup\(\)'
fresh; edit_xs 's#PATH="\$work/noprotoc:\$PATH" timeout#timeout#'; guards
check "PLANTED the failing protoc shim no longer first on PATH for the build" 1 'lost required text: PATH='
fresh; edit_xs 's#fail "export.sh failed#echo "export.sh failed#'; guards
check "PLANTED a failed export.sh (scan FAIL) that no longer fails the script" 1 'lost required text: fail "export.sh failed'
fresh; edit_xs 's#fail "clippy-gate\.sh agent failed in the export#echo "clippy-gate.sh agent failed in the export#'; guards
check "PLANTED the exported clippy gate no longer fatal (clippy.toml, the baseline and the gate scripts unexercised)" 1 'lost required text: fail "clippy-gate\.sh agent failed'
fresh; edit_xs 's#bash scripts/ci/fmt-gate\.sh agent\)#true)#'; guards
check "PLANTED the exported fmt gate call removed" 1 'lost required text: bash scripts/ci/fmt-gate\.sh agent'
fresh; edit_xs 's#cmp -s "\$work/files.expected" "\$work/files.actual"#true#'; guards
check "PLANTED the golden file list comparison removed" 1 'lost required text: cmp -s'
fresh; edit_xs 's#^echo "export-standalone: OK: .*$#cargo clippy --all-targets\n&#'; guards
check "PLANTED a cargo clippy without --locked added" 1 'runs a cargo build/test/clippy/check/run without --locked'
fresh; edit_xs 's#^echo "export-standalone: OK: .*$#bash scripts/ci/missing.sh \|\| true\n&#'; guards
check "PLANTED a new command whose failure is ignored (|| true)" 1 'ignores a failure with \|\| true'
fresh; edit_xs 's#^echo "export-standalone: \[2\] structure.*$#exit 0\n&#'; guards
check "PLANTED an extra exit 0 before the build steps" 1 "bare 'exit 0' lines"
fresh; edit_xs 's#^unset PROTOC$#export PROTOC=/bin/true#'; guards
check "PLANTED PROTOC set to a stub instead of unset" 1 'forbidden line matching'
fresh; edit_xs 's#cargo build --locked\)#cargo build --locked --offline)#'; guards
check "PLANTED cargo --offline on the build (hides a dependency that needs the network)" 1 'forbidden line matching'

# (TL review of M0-M3, F1) the eleven weakenings that kept every pinned STRING and still switched the check off: each must be red
fresh; edit_xs 's#^(if ! cmp -s "\$work/files\.expected" "\$work/files\.actual")(; then)$#\1 \&\& false\2#'; guards
check "PLANTED the golden compare made dead (cmp ... && false)" 1 'dead condition hides a failure'
fresh; edit_xs 's#^if ! cmp -s ("\$work/files\.expected" "\$work/files\.actual"); then$#if ! { cmp -s \1 || true; }; then#'; guards
check "PLANTED the golden compare wrapped in { cmp || true; } (the files.expected exemption must not cover it)" 1 'ignores a failure with \|\| true'
fresh; edit_xs 's#^(target_dir=\$\(mktemp -d\))$#\1\ntarget_dir=/var/tmp/export-standalone-target#'; guards
check "PLANTED target_dir re-assigned after the mktemp (QA Q1 defence off)" 1 'assigns target_dir more than once'
fresh; edit_xs 's#^(\[ "\$have" = "\$want" \]) \|\| fail#\1 || : fail#'; guards
check "PLANTED the toolchain check made a no-op ([ ] || : fail)" 1 'dead condition hides a failure'
fresh; edit_xs '/^for t in scripts\/ci\/test-verify-action-pins\.sh/,/^done$/d'; guards
check "PLANTED the whole step 3 self-test loop deleted" 1 'lost required text: fail "\$t failed inside the export"'
fresh; edit_xs 's#^(args=\(.*--allow-unfilled-denylist)\)$#\1 --no-scan)#'; guards
check "PLANTED --no-scan on the export.sh arguments (the scan off, the job still green)" 1 'must run its scan and its overlay'
fresh; edit_xs 's#^(set -euo pipefail)$#\1\ncase "${GITHUB_ACTIONS:-}" in true) exit 0;; esac#'; guards
check "PLANTED the job skipping itself in CI (case GITHUB_ACTIONS ... exit 0;;)" 1 'must not branch on the CI environment'
fresh; edit_xs 's#^(set -euo pipefail)$#\1\nset +o errexit#'; guards
check "PLANTED set +o errexit after set -euo pipefail" 1 'errexit may not be switched off'
fresh; edit_xs '/^\[ -z "\$leak" \] \|\|/d'; guards
check "PLANTED the floor-leak check deleted" 1 'lost required text: fail "the exported ci/baselines/test-floor.txt carries lines of other tiers'
fresh; edit_xs 's#^if ! cmp -s "\$work/files\.expected"#cp "$work/files.actual" "$work/files.expected"\n&#'; guards
check "PLANTED the golden list overwritten from the export before the compare" 1 'golden list copies must not be overwritten'
fresh; edit_xs 's#^if \[ "\$check_only" = 1 \]; then$#if [ "$check_only" = 1 ] \|\| :; then#'; guards
check "PLANTED every run made --check-only (if [ ... ] || :; then)" 1 'dead condition hides a failure'

# ---------------------------------------------------------------- VEZHA-59 M5b: a frame of the wire conformance set cannot change in silence
# (the guard's own logic is tested by test-conformance-changes.sh; here: it is CALLED, and it can make this script red)
CF="$tmp/g/proto/conformance"
grepo() { # the copy becomes a git repository: a base commit on main, then the branch `feature`
  local gg="git -C $tmp/g -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false -c core.autocrlf=false"
  $gg init -q -b main
  $gg add -A
  $gg commit -q -m base
  $gg checkout -q -b feature
  printf 'other work\n' >>"$CF/README.md"
  $gg add -A
  $gg commit -q -m other
}
frame_changed() { printf '%s\n' "$(sed 's/^00000000/00000001/' "$CF/agent_heartbeat.frame.hex")" >"$CF/agent_heartbeat.frame.hex"; }
fresh; guards
check "PASS the frames of proto/conformance with no git history to compare (skipped, control)" 0 'OK:'
fresh; grepo; guards
check "PASS a repository whose frames are unchanged since the base (control)" 0 'OK:'
fresh; grepo; frame_changed; guards
check "PLANTED a frame of proto/conformance changed with no contract version and no CHANGES.md row" 1 'frames changed but proto/CONTRACT_VERSION is still'
fresh; grepo; printf '000000000208010a\n' >"$CF/brand_new.frame.hex"; guards
check "PASS a NEW frame needs neither a version nor a row" 0 'OK:'
fresh; grepo; frame_changed; printf '9.9.9\n' >"$tmp/g/proto/CONTRACT_VERSION"; printf '| agent_heartbeat | 9.9.9 | the heartbeat moved |\n' >>"$CF/CHANGES.md"; guards
check "PASS a changed frame with a new contract version and its CHANGES.md row" 0 'OK:'
fresh; grepo; frame_changed; printf '9.9.9\n' >"$tmp/g/proto/CONTRACT_VERSION"; guards
check "PLANTED a changed frame with a new contract version but no row" 1 'CHANGES\.md has no NEW row'
fresh; rm "$tmp/g/scripts/ci/check-conformance-changes.sh"; guards
check "PLANTED the base-diff script removed while proto/conformance exists" 1 'check-conformance-changes\.sh is missing'
# VEZHA-59 M5c, Q4: the whole directory deleted (the biggest wire change) is red, not skipped
fresh; grepo; rm -rf "$CF"; guards
check "PLANTED the WHOLE proto/conformance directory deleted (uncommitted): red, not skipped (Q4)" 1 'the whole directory proto/conformance is gone'
fresh; grepo; git -C "$tmp/g" rm -q -r proto/conformance; git -C "$tmp/g" -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false commit -q -m delete-all; guards
check "PLANTED the WHOLE proto/conformance directory deleted (committed): red, not skipped (Q4)" 1 'the whole directory proto/conformance is gone'
fresh; rm -rf "$CF"; rm "$tmp/g/scripts/ci/check-conformance-changes.sh"; guards
check "PASS no proto/conformance and no base-diff script in a tree that is no repository (the partial copies of the other self-tests)" 0 'OK:'
# VEZHA-59 M5c, Q9: where the base cannot be found, CI fails the guard unless the override is set; section 9 sets it (the
# pull request job baseline-guard enforces the comparison) and says so in the log instead of skipping in silence
fresh; CI=true guards
check "PASS CI=true in a copy with no git history: section 9 sets the override, the skip is visible in the log" 0 'check-ci-guards: note: .*SKIPPED: not a git work tree'
fresh; grepo; CI=true guards
check "PASS CI=true in a repository whose frames are unchanged (control)" 0 'OK:'
fresh; grepo; frame_changed; CI=true guards
check "PLANTED CI=true, a changed frame: still red" 1 'frames changed but proto/CONTRACT_VERSION is still'

# ---------------------------------------------------------------- VEZHA-26 R1 (run8-ci-r1), item 16: the Windows agent test job runs the allow-listed sets only
fresh; guards
check "PASS the real tree: the Windows job has its one windows-agent-tests.sh step and no cargo test (item 16)" 0 'OK:'
fresh; edit 's#^        run: bash scripts/ci/windows-agent-tests\.sh$#        run: cd agent \&\& cargo test --locked vnc::rdp#'; guards
check "PLANTED the Windows job's step replaced by a direct cargo test (the first form of the job)" 1 'job test-agent-windows has 0 steps .run: bash scripts/ci/windows-agent-tests\.sh.*(runs cargo test itself|exactly one)'
fresh; edit 's#^        run: bash scripts/ci/windows-agent-tests\.sh$#&\n\n      - name: Everything, quickly\n        shell: bash\n        working-directory: agent\n        run: cargo test --locked#'; guards
check "PLANTED a second step in the Windows job that runs the whole agent suite" 1 'job test-agent-windows runs cargo test itself'
fresh; edit 's#^        run: bash scripts/ci/windows-agent-tests\.sh$#        run: bash scripts/ci/windows-agent-tests.sh \&\& cargo nextest run#'; guards
check "PLANTED cargo nextest after the call in the same line (the line is not the plain call either)" 1 'job test-agent-windows'
fresh; edit '/^  test-agent-windows:/,/^  [a-z-]*:$/{/^        run: bash scripts\/ci\/windows-agent-tests\.sh$/d}'; guards
check "PLANTED the Windows job's test step deleted (the job would be green having run nothing)" 1 'job test-agent-windows has 0 steps'
fresh; edit '/^  test-agent-windows:/,/^  [a-z-]*:$/s#^(        timeout-minutes: 45)$#\1\n        continue-on-error: true#'; guards
check "PLANTED continue-on-error on the Windows test step" 1 'job test-agent-windows has a continue-on-error'
fresh; edit 's#^(  test-agent-windows:)$#  test-agent-windows-x:#'; guards
check "PLANTED the Windows job renamed (the coverage would go without a sound)" 1 'job test-agent-windows is missing'
fresh; edit 's#^(        run: bash scripts/ci/windows-agent-tests\.sh)$#        env:\n          VEZHA_CI_WINDOWS_SETS_FILE: ci/everything.txt\n\1#'; guards
check "PLANTED a sets-file override in the workflow" 1 'sets VEZHA_CI_WINDOWS_SETS_FILE or VEZHA_CI_WINDOWS_FLOOR_FILE'
fresh; rm "$tmp/g/scripts/ci/windows-agent-tests.sh"; guards
check "PLANTED the runner script deleted" 1 'windows-agent-tests\.sh or scripts/ci/windows-agent-tests-check\.sh is missing'
fresh; edit '/^  test-agent-windows:/,/^  [a-z-]*:$/s|^(        shell: bash)$|\1\n        # cargo test --locked is not run here|'; guards
check "PASS a comment that names cargo test in the Windows job is not a call (control)" 0 'OK:'

# ---- run8-ci-r1-qa: forms of the whole suite and of a skipped step that the first version of item 16 let through
fresh; edit 's#^        run: bash scripts/ci/windows-agent-tests\.sh$#&\n\n      - name: Everything, by the alias\n        shell: bash\n        run: cd agent \&\& cargo t --locked#'; guards
check "PLANTED a second step in the Windows job that runs the whole agent suite as cargo t (the alias of cargo test)" 1 'job test-agent-windows runs cargo test itself'
fresh; edit 's#^        run: bash scripts/ci/windows-agent-tests\.sh$#&\n\n      - name: Everything, with a toolchain\n        shell: bash\n        run: cd agent \&\& cargo +stable test --locked#'; guards
check "PLANTED a second step that runs cargo +stable test" 1 'job test-agent-windows runs cargo test itself'
fresh; edit 's#^        run: bash scripts/ci/windows-agent-tests\.sh$#&\n\n      - name: Everything, as an exe\n        shell: bash\n        run: cd agent \&\& cargo.exe --locked test#'; guards
check "PLANTED a second step that runs cargo.exe --locked test" 1 'job test-agent-windows runs cargo test itself'
fresh; edit 's#^(        run: bash scripts/ci/windows-agent-tests\.sh)$#        if: ${{ false }}\n\1#'; guards
check "PLANTED the one test step of the Windows job switched off by an if: (the job would be green having run nothing)" 1 'job test-agent-windows has an if: on a step'
fresh; edit '/^  test-agent-windows:/,/^  [a-z-]*:$/s#^(      - name: Read the pinned Rust version)$#      - if: github.ref == '"'"'refs/heads/never'"'"'\n        name: Read the pinned Rust version#'; guards
check "PLANTED an if: on another step of the Windows job (in the list-item form)" 1 'job test-agent-windows has an if: on a step'
fresh; guards
check "PASS the job's own if: (one level under the job) is not a step if: (control)" 0 'OK:'


echo
echo "test-ci-guard-calls: $cases cases, $planted planted failures went red as expected, $failures unexpected"
if [ "$failures" -ne 0 ]; then
  echo "test-ci-guard-calls: FAILED" >&2
  exit 1
fi
echo "test-ci-guard-calls: OK"
