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
#      trailing `|| true` or comment) for each of check-toolchain-pin.sh, test-toolchain-pin.sh
#      and check-ci-guards.sh, with no step-level `if:` / `continue-on-error:` and no job-level
#      `if:` / `continue-on-error:` (a step that can be skipped or may fail is a deleted step);
#   2. scripts/ci/setup-rust.sh: the exact lines `bash "$root/scripts/ci/check-toolchain-pin.sh"`
#      and `bash "$root/scripts/ci/check-ci-guards.sh"`, and `set -euo pipefail` (so a failing
#      guard stops the job);
#   3. the clippy canary: rust-backend/clippy.toml sets `large-error-threshold = N` (one line) and
#      crates/vezha-backend/tests/clippy_threshold_canary.rs holds `#[expect(clippy::result_large_err)]`
#      directly above `pub fn canary() -> Result<(), [u8; N]>` with the SAME N. A raised threshold
#      (or a deleted canary) would silence the lint for larger errors and the baseline gate, which
#      only fails on NEW warnings, would not notice. A deliberate move changes both files.
#
# The self-test (test-toolchain-pin.sh) plants each of these deletions in a copy of the tree.
# Fails closed: a missing file is an error. Exit 0 and a summary line otherwise. Needs bash, grep,
# sed and awk only; plain bash 3.2 compatible (the macOS runners).
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"

status=0
report() {
  echo "check-ci-guards: $*" >&2
  status=1
}

workflow=.github/workflows/ci.yml
guard_job=lint-rust
setup=scripts/ci/setup-rust.sh
toml=rust-backend/clippy.toml
canary=rust-backend/crates/vezha-backend/tests/clippy_threshold_canary.rs

# 1. the guard steps of ci.yml
steps=0
if [ ! -f "$workflow" ]; then
  report "$workflow is missing (nothing was checked)"
else
  for script in check-toolchain-pin.sh test-toolchain-pin.sh check-ci-guards.sh; do
    if out=$(awk -v job="$guard_job" -v script="$script" '
      function ind(s,   t) { t = s; sub(/[^ ].*$/, "", t); return length(t) }
      function flush() {
        if (instep && hasrun) { if (bad) badstep = 1; else good = 1 }
        instep = 0; hasrun = 0; bad = 0
      }
      /^[[:space:]]*(#.*)?$/ { next }
      {
        i = ind($0)
        if (i == 0) { flush(); isjob = 0; injobs = ($0 ~ /^jobs:/); next }
        if (injobs && i == 2) {
          flush()
          k = $0; sub(/^ +/, "", k); sub(/:.*$/, "", k)
          isjob = (k == job); sindent = -1
          if (isjob) jobseen = 1
          next
        }
        if (!isjob) next
        if (i == 4 && $0 ~ /^ +(if|continue-on-error):/) jobbad = 1
        if ($0 ~ /^ +steps:[[:space:]]*$/) { sindent = i + 2; next }
        if (sindent > 0) {
          if (i < sindent) { flush(); next }
          if (i == sindent && $0 ~ /^ +-( |$)/) { flush(); instep = 1 }
          if (instep) {
            if ($0 ~ /^ +(- +)?(if|continue-on-error):/) bad = 1
            r = $0
            if (sub(/^ +(- +)?run:[ \t]*/, "", r)) {
              sub(/[ \t\r]+$/, "", r)
              if (r == "bash scripts/ci/" script) hasrun = 1
            }
          }
        }
      }
      END {
        flush()
        if (!jobseen) { print "job " job " not found"; exit 1 }
        if (jobbad) { print "job " job " has a job-level if: / continue-on-error:"; exit 1 }
        if (!good) {
          if (badstep) print "the step that runs " script " has an if: / continue-on-error:"
          else print "no step `run: bash scripts/ci/" script "` in job " job
          exit 1
        }
      }
    ' "$workflow"); then
      steps=$((steps + 1))
    else
      report "$workflow: $out (the guard cannot be dropped, skipped or made non-fatal; see ci/README.md)"
    fi
  done
fi

# 2. setup-rust.sh runs the guards (every Rust job runs it) and stops on a failure
calls=0
if [ ! -f "$setup" ]; then
  report "$setup is missing (nothing was checked)"
else
  for script in check-toolchain-pin.sh check-ci-guards.sh; do
    # shellcheck disable=SC2016 # the line is searched for literally: $root is not expanded here
    if grep -qxF "bash \"\$root/scripts/ci/$script\"" "$setup"; then
      calls=$((calls + 1))
    else
      # shellcheck disable=SC2016
      report "$setup does not run: bash \"\$root/scripts/ci/$script\" (every Rust job would stop failing on drift)"
    fi
  done
  if ! grep -qxF 'set -euo pipefail' "$setup"; then
    report "$setup lacks 'set -euo pipefail' (a failing guard would not stop the job)"
  fi
fi

# 3. the clippy canary: the threshold and the canary's array length agree
threshold=""
if [ ! -f "$toml" ]; then
  report "$toml is missing (the large-error-threshold that the canary pins is gone)"
else
  threshold=$(sed -n -E 's/^large-error-threshold[[:space:]]*=[[:space:]]*([0-9]+)[[:space:]]*(#.*)?$/\1/p' "$toml")
  case "$threshold" in
    ''|*[!0-9]*) report "$toml: no single 'large-error-threshold = N' line (found '$threshold')"; threshold="" ;;
  esac
fi
if [ ! -f "$canary" ]; then
  report "$canary is missing (nothing pins large-error-threshold any more)"
else
  after=$(grep -A1 -xF '#[expect(clippy::result_large_err)]' "$canary" || true)
  case "$after" in
    *'pub fn canary()'*) ;;
    *) report "$canary: '#[expect(clippy::result_large_err)]' is not directly above 'pub fn canary()'" ;;
  esac
  len=$(sed -n -E 's/^pub fn canary\(\) -> Result<\(\), \[u8; ([0-9]+)\]> *\{$/\1/p' "$canary")
  case "$len" in
    ''|*[!0-9]*) report "$canary: 'pub fn canary() -> Result<(), [u8; N]> {' not found" ;;
    *)
      if [ -n "$threshold" ] && [ "$len" != "$threshold" ]; then
        report "$canary: the canary error is $len bytes but $toml says large-error-threshold = $threshold (change both together)"
      fi
      ;;
  esac
fi
if grep -Eq '^[[:space:]]*autotests[[:space:]]*=[[:space:]]*false' rust-backend/crates/vezha-backend/Cargo.toml 2>/dev/null; then
  report "rust-backend/crates/vezha-backend/Cargo.toml sets autotests = false (the canary would no longer compile)"
fi

if [ "$status" -ne 0 ]; then
  echo "check-ci-guards: FAILED" >&2
  exit 1
fi
echo "check-ci-guards: OK: $steps guard steps unconditional in $workflow ($guard_job); $setup runs $calls guards; clippy canary and large-error-threshold agree (${threshold})"
