#!/usr/bin/env bash
# Tech-lead review of VEZHA-39 slice A2 (run8-a39-tl): the places where the gate can be made green or skipped although a
# violation exists, found AFTER the QA-fix batch. Run by hand (not a CI step), same convention as test-arch-gate-qa2.sh:
# every case states the IDEAL result; a case the gate does not get right today is marked GAP (known gap, does not fail the
# script); a GAP that behaves as ideal FAILs (drop the marker); a case that is not a GAP and differs FAILs.
#
#   test-arch-gate-tl.sh
#
# ARCH_CHECK_BIN=<path> skips the build of tools/arch-check. Needs bash, git, sed, awk, grep, python3, cargo.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
tool_dir="$root/tools/arch-check"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

if [ -n "${ARCH_CHECK_BIN:-}" ]; then
  bin=$ARCH_CHECK_BIN
else
  (cd "$tool_dir" && cargo build --locked --release >"$tmp/build.log" 2>&1) || { tail -n 40 "$tmp/build.log" >&2; echo "FAIL: build" >&2; exit 1; }
  bin="${CARGO_TARGET_DIR:-$tool_dir/target}/release/arch-check"
fi
[ -x "$bin" ] || { echo "FAIL: $bin is not executable" >&2; exit 1; }

# the waiver dates of the fixture are tied to this date (as in test-arch-gate.sh); arch-gate.sh keeps it when ARCH_GATE_ROOT is set
export ARCH_CHECK_TODAY=2026-06-01

oks=0 gaps=0 failures=0
judge() { # judge <label> <ideal: red|green> <actual: red|green> <gap 0|1> [detail]
  local label=$1 ideal=$2 actual=$3 gap=$4 detail=${5:-}
  if [ "$ideal" = "$actual" ]; then
    if [ "$gap" -eq 1 ]; then
      echo "FAIL: $label now behaves as ideal ($ideal); drop its GAP marker"; failures=$((failures + 1))
    else
      echo "ok:   $label ($ideal)"; oks=$((oks + 1))
    fi
  elif [ "$gap" -eq 1 ]; then
    echo "GAP:  $label  ideal $ideal, actual $actual ${detail:+[$detail]}"; gaps=$((gaps + 1))
  else
    echo "FAIL: $label  ideal $ideal, actual $actual ${detail:+[$detail]}"; failures=$((failures + 1))
  fi
}
color() { if "$@" >/dev/null 2>&1; then echo green; else echo red; fi; }

# ------------------------------------------------------------------ 1. the config is half of the ratchet
# baseline-guard.sh reads ci/arch/baseline.txt only. ci/arch/architecture.toml decides WHAT is counted: a pull request that
# adds a rule to `informational_rules` makes the gate stop counting it (the groups vanish from the baseline: a decrease, which
# the guard allows), so the violation and the weakening of the gate travel together and both checks stay green.
# Base: the clean fixture (nothing to count). Pull request: a production file with a SQL literal + the rule made informational.
rm -rf "$tmp/ok" "$tmp/pr"
cp -R "$tool_dir/fixtures/ok" "$tmp/ok"
mkdir -p "$tmp/pr/scripts/ci" "$tmp/pr/ci/baselines" "$tmp/pr/ci/arch"
cp "$root/scripts/ci/baseline-guard.sh" "$root/scripts/ci/baseline_guard.py" "$root/scripts/ci/baseline.py" "$tmp/pr/scripts/ci/"
cp "$root/ci/baselines/"* "$tmp/pr/ci/baselines/"
cp "$tmp/ok/architecture.toml" "$tmp/pr/ci/arch/architecture.toml"
"$bin" --root "$tmp/ok" --config "$tmp/ok/architecture.toml" --emit "$tmp/pr/ci/arch/baseline.txt" --mode report >/dev/null 2>&1 || true
(
  cd "$tmp/pr"
  git init -q -b main
  git config user.name tl
  git config user.email tl@example.invalid
  git add -A
  git commit -qm base
  git update-ref refs/remotes/origin/main HEAD
  git checkout -q -b pr
)
planted="$tmp/ok/crates/core-domain/src/pure.rs"
printf 'pub fn tl_plant() -> &'"'"'static str { "SELECT id FROM users WHERE id = $1" }\n' >>"$planted"
gate() { env ARCH_GATE_BIN="$bin" ARCH_GATE_ROOT="$tmp/ok" ARCH_GATE_CONFIG="$1" ARCH_GATE_BASELINE="$2" bash "$root/scripts/ci/arch-gate.sh"; }
"$bin" --root "$tmp/ok" --config "$tmp/ok/architecture.toml" --emit "$tmp/control.txt" --mode report >/dev/null 2>&1 || true
judge "control: the planted literal makes the gate red against the base baseline" red "$(color gate "$tmp/ok/architecture.toml" "$tmp/pr/ci/arch/baseline.txt")" 0

sed 's/^informational_rules = .*/informational_rules = ["raw-sql-literal-test", "raw-sql-call-test", "raw-sql-literal", "raw-sql-call"]/' \
  "$tmp/ok/architecture.toml" >"$tmp/weak.toml"
"$bin" --root "$tmp/ok" --config "$tmp/weak.toml" --emit "$tmp/weak-baseline.txt" --mode report >/dev/null 2>&1 || true
judge "config: the gate ALONE stays green on the planted literal once informational_rules names raw-sql-literal (it cannot judge its own config: the baseline guard below is the control)" green "$(color gate "$tmp/weak.toml" "$tmp/weak-baseline.txt")" 0
cp "$tmp/weak.toml" "$tmp/pr/ci/arch/architecture.toml"
cp "$tmp/weak-baseline.txt" "$tmp/pr/ci/arch/baseline.txt"
(cd "$tmp/pr" && git add -A && git commit -qm "weaken the config")
if guard_out=$(cd "$tmp/pr" && BASELINE_TREE="$tmp/pr" bash scripts/ci/baseline-guard.sh 2>&1); then guard_cfg=green; else guard_cfg=red; fi
judge "config: baseline-guard.sh reds a pull request that moves a rule to informational_rules in ci/arch/architecture.toml" red \
  "$guard_cfg" 0 "$(printf '%s' "$guard_out" | tail -n 2 | tr '\n' ' ')"

# ------------------------------------------------------------------ 2. the workflow: triggers other than paths
# check-ci-guards.sh refuses a paths / paths-ignore filter on the triggers; a branches / types filter has the same effect (a
# pull request into a branch the filter does not name runs no job at all, the architecture gate included).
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
}
guards() { (cd "$tmp/g" && bash scripts/ci/check-ci-guards.sh); }
wf="$tmp/g/.github/workflows/ci.yml"

fresh
judge "workflow control: the unmodified workflow passes check-ci-guards.sh" green "$(color guards)" 0

fresh
sed -i '0,/^  pull_request:$/s//  pull_request:\n    branches: [no-such-branch]/' "$wf"
judge "workflow: a branches filter on pull_request (no pull request into main runs any job) is refused" red "$(color guards)" 0

fresh
sed -i 's|^      - name: Architecture gate (ratchet against ci/arch/baseline.txt)$|      - name: tweak\n        run: echo "ARCH_GATE_BIN=/bin/true" >> "$GITHUB_ENV"\n\n&|' "$wf"
judge "workflow: a step before the gate that writes ARCH_GATE_* to \$GITHUB_ENV is refused" red "$(color guards)" 0

fresh
sed -i 's|^      - name: Architecture gate (ratchet against ci/arch/baseline.txt)$|      - name: tweak\n        run: sed -i "s/ratchet/report/" scripts/ci/arch-gate.sh\n\n&|' "$wf"
judge "workflow: a step before the gate that edits scripts/ci/arch-gate.sh is refused" red "$(color guards)" 0

fresh
sed -i 's|^  pull_request:$|  pull_request:\n    types: [labeled]|' "$wf"
judge "workflow: a types filter on pull_request is refused" red "$(color guards)" 0

# ------------------------------------------------------------------ 3. the gate script: the test hooks in GitHub Actions
# a line an earlier step wrote to the GITHUB_ENV file reaches arch-gate.sh like an env: entry; the four hooks point the gate
# at something other than the repository (ARCH_GATE_BIN=/bin/true makes every run green).
hook() { # hook <VAR=value>: the CI call on the real tree with one hook set, GITHUB_ACTIONS=true
  (cd "$root" && env -u ARCH_GATE_ROOT -u ARCH_GATE_CONFIG -u ARCH_GATE_BASELINE -u ARCH_GATE_BIN GITHUB_ACTIONS=true "$1" bash scripts/ci/arch-gate.sh)
}
judge "gate script: ARCH_GATE_BIN=/bin/true in GitHub Actions is refused" red "$(color hook ARCH_GATE_BIN=/bin/true)" 0
judge "gate script: ARCH_GATE_ROOT=<empty tree> in GitHub Actions is refused" red "$(color hook ARCH_GATE_ROOT="$tmp/g")" 0
judge "gate script: ARCH_GATE_CONFIG=<other layer map> in GitHub Actions is refused" red "$(color hook ARCH_GATE_CONFIG="$tmp/weak.toml")" 0
judge "gate script: ARCH_GATE_BASELINE=<other baseline> in GitHub Actions is refused" red "$(color hook ARCH_GATE_BASELINE="$tmp/weak-baseline.txt")" 0

echo "test-arch-gate-tl: $oks ok, $gaps known gap(s), $failures failure(s)"
[ "$failures" -eq 0 ]
