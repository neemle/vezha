#!/usr/bin/env bash
# Independent QA of VEZHA-39 slice A2 (the architecture gate wired into CI): attacks on the wiring, the mode, the
# allowlist and the crate map. Run by hand (it is not a CI step); the detection-quality cases for the scanner itself are
# the d2_* files of tools/arch-check/fixtures/qa (scripts/ci/test-arch-gate-qa.sh).
#
#   test-arch-gate-qa2.sh
#
# Same convention as test-arch-gate-qa.sh: every case states the IDEAL result; a case the gate does not get right today is
# marked GAP (known gap, does not fail the script); a GAP case that now behaves as ideal FAILs (drop the marker); a case
# that is not a GAP and differs FAILs.
#   ok     behaves as ideal            GAP   known gap, differs from ideal (shown)            FAIL  see above
# ARCH_CHECK_BIN=<path> skips the build of tools/arch-check. Needs bash, sed (GNU), awk, grep, python3, cargo.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
tool_dir="$root/tools/arch-check"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# The planted waivers below carry `expires = "2027-02-25"` and the checker judges a waiver against the real clock (at most
# 180 days ahead, nothing after the date): without this pin the cases changed result from 2027-02-25 on (an expired waiver
# stops applying, so a glob that is "too broad" was no longer refused). Same pin as test-arch-gate.sh, which pins its day too;
# this one is 92 days before the expiry. arch-gate.sh keeps the variable when ARCH_GATE_ROOT is set (as in the gate cases here).
export ARCH_CHECK_TODAY=2026-11-25

if [ -n "${ARCH_CHECK_BIN:-}" ]; then
  bin=$ARCH_CHECK_BIN
else
  (cd "$tool_dir" && cargo build --locked --release >"$tmp/build.log" 2>&1) || { tail -n 40 "$tmp/build.log" >&2; echo "FAIL: build" >&2; exit 1; }
  bin="${CARGO_TARGET_DIR:-$tool_dir/target}/release/arch-check"
fi
[ -x "$bin" ] || { echo "FAIL: $bin is not executable" >&2; exit 1; }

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

# ------------------------------------------------------------------ 1. the workflow: what check-ci-guards.sh lets through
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
wf() { echo "$tmp/g/.github/workflows/ci.yml"; }
plant() { # plant <label> <ideal-for-the-guard: red> <gap> <sed -E expression on ci.yml>
  local label=$1 gap=$3 before after rc=0
  fresh
  before=$(cat "$(wf)")
  sed -i -E "$4" "$(wf)"
  after=$(cat "$(wf)")
  [ "$before" != "$after" ] || { echo "FAIL: the plant '$label' changed nothing in ci.yml (the workflow format moved?)"; exit 2; }
  (cd "$tmp/g" && bash scripts/ci/check-ci-guards.sh >"$tmp/guards.out" 2>&1) || rc=$?
  judge "ci.yml plant: $label" red "$([ "$rc" -ne 0 ] && echo red || echo green)" "$gap"
}
AG='/^  arch-gate:$/,/^  test-frontend:$/'
plant "job-level env: ARCH_GATE_MODE=report on arch-gate (the gate would never fail)" red 0 "$AG s#^    timeout-minutes: 40\$#&\n    env:\n      ARCH_GATE_MODE: report#"
plant "job-level env: BASELINE_NO_SLACK=0 on arch-gate" red 0 "$AG s#^    timeout-minutes: 40\$#&\n    env:\n      BASELINE_NO_SLACK: 0#"
plant "workflow-level env: ARCH_GATE_MODE=report" red 0 's#^permissions:$#env:\n  ARCH_GATE_MODE: report\n\npermissions:#'
plant "pull_request paths-ignore ci/** (the gate is skipped for a change of the baseline)" red 0 's#^  pull_request:$#  pull_request:\n    paths-ignore: ["ci/**"]#'
plant "job-level needs on arch-gate" red 0 "$AG s#^    timeout-minutes: 40\$#&\n    needs: [lint-rust]#"
plant "job-level strategy on arch-gate" red 0 "$AG s#^    timeout-minutes: 40\$#&\n    strategy:\n      fail-fast: false#"
plant "job-level container on arch-gate" red 0 "$AG s#^    timeout-minutes: 40\$#&\n    container: ubuntu:24.04#"
plant "job-level defaults on arch-gate" red 0 "$AG s#^    timeout-minutes: 40\$#&\n    defaults:\n      run:\n        shell: bash {0}#"
plant "step-level env on the gate step" red 0 "$AG s#^(        run: bash scripts/ci/arch-gate\.sh)\$#        env:\n          ARCH_GATE_MODE: report\n\1#"

# ------------------------------------------------------------------ 2. the gate script: the mode from the environment
cp -R "$tool_dir/fixtures/ok" "$tmp/ok"
printf '# empty baseline\n' >"$tmp/empty-baseline.txt"
printf '\npub fn planted(c: &dyn X) { let _ = c.batch_execute("DROP TABLE t"); }\n' >>"$tmp/ok/crates/core-domain/src/lib.rs"
run_gate() { # run_gate [VAR=value ...]: the CI call (no argument) on the planted fixture
  (cd "$root" && env "$@" ARCH_GATE_BIN="$bin" ARCH_GATE_ROOT="$tmp/ok" ARCH_GATE_CONFIG="$tmp/ok/architecture.toml" \
    ARCH_GATE_BASELINE="$tmp/empty-baseline.txt" bash scripts/ci/arch-gate.sh >"$tmp/gate.out" 2>&1) && echo green || echo red
}
judge "gate: planted violation, CI call with no environment" red "$(run_gate X=1)" 0
judge "gate: ARCH_GATE_MODE=strict on the same plant" red "$(run_gate ARCH_GATE_MODE=strict)" 0
judge "gate: ARCH_GATE_MODE=report from the environment (a job-level env: would do this; refused with exit 2 in GitHub Actions since the QA fix)" red "$(run_gate ARCH_GATE_MODE=report GITHUB_ACTIONS=true)" 0
judge "gate: BASELINE_NO_SLACK=0 does not hide a NEW violation" red "$(run_gate BASELINE_NO_SLACK=0)" 0

# ------------------------------------------------------------------ 3. allowlist: how wide can a waiver be, what counts as an approval
refused() { # refused <extra toml appended to the real config>: red when the checker rejects the config with 'too broad' or 'approval'
  # S-RAW-0b: the real config sets `no_sql_waivers = true` (every [[allow_sql]] is refused, see `refused_real` below); the shape rules
  # of a waiver are judged with that switch off, as in the fixtures, so that each case below still says WHY a waiver is refused
  grep -v '^no_sql_waivers' "$root/ci/arch/architecture.toml" >"$tmp/cfg.toml"
  printf '\n%s\n' "$1" >>"$tmp/cfg.toml"
  if "$bin" --root "$root" --config "$tmp/cfg.toml" --mode report >"$tmp/cfg.out" 2>&1; then echo green; else echo red; fi
}
allow() { printf '[[allow_sql]]\nfile = "%s"\nreason = "planted by QA to measure the width of the glob"\napproval = "%s"\nowner = "qa"\nexpires = "2027-02-25"\n' "$1" "$2"; }
judge "allowlist: a glob of one concrete file with an approval" green "$(refused "$(allow rust-backend/crates/vezha-adapter-postgres/src/maintenance.rs 'VEZHA-29')")" 0
judge "allowlist: an approval that is free text after a key ('VEZHA-29 owner decision') refused" red "$(refused "$(allow rust-backend/crates/vezha-adapter-postgres/src/maintenance.rs 'VEZHA-29 owner decision')")" 0
judge "allowlist: src/*.rs refused" red "$(refused "$(allow 'rust-backend/crates/vezha-backend/src/*.rs' 'VEZHA-29')")" 0
judge "allowlist: rust-backend/**/main.rs refused" red "$(refused "$(allow 'rust-backend/**/main.rs' 'VEZHA-29')")" 0
judge "allowlist: rust-backend/crates/**/main.rs (every main.rs, the 25k-line one included) refused" red "$(refused "$(allow 'rust-backend/crates/**/main.rs' 'VEZHA-29')")" 0
judge "allowlist: src/*e*e*e*.rs (about 30 files) refused (more than 3 files)" red "$(refused "$(allow 'rust-backend/crates/vezha-backend/src/*e*e*e*.rs' 'VEZHA-29')")" 0
judge "allowlist: a free-text approval 'n/a' on a file outside sql_adapter_globs refused" red "$(refused "$(allow rust-backend/crates/vezha-backend/src/main.rs 'n/a')")" 0
judge "allowlist: the 25k-line vezha-backend/src/main.rs with a real approval refused (a main.rs may not be waived)" red "$(refused "$(allow rust-backend/crates/vezha-backend/src/main.rs 'VEZHA-29')")" 0
refused_real() { # refused_real <extra toml>: the REAL config, switch included
  cp "$root/ci/arch/architecture.toml" "$tmp/cfg.toml"
  printf '\n%s\n' "$1" >>"$tmp/cfg.toml"
  if "$bin" --root "$root" --config "$tmp/cfg.toml" --mode report >"$tmp/cfg.out" 2>&1; then echo green; else echo red; fi
}
# S-RAW-0b (QA finding 10 of S-RAW-0): the plan says [[allow_sql]] "is empty and stays empty"; the checker now enforces it for the repository's map
judge "allowlist: the real config refuses ANY [[allow_sql]] (no_sql_waivers), also a well-formed one with a real approval" red "$(refused_real "$(allow rust-backend/crates/vezha-adapter-postgres/src/maintenance.rs 'VEZHA-29')")" 0
judge "allowlist: the real config refuses an [[ignore]] of diesel-raw-escape (no_sql_waivers)" red "$(refused_real '[[ignore]]
file = "rust-backend/crates/vezha-adapter-postgres/src/pool.rs"
rule = "diesel-raw-escape"
reason = "planted by the QA: a waiver of the rule that closes the adapter"
owner = "qa"
expires = "2027-02-25"')" 0
judge "allowlist: ... and of raw-sql-in-adapter" red "$(refused_real '[[ignore]]
file = "rust-backend/crates/vezha-adapter-postgres/src/pool.rs"
rule = "raw-sql-in-adapter"
reason = "planted by the QA: a waiver of the rule that closes the adapter"
owner = "qa"
expires = "2027-02-25"')" 0
judge "allowlist: ... while an [[ignore]] of a rule outside the program stays possible (control)" green "$(refused_real '[[ignore]]
file = "rust-backend/crates/vezha-backend/src/startup.rs"
rule = "infra-literal-url"
reason = "planted by the QA as the control of the waiver switch"
owner = "qa"
expires = "2027-02-25"')" 0
judge "allowlist: a missing approval refused" red "$(refused '[[allow_sql]]
file = "rust-backend/crates/vezha-adapter-postgres/src/maintenance.rs"
reason = "planted by QA to measure the width of the glob"
owner = "qa"
expires = "2027-02-25"')" 0

# ------------------------------------------------------------------ 4. the crate map: a crate reached only as a path dependency
cp -R "$tool_dir/fixtures/ok" "$tmp/ok2"
sed -i 's#^members = .*#members = ["crates/core-domain", "crates/core-app", "crates/core-adapter"]#' "$tmp/ok2/Cargo.toml"
mkdir -p "$tmp/ok2/crates/rogue/src"
printf '[package]\nname = "rogue"\nversion = "0.0.0"\nedition = "2024"\n' >"$tmp/ok2/crates/rogue/Cargo.toml"
printf 'pub fn f() -> &'"'"'static str { "DELETE FROM users WHERE id = 1" }\n' >"$tmp/ok2/crates/rogue/src/lib.rs"
sed -i 's#^\[dependencies\]#[dependencies]\nrogue = { path = "../rogue" }#' "$tmp/ok2/crates/core-domain/Cargo.toml"
"$bin" --root "$tmp/ok2" --config "$tmp/ok2/architecture.toml" --emit "$tmp/ok2.emit" --mode report >"$tmp/ok2.out" 2>&1 || true
if grep -q 'rogue' "$tmp/ok2.emit"; then seen=red; else seen=green; fi
judge "crate map: a crate that is only a path dependency of a mapped crate (cargo makes it a workspace member) is flagged" red "$seen" 0

# ------------------------------------------------------------------ 5. the baseline raised by hand, in the same change as the violation
"$bin" --root "$tmp/ok" --config "$tmp/ok/architecture.toml" --emit "$tmp/raised-baseline.txt" --mode report >/dev/null 2>&1 || true
raised=$(cd "$root" && env ARCH_GATE_BIN="$bin" ARCH_GATE_ROOT="$tmp/ok" ARCH_GATE_CONFIG="$tmp/ok/architecture.toml" \
  ARCH_GATE_BASELINE="$tmp/raised-baseline.txt" bash scripts/ci/arch-gate.sh >"$tmp/raised.out" 2>&1 && echo green || echo red)
judge "baseline: the gate itself is green when the baseline was raised by hand together with the violation (by design: equal to the baseline; the control is the pull-request guard below)" green "$raised" 0
# the pull-request guard: a throw-away repository whose base has the clean baseline and whose branch raises it by hand
rm -rf "$tmp/pr"
mkdir -p "$tmp/pr/scripts/ci" "$tmp/pr/ci/baselines" "$tmp/pr/ci/arch"
cp "$root/scripts/ci/baseline-guard.sh" "$root/scripts/ci/baseline_guard.py" "$tmp/pr/scripts/ci/"
cp "$root/ci/baselines/"* "$tmp/pr/ci/baselines/"
printf '# base\n' >"$tmp/pr/ci/arch/baseline.txt"
(
  cd "$tmp/pr"
  git init -q -b main
  git config user.name qa
  git config user.email qa@example.invalid
  git add -A
  git commit -qm base
  git update-ref refs/remotes/origin/main HEAD
  git checkout -q -b pr
  cp "$tmp/raised-baseline.txt" ci/arch/baseline.txt
  git add -A
  git commit -qm "raise the baseline by hand"
)
if (cd "$tmp/pr" && BASELINE_TREE="$tmp/pr" bash scripts/ci/baseline-guard.sh >"$tmp/pr.out" 2>&1); then guard_scope=green; else guard_scope=red; fi
judge "baseline: baseline-guard.sh reds a pull request that raises ci/arch/baseline.txt by hand (a new group)" red "$guard_scope" 0 "$(tail -n 1 "$tmp/pr.out")"

echo "test-arch-gate-qa2: $oks ok, $gaps known gap(s), $failures failure(s)"
[ "$failures" -eq 0 ]
