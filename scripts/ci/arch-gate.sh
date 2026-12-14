#!/usr/bin/env bash
# architecture gate against a committed baseline (VEZHA-39, slice A1).
#
#   arch-gate.sh [--refresh [--allow-increase]]
#
# Builds tools/arch-check (its own Cargo.lock, `--locked`, no network needed once the crates are cached) and runs
# it on the repository with the committed layer map ci/arch/architecture.toml. The findings are reduced to
# '<count> <rule> <file>' (line numbers dropped, the grammar of ci/baselines/clippy-backend.txt) and compared
# with ci/arch/baseline.txt.
#
# Mode (ARCH_GATE_MODE): ratchet (the default since slice A2, the mode of the CI job: fails on a NEW (rule, file)
# group or a larger count and, with no slack, on a group that got BETTER than the baseline records: the baseline
# is refreshed in the same change), report (prints everything, exits 0; local use), strict (fails on any finding;
# slice A4, when the baseline is empty). The workflow calls the script without arguments (check-ci-guards.sh
# allows no option and no env: on that step), so the default IS the CI mode. BASELINE_NO_SLACK=0 turns the
# no-slack part off (local runs; clippy-gate.sh has the same switch). With GITHUB_ACTIONS=true both ARCH_GATE_MODE=report
# and BASELINE_NO_SLACK=0 are refused (exit 2): a job-level or workflow-level env: cannot downgrade the gate. So are the
# four test hooks below (ARCH_GATE_ROOT, ARCH_GATE_CONFIG, ARCH_GATE_BASELINE, ARCH_GATE_BIN; VEZHA-39 A2 TL fix).
# Raw SQL in test code is counted and printed but never part of the baseline (informational rules).
#
# --refresh rewrites ci/arch/baseline.txt from the current tree: review the diff and commit it. It REFUSES to
# raise any count (or add a group): the increases are printed and the exit code is 1. Only an owner-accepted
# increase is refreshed, with `--refresh --allow-increase` (the increases are printed then too).
# CARGO_TARGET_DIR is honoured (the binary is looked up there).
#
# Test hooks of scripts/ci/test-arch-gate.sh (never set by the CI job): ARCH_GATE_ROOT, ARCH_GATE_CONFIG,
# ARCH_GATE_BASELINE point the gate at a fixture; ARCH_GATE_BIN skips the build. Without ARCH_GATE_ROOT the date of
# the waiver check is always the real one (ARCH_CHECK_TODAY is unset).
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

refresh=0
allow_increase=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --refresh) refresh=1 ;;
    --allow-increase) allow_increase=1 ;;
    *) echo "usage: $0 [--refresh [--allow-increase]]" >&2; exit 2 ;;
  esac
  shift
done
if [ "$allow_increase" -eq 1 ] && [ "$refresh" -eq 0 ]; then
  echo "usage: $0 [--refresh [--allow-increase]] (--allow-increase belongs to --refresh)" >&2
  exit 2
fi

mode=${ARCH_GATE_MODE:-ratchet}
case "$mode" in
  report | ratchet | strict) ;;
  *) echo "arch-gate: ARCH_GATE_MODE must be report, ratchet or strict (got '$mode')" >&2; exit 2 ;;
esac

# In GitHub Actions the gate may not be downgraded from the environment (VEZHA-39 A2 QA fix, finding 1): an `env:` of
# the job or of the workflow that says ARCH_GATE_MODE=report (exit 0 whatever was found) or BASELINE_NO_SLACK=0 would
# turn the required check into a no-op while the one-line step still looks right. report and no-slack off are local
# conveniences; the CI refuses them with exit 2 (check-ci-guards.sh also refuses such an env: block in ci.yml).
if [ "${GITHUB_ACTIONS:-}" = true ]; then
  if [ "$mode" = report ]; then
    echo "arch-gate FAIL: ARCH_GATE_MODE=report is for local runs and is refused in GitHub Actions (it exits 0 whatever is found); remove the env: entry that sets it (ratchet is the default)" >&2
    exit 2
  fi
  if [ "${BASELINE_NO_SLACK:-1}" = 0 ]; then
    echo "arch-gate FAIL: BASELINE_NO_SLACK=0 is for local runs and is refused in GitHub Actions (the baseline must be refreshed in the same change); remove the env: entry that sets it" >&2
    exit 2
  fi
  # the test hooks (VEZHA-39 A2 TL fix, finding 3a): ARCH_GATE_ROOT / CONFIG / BASELINE point the gate at another tree,
  # another layer map or another baseline, ARCH_GATE_BIN at another checker (`/bin/true`): each makes a green gate mean
  # nothing, and a line of the GITHUB_ENV file written by an earlier step reaches this script like an env: entry would.
  for hook in ARCH_GATE_ROOT ARCH_GATE_CONFIG ARCH_GATE_BASELINE ARCH_GATE_BIN; do
    if [ -n "${!hook:-}" ]; then
      echo "arch-gate FAIL: $hook is a test hook of test-arch-gate.sh and is refused in GitHub Actions (it would point the gate at something other than this repository); remove whatever sets it (an env: entry or a line written to GITHUB_ENV)" >&2
      exit 2
    fi
  done
fi

here=$(cd "$(dirname "$0")/../.." && pwd)
root=${ARCH_GATE_ROOT:-$here}
tool_dir="$here/tools/arch-check"
config=${ARCH_GATE_CONFIG:-$root/ci/arch/architecture.toml}
baseline=${ARCH_GATE_BASELINE:-$root/ci/arch/baseline.txt}
baseline_py="$here/scripts/ci/baseline.py"
# S-RAW-0e: the CONTENT pin of the counted SQL literals (a count cannot see a swapped statement): '<count> <hash> <file>'. A fixture root of the
# self-test has none and is not judged by it; the real repository must have it (fail closed).
text_pin="$root/ci/baselines/sql-text.txt"
[ -n "${ARCH_GATE_ROOT:-}" ] || unset ARCH_CHECK_TODAY
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

if [ -n "${ARCH_GATE_BIN:-}" ]; then
  bin=$ARCH_GATE_BIN
else
  cd "$tool_dir"
  echo "arch-gate: cargo build --locked --release (tools/arch-check)"
  started=$SECONDS
  if ! cargo build --locked --release >"$work/build.log" 2>&1; then
    tail -n 40 "$work/build.log" >&2
    echo "arch-gate FAIL: tools/arch-check does not build (--locked: is its Cargo.lock current?)." >&2
    exit 1
  fi
  echo "arch-gate: built in $((SECONDS - started)) s"
  bin="${CARGO_TARGET_DIR:-$tool_dir/target}/release/arch-check"
fi
[ -x "$bin" ] || { echo "arch-gate FAIL: $bin was not produced" >&2; exit 1; }

args=(--root "$root" --config "$config" --emit "$work/current.txt" --emit-text "$work/texts.tsv")
# S-RAW-0c: the real repository is judged from a git checkout whose file list CAN be read; without a .git (or with a git that fails)
# the checker stops with exit 2 instead of judging the walk of the working tree only. The test hooks point at fixture trees.
[ -n "${ARCH_GATE_ROOT:-}" ] || args+=(--require-git)
if [ "$refresh" -eq 1 ]; then
  "$bin" "${args[@]}" --mode report >"$work/report.txt"
  tail -n 3 "$work/report.txt"
  if [ -f "$baseline" ]; then
    # the increases = what a ratchet run against the committed baseline would fail on
    rc=0
    "$bin" --root "$root" --config "$config" --mode ratchet --baseline "$baseline" >"$work/increase.txt" || rc=$?
    case "$rc" in
      0) ;;
      1)
        if [ "$allow_increase" -eq 1 ]; then
          echo "arch-gate: --allow-increase: the baseline is RAISED for these groups (explain each in the commit):"
          sed -n '/^FAIL:/,/^Fix them/p' "$work/increase.txt" | grep -E '^  \+' || true
        else
          sed -n '/^FAIL:/,/^Fix them/p' "$work/increase.txt" | grep -E '^(FAIL|  \+)' >&2 || true
          echo "arch-gate FAIL: --refresh would RAISE the baseline (the groups above). Fix the findings; only an owner-accepted increase is refreshed, with: $0 --refresh --allow-increase" >&2
          exit 1
        fi
        ;;
      *) echo "arch-gate FAIL: the checker could not compare with $baseline (exit $rc)" >&2; tail -n 5 "$work/increase.txt" >&2; exit 1 ;;
    esac
  fi
  python3 -I "$baseline_py" text-fingerprints "$work/texts.tsv" "$work/text-current.txt"
  if [ -f "$text_pin" ] && [ "$allow_increase" -eq 0 ]; then
    text_rc=0
    python3 -I "$baseline_py" compare-counted "$text_pin" "$work/text-current.txt" "arch-gate (statement text)" "" >"$work/text-increase.txt" || text_rc=$?
    if [ "$text_rc" -ne 0 ]; then
      cat "$work/text-increase.txt" >&2
      echo "arch-gate FAIL: --refresh would add a statement text that the pin ci/baselines/sql-text.txt does not hold (a changed or new SQL literal); only an owner-accepted change is refreshed, with: $0 --refresh --allow-increase" >&2
      exit 1
    fi
  fi
  if [ -z "${ARCH_GATE_ROOT:-}" ] || [ -f "$text_pin" ]; then
    python3 -I "$baseline_py" refresh-counted "$text_pin" "$work/text-current.txt" \
      "# the CONTENT of the SQL literals that the architecture scan counts (VEZHA-29 S-RAW-0e): '<count> <sha256[:16] of the normalised text> <file>'.
# The baseline counts findings; a pinned statement swapped for another of the same shape (SELECT -> DELETE) left every count as it was. A changed
# or new text is a new line, which the PR guard refuses without the owner's label; a statement that goes away lowers a count (refresh in the same
# change). Generated by scripts/ci/arch-gate.sh --refresh; never hand-edited."
  fi
  python3 -I "$baseline_py" refresh-counted "$baseline" "$work/current.txt" \
    "# architecture baseline (VEZHA-39): '<count> <rule> <file>' = findings of tools/arch-check against ci/arch/architecture.toml.
# file-size counts the lines of the file; raw SQL in test code is informational and not listed.
# Refresh: scripts/ci/arch-gate.sh --refresh (see ci/README.md). Regenerated after a rebase, never hand-merged."
  exit 0
fi

if [ -f "$baseline" ]; then
  args+=(--baseline "$baseline")
elif [ "$mode" != "report" ]; then
  echo "arch-gate FAIL: $baseline is missing; create it with: scripts/ci/arch-gate.sh --refresh" >&2
  exit 1
fi
echo "arch-gate: mode=$mode"
rc=0
"$bin" "${args[@]}" --mode "$mode" || rc=$?
[ "$rc" -eq 0 ] || exit "$rc"
# no slack (VEZHA-39 A2, the rule of clippy-gate.sh / VEZHA-184 F2): a group that got better than the baseline fails
# too, so the baseline shrinks in the same change as the migration and the freed room cannot hide a later regression
# (a violation moved to another file would otherwise pass against the room the old one left).
if [ "$mode" != report ] && { [ -z "${ARCH_GATE_ROOT:-}" ] || [ -f "$text_pin" ]; }; then
  [ -f "$text_pin" ] || { echo "arch-gate FAIL: $text_pin is missing; create it with: scripts/ci/arch-gate.sh --refresh" >&2; exit 1; }
  python3 -I "$baseline_py" text-fingerprints "$work/texts.tsv" "$work/text-current.txt"
  python3 -I "$baseline_py" compare-counted "$text_pin" "$work/text-current.txt" "arch-gate (statement text)" \
    "scripts/ci/arch-gate.sh --refresh   # then review 'git diff ci/baselines/sql-text.txt'; a changed statement is the owner's decision (the PR guard refuses a new line)"
  if [ "$mode" = ratchet ] && [ "${BASELINE_NO_SLACK:-1}" != 0 ]; then
    python3 -I "$here/scripts/ci/baseline_guard.py" no-slack "$text_pin" "$work/text-current.txt" "arch-gate (statement text)" \
      "scripts/ci/arch-gate.sh --refresh   # then review 'git diff ci/baselines/sql-text.txt' and commit"
  fi
fi
if [ "$mode" = ratchet ] && [ -f "$baseline" ] && [ "${BASELINE_NO_SLACK:-1}" != 0 ]; then
  hint="scripts/ci/arch-gate.sh --refresh   # then review 'git diff ci/arch' and commit"
  python3 -I "$here/scripts/ci/baseline_guard.py" no-slack "$baseline" "$work/current.txt" "arch-gate" "$hint"
fi
