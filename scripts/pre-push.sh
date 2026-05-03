#!/usr/bin/env bash
#
# Pre-push gate: runs only the test suites for what actually changed
# vs `origin/main`, so it's fast on small PRs and thorough on large
# ones. Catches the "I just changed one line, surely it's fine"
# regressions that have burned CI minutes in the past.
#
# Usage:
#   scripts/pre-push.sh           # auto-detect from origin/main..HEAD
#   scripts/pre-push.sh --all     # run everything
#
# Install as a git hook (symlink, so edits stay live):
#   ln -s ../../scripts/pre-push.sh .git/hooks/pre-push
#
# Skip on a one-off basis:
#   git push --no-verify
#
# Exit codes:
#   0  — all selected suites passed (or none were selected)
#   1+ — at least one suite failed; push is blocked

set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

# When run as a git hook, stdin carries `<local-ref> <local-sha>
# <remote-ref> <remote-sha>` lines and we get four args (remote name,
# remote URL). We ignore both — the diff against origin/main is good
# enough for our purposes and works for ad-hoc invocation too.

if [[ "${1:-}" == "--all" ]] || ! git rev-parse --verify --quiet origin/main >/dev/null; then
  changed="<all>"
else
  base=$(git merge-base origin/main HEAD 2>/dev/null || true)
  if [[ -z "$base" ]]; then
    changed="<all>"
  else
    changed=$(git diff --name-only "$base" HEAD)
  fi
fi

# ANSI colour codes only when stderr is a tty.
if [[ -t 2 ]]; then
  bold=$'\e[1m'; green=$'\e[32m'; yellow=$'\e[33m'; red=$'\e[31m'; off=$'\e[0m'
else
  bold=''; green=''; yellow=''; red=''; off=''
fi

run_if() {
  local pattern=$1 label=$2
  shift 2
  if [[ "$changed" == "<all>" ]] || echo "$changed" | grep -qE "$pattern"; then
    echo "${bold}→ ${label}${off}" >&2
    if ! "$@"; then
      echo "${red}✗ ${label} failed${off}" >&2
      exit 1
    fi
    echo "${green}✓ ${label} passed${off}" >&2
  else
    echo "${yellow}∙ ${label} skipped (no relevant changes)${off}" >&2
  fi
}

# `--quiet` on cargo test still surfaces failures; we suppress the
# pass-list noise. npm test:ci already prints its own summary.
run_if '^(rust-backend/|proto/|Cargo\.lock$)' 'rust-backend tests' \
  bash -c 'cd rust-backend && cargo test --quiet'

run_if '^(agent/|proto/|Cargo\.lock$)' 'agent tests' \
  bash -c 'cd agent && cargo test --quiet'

run_if '^frontend/' 'frontend tests' \
  bash -c 'cd frontend && npm run test:ci --silent'

echo "${green}${bold}All checks passed.${off}" >&2
