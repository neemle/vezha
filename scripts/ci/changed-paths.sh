#!/usr/bin/env bash
# Path filter for the pull-request jobs that build the host agent on macOS and Windows (VEZHA-184,
# cost item of the VEZHA-50 TL review).
#
#   changed-paths.sh agent
#
# Prints `agent=true` or `agent=false` (and appends the same line to $GITHUB_OUTPUT when it is set):
# true when the pull request touches anything those builds depend on, false when it touches none of it.
# The jobs build-agent-macos and build-agent-windows of ci.yml run only when it says true (and only on
# pull requests, as before: they were never run on a push, release.yml rebuilds them on every tag).
#
# FAILS OPEN. When the changed files cannot be listed (no git, the base ref is not there, no merge base,
# a shallow checkout) the answer is `true` with a note on stderr, so a broken filter costs macOS minutes
# and never skips a build that was needed. An empty diff is `false` (nothing changed).
#
# Environment:
#   BASE_REF       the base branch ref  (default origin/main; the job sets origin/<github.base_ref> through env:)
#   CHANGED_FILES  (self-test only) a newline-separated list used instead of `git diff`
#
# The watched paths are the case list in `watched` below, in ONE place: the agent crate and its
# manifest (agent/), the gRPC contracts (proto/), the toolchain pin and its reader (ci/RUST_VERSION,
# scripts/ci/rust-version.sh), the workflow that defines the jobs (.github/workflows/ci.yml) and the
# agent Dockerfiles (docker/Dockerfile.agent-*). Self-test: test-ci-paths.sh.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

if [ "${1:-}" != agent ] || [ $# -ne 1 ]; then
  echo "usage: $0 agent" >&2
  exit 2
fi

watched() { # watched PATH: 0 when the agent builds depend on it
  case "$1" in
    agent/* | proto/* | ci/RUST_VERSION | scripts/ci/rust-version.sh | .github/workflows/ci.yml | docker/Dockerfile.agent-*) return 0 ;;
  esac
  return 1
}

emit() {
  echo "$1"
  if [ -n "${GITHUB_OUTPUT:-}" ]; then
    echo "$1" >>"$GITHUB_OUTPUT"
  fi
}

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
base_ref=${BASE_REF:-origin/main}

if [ -n "${CHANGED_FILES+x}" ]; then
  files=$CHANGED_FILES
else
  # --no-renames: a moved file is a delete plus an add, so the OLD path (agent/...) is listed too;
  # core.quotepath=false: a non-ASCII name is printed as is, not as "\303..." with a leading quote.
  if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1 \
    || ! git rev-parse --verify --quiet "${base_ref}^{commit}" >/dev/null \
    || ! base=$(git merge-base "$base_ref" HEAD 2>/dev/null) \
    || ! files=$(git -c core.quotepath=false diff --name-only --no-renames "$base" HEAD 2>/dev/null); then
    echo "changed-paths: cannot list the changed files against '${base_ref}' (no git, no such ref, no merge base or a shallow checkout): failing open, the agent builds run" >&2
    emit agent=true
    exit 0
  fi
fi

while IFS= read -r path; do
  [ -n "$path" ] || continue
  if watched "$path"; then
    echo "changed-paths: ${path} is watched: the agent builds run" >&2
    emit agent=true
    exit 0
  fi
done <<<"$files"

echo "changed-paths: no watched path changed: the agent macOS / Windows builds are skipped" >&2
emit agent=false
