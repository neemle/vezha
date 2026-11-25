#!/usr/bin/env bash
# Baseline guard (VEZHA-184, F1/F2/F3 of the VEZHA-50 TL review): a pull request may only make the
# files of ci/baselines/ STRICTER (or move warnings between files), never weaker.
#
#   baseline-guard.sh
#
# Compares ci/baselines/* of the working tree with the same files at the merge base of BASE_REF and HEAD
# and fails on any of: a per-(lint, crate) total that rises in a clippy / fmt baseline, a new advisory
# in an audit baseline, a new TODO(owner) (an advisory accepted without a reason), a removed banned
# crate, a lowered or removed test floor, a deleted or unknown baseline file. A refresh that only MOVES
# warnings between files of a crate (a new (lint, file) group balanced by a lower one of the same lint
# and crate) passes: the move-invariant refresh that VEZHA-33..39 need. The rules are in
# scripts/ci/baseline_guard.py; ci/README.md, "Baseline governance", explains them.
#
# Environment:
#   BASE_REF           the base branch ref to compare with                      (default origin/main)
#                      The checkout needs its history (actions/checkout fetch-depth: 0): a shallow
#                      one without the merge base fails here instead of passing blind.
#   BASELINE_ACCEPTED  exactly `true` turns every finding into a printed ACCEPTED line (exit 0). The
#                      workflow sets it from the PR label `baseline-accepted` through `env:` (never
#                      interpolated into a run: script). Anything else (empty, false, True, 1) means no.
#
# Exit: 0 nothing weaker (or accepted), 1 something weaker, 2 cannot compare (no git, no such ref, no
# merge base, unreadable file). Plain bash; python3 (standard library) and git.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
tool="$root/scripts/ci/baseline_guard.py"
base_ref=${BASE_REF:-origin/main}
args=()
if [ "${BASELINE_ACCEPTED:-}" = "true" ]; then
  args+=(--accepted)
fi

cannot() {
  echo "baseline-guard: $*" >&2
  exit 2
}

git rev-parse --is-inside-work-tree >/dev/null 2>&1 || cannot "not inside a git work tree (the base branch cannot be read)"
git rev-parse --verify --quiet "${base_ref}^{commit}" >/dev/null || cannot "BASE_REF '${base_ref}' is not a commit here (fetch it; in Actions use actions/checkout with fetch-depth: 0)"
base=$(git merge-base "$base_ref" HEAD 2>/dev/null) || cannot "no merge base of '${base_ref}' and HEAD (a shallow checkout? use fetch-depth: 0)"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/base" "$work/head"

# the base side: the committed files at the merge base (flat directory; a nested file is refused)
while IFS= read -r path; do
  [ -n "$path" ] || continue
  name=${path#ci/baselines/}
  case "$name" in */*) cannot "nested baseline file '${path}' (the guard reads ci/baselines/<file> only)" ;; esac
  git show "${base}:${path}" >"$work/base/$name"
done < <(git ls-tree -r --name-only "$base" -- ci/baselines)

# the head side: the working tree, so an uncommitted refresh is checked as well
if [ -d ci/baselines ]; then
  for f in ci/baselines/*; do
    [ -f "$f" ] || continue
    cp "$f" "$work/head/$(basename "$f")"
  done
fi

echo "baseline-guard: ci/baselines at HEAD against ${base_ref} (merge base ${base:0:12})"
rc=0
python3 -I "$tool" guard ${args[@]+"${args[@]}"} "$work/base" "$work/head" || rc=$?
exit "$rc"
