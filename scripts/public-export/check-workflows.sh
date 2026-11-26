#!/usr/bin/env bash
# Validator of the public client repository's GitHub workflows (offline, python3 standard library only).
#
#   check-workflows.sh [--workflows DIR] [--known-pins DIR] [-q]
#
#   --workflows DIR   directory of *.yml workflows to check. Default: .github/workflows when it exists
#                     (the public repository), else ci/public-export/workflows (the drafts in the private
#                     repository, which are NOT active there).
#   --known-pins DIR  directory whose workflows' pinned `uses:` lines are the already-verified pins; a pin
#                     of the checked workflows that none of them uses is a WARN (default: .github/workflows
#                     when it is a different directory from --workflows, i.e. in the private repository).
#   -q                print only the summary
#
# The rules (W01..W22, Y00) are listed at the top of check_workflows.py (W16..W22: tag against the agent
# version, release gating through the API, per-binary .sig consistency or the UNSIGNED-RELEASE marker, a
# verified Dependabot exemption, xsfx packing, no paths filter, the event in the concurrency group): unpinned or comment-less
# actions, pull_request_target / workflow_run, a top-level permission that is not read-only, a secret on a
# pull_request trigger or outside a protected environment, a ${{ }} expression inside a run: script, a job
# without timeout-minutes, checkout that keeps its token, self-hosted or paid runners, curl|sh, missing
# concurrency, double push+PR runs, write permission outside the single tag-triggered job, a tag guard
# that is not a numeric vMAJOR.MINOR.PATCH test. It reads a restricted block-style YAML subset and fails
# closed on anything else. scripts/public-export/test-public-workflows.sh plants one failure per rule.
#
# Exit 0 = no FAIL finding, 1 = at least one, 2 = usage or setup error. Needs bash and python3 (>= 3.8).
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)

wdir=""
known=""
known_given=0
quiet=()
while [ $# -gt 0 ]; do
  case "$1" in
    --workflows) shift; [ $# -gt 0 ] || { echo "check-workflows: --workflows needs a directory" >&2; exit 2; }; wdir=$1 ;;
    --known-pins) shift; [ $# -gt 0 ] || { echo "check-workflows: --known-pins needs a directory" >&2; exit 2; }; known=$1; known_given=1 ;;
    -q) quiet=(-q) ;;
    -h | --help) sed -n '2,/^# Exit 0/p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2 ;;
    *) echo "check-workflows: unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

if [ -z "$wdir" ]; then
  if [ -d "$root/.github/workflows" ]; then wdir="$root/.github/workflows"; else wdir="$root/ci/public-export/workflows"; fi
fi
if [ "$known_given" = 0 ] && [ -d "$root/.github/workflows" ] && [ "$(cd "$wdir" 2>/dev/null && pwd)" != "$(cd "$root/.github/workflows" && pwd)" ]; then
  known="$root/.github/workflows"
fi

py=""
for c in python3 python; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' >/dev/null 2>&1; then py=$c; break; fi
done
[ -n "$py" ] || { echo "check-workflows: python3 >= 3.8 is required" >&2; exit 2; }

args=(--workflows "$wdir")
[ -z "$known" ] || args+=(--known-pins "$known")
exec "$py" "$here/check_workflows.py" "${args[@]}" ${quiet[@]+"${quiet[@]}"}
