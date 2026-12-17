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
# and crate) passes: the move-invariant refresh that VEZHA-33..39 need. ci/arch/baseline.txt (the architecture gate,
# VEZHA-39 A2) is read too, with the strict rule: no new (rule, file) group and no higher count (a move is a new
# violation there). So is ci/arch/architecture.toml (the CONFIG of that gate, VEZHA-39 A2 TL fix): it may only get
# stricter (no rule made informational, no higher size limit, no wider SQL adapter globs, no new edge, allowance,
# ignore or test glob, no forbid dropped or narrowed). The rules are in
# scripts/ci/baseline_guard.py; ci/README.md, "Baseline governance", explains them.
#
# Environment:
#   BASE_REF           the base branch ref to compare with                      (default origin/main)
#                      The checkout needs its history (actions/checkout fetch-depth: 0): a shallow
#                      one without the merge base fails here instead of passing blind.
#   BASELINE_TREE      the tree to check (its ci/baselines and its git history)    (default: this script's tree)
#                      The pull-request job runs the script from a checkout of the BASE commit and points this at
#                      the pull request's checkout, so the rules are the base branch's, not the pull request's.
#   BASELINE_ACCEPTED  exactly `true` turns every finding into a printed ACCEPTED line (exit 0). The
#                      workflow sets it from the PR label `baseline-accepted` through `env:` (never
#                      interpolated into a run: script). Anything else (empty, false, True, 1) means no.
#
# Exit: 0 nothing weaker (or accepted), 1 something weaker, 2 cannot compare (no git, no such ref, no
# merge base, unreadable file). Plain bash; python3 (standard library) and git.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
# The guard CODE is the one this script sits in (root); the TREE it checks is BASELINE_TREE (default: the same
# directory). In the pull-request job the code comes from a checkout of the BASE commit (`base/`) and the tree is
# the pull request's own (the workspace), so a pull request that edits baseline-guard.sh, baseline_guard.py or the
# job together with the baselines is still judged by the base branch's rules (VEZHA-184 QA fix).
tree=${BASELINE_TREE:-$root}
[ -d "$tree" ] || { echo "baseline-guard: BASELINE_TREE '${tree}' is not a directory" >&2; exit 2; }
tree=$(cd "$tree" && pwd)
cd "$tree"
tool="$root/scripts/ci/baseline_guard.py"
[ -f "$tool" ] || { echo "baseline-guard: ${tool} is missing" >&2; exit 2; }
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

# the architecture baseline (VEZHA-39 A2 QA fix): ci/arch/baseline.txt is handed to the guard as arch-baseline.txt (a
# pull request may not RAISE it: no new (rule, file) group and no higher count; see baseline_guard.py). A base without
# the file (the change that introduces it) compares with nothing. The name is reserved: ci/baselines may not hold it.
arch_name=arch-baseline.txt
if [ -e "$work/base/$arch_name" ]; then cannot "ci/baselines/$arch_name exists on the base: the name is reserved for ci/arch/baseline.txt"; fi
if git cat-file -e "${base}:ci/arch/baseline.txt" 2>/dev/null; then
  git show "${base}:ci/arch/baseline.txt" >"$work/base/$arch_name"
fi
# the architecture config (VEZHA-39 A2 TL fix, finding 1): ci/arch/architecture.toml is handed over as arch-config.toml
# (kind arch-config in baseline_guard.py: it may only get stricter). Same rules as above: reserved name, a base without
# the file compares with nothing.
config_name=arch-config.toml
if [ -e "$work/base/$config_name" ]; then cannot "ci/baselines/$config_name exists on the base: the name is reserved for ci/arch/architecture.toml"; fi
if git cat-file -e "${base}:ci/arch/architecture.toml" 2>/dev/null; then
  git show "${base}:ci/arch/architecture.toml" >"$work/base/$config_name"
fi

# the raw-SQL guard of the compiler (S-RAW-0c): ci/sql-lint/* is handed over under reserved names (kinds sql-config, sql-list,
# sql-inventory in baseline_guard.py: a path that stops being disallowed, a new allow-list line, an entry point declared safe are weaker).
# The pin ci/baselines/sql-lint.txt travels with the other baselines (kind arch: no new group, no higher count).
sql_files="clippy.toml:sql-lint-config.toml uncompiled-allow.txt:sql-lint-uncompiled.txt compiled-data-allow.txt:sql-lint-data.txt inventory.txt:sql-lint-inventory.txt"
for pair in $sql_files; do
  src=${pair%%:*}
  dst=${pair##*:}
  if [ -e "$work/base/$dst" ]; then cannot "ci/baselines/$dst exists on the base: the name is reserved for ci/sql-lint/$src"; fi
  if git cat-file -e "${base}:ci/sql-lint/$src" 2>/dev/null; then
    git show "${base}:ci/sql-lint/$src" >"$work/base/$dst"
  fi
done
# the released migration hashes (VEZHA-29 S-RAW-1b, QF-7): the list of every migration file of the Postgres adapter with its length and hash is
# handed over as migration-hashes.txt (kind migration-hashes in baseline_guard.py: APPEND-ONLY, a line of the base that changed or went is a
# released migration that was edited). Same rules: reserved name, a base without the file compares with nothing.
hashes_name=migration-hashes.txt
hashes_path=rust-backend/crates/vezha-adapter-postgres/migrations/released-hashes.txt
if [ -e "$work/base/$hashes_name" ]; then cannot "ci/baselines/$hashes_name exists on the base: the name is reserved for $hashes_path"; fi
if git cat-file -e "${base}:${hashes_path}" 2>/dev/null; then
  git show "${base}:${hashes_path}" >"$work/base/$hashes_name"
fi

# the head side: the working tree, so an uncommitted refresh is checked as well
if [ -d ci/baselines ]; then
  for f in ci/baselines/*; do
    [ -f "$f" ] || continue
    if [ "$(basename "$f")" = "$arch_name" ]; then cannot "ci/baselines/$arch_name exists: the name is reserved for ci/arch/baseline.txt"; fi
    if [ "$(basename "$f")" = "$config_name" ]; then cannot "ci/baselines/$config_name exists: the name is reserved for ci/arch/architecture.toml"; fi
    if [ "$(basename "$f")" = "$hashes_name" ]; then cannot "ci/baselines/$hashes_name exists: the name is reserved for $hashes_path"; fi
    cp "$f" "$work/head/$(basename "$f")"
  done
fi
for pair in $sql_files; do
  src=${pair%%:*}
  dst=${pair##*:}
  if [ -e "$work/head/$dst" ]; then cannot "ci/baselines/$dst exists: the name is reserved for ci/sql-lint/$src"; fi
  if [ -f "ci/sql-lint/$src" ]; then cp "ci/sql-lint/$src" "$work/head/$dst"; fi
done
if [ -f "$hashes_path" ]; then
  cp "$hashes_path" "$work/head/$hashes_name"
fi
if [ -f ci/arch/baseline.txt ]; then
  cp ci/arch/baseline.txt "$work/head/$arch_name"
fi
if [ -f ci/arch/architecture.toml ]; then
  cp ci/arch/architecture.toml "$work/head/$config_name"
fi

# S-RAW-0e (QA finding 7 of round 3): the GUARD CODE and the DEPENDENCY SET are judged too. A pull request that edits a guard script, the scan
# of the architecture checker, a canary or ci/sql-lint/**, that adds a dependency to a Cargo manifest of the backend / the agent / the checker, or
# that adds a Cargo.lock package from a git repository, another registry or a path, changes what the gates MEAN without any baseline moving.
# Three reserved names are handed to baseline_guard.py (kinds guard-paths, cargo-manifests, cargo-locks); every finding is accepted by the
# label `baseline-accepted` like the others.
for reserved in guard-paths.txt cargo-manifests.txt cargo-locks.txt; do
  if [ -e "$work/base/$reserved" ] || [ -e "$work/head/$reserved" ]; then cannot "ci/baselines/$reserved exists: the name is reserved for the PR guard"; fi
done
guard_specs=(
  'scripts/ci/check-*' scripts/ci/sql_lint.py scripts/ci/test_sql_lint_fake.py 'scripts/ci/test-check-sql-lint*' scripts/ci/baseline.py
  scripts/ci/baseline_guard.py scripts/ci/baseline-guard.sh scripts/ci/test-baseline-guard.sh scripts/ci/arch-gate.sh 'scripts/ci/test-arch-gate*'
  ci/sql-lint tools/arch-check/src tools/arch-check/Cargo.toml tools/arch-check/Cargo.lock
  # S-RAW-12d (QF-3 of the S-RAW-12c QA): the plain-tier scan of the readers that leave an answer unread (the text layer of the guard) and the
  # contract test of the one reader are guard code too: gutting them leaves the number of tests unchanged and every other gate green
  rust-backend/crates/vezha-adapter-postgres/tests/get_result_on_writes.rs rust-backend/crates/vezha-adapter-postgres/tests/first_row_contract.rs
  # S-RAW-12e (QF-3 of the S-RAW-12d QA): the runners that PROVE the scan and the corpus (the mutants of the text scan, the proof of the `manual:` rows of the
  # corpus) are guard code too: the QA gutted test-get-result-scan-mutants.sh to `exit 0` and the guard answered rc 0 with no finding. Any sibling script
  # `test-get-result-*` is judged, a new one included
  'scripts/ci/test-get-result-*'
)
: >"$work/base/guard-paths.txt"
{ git diff --name-only "$base" -- "${guard_specs[@]}"; git ls-files --others --exclude-standard -- "${guard_specs[@]}"; } | sort -u >"$work/head/guard-paths.txt"
cargo_pattern='^(rust-backend|agent|tools/arch-check)/(.*/)?Cargo\.(toml|lock)$'
cargo_skip='^tools/arch-check/(fixtures|qa)/'
: >"$work/base/cargo-manifests.txt"
: >"$work/base/cargo-locks.txt"
: >"$work/head/cargo-manifests.txt"
: >"$work/head/cargo-locks.txt"
while IFS= read -r path; do
  [ -n "$path" ] || continue
  case "$path" in *Cargo.toml) out=cargo-manifests.txt ;; *) out=cargo-locks.txt ;; esac
  { printf '### %s\n' "$path"; git show "${base}:${path}"; printf '\n'; } >>"$work/base/$out"
done < <(git ls-tree -r --name-only "$base" | grep -E "$cargo_pattern" | grep -Ev "$cargo_skip" | sort)
while IFS= read -r path; do
  [ -n "$path" ] && [ -f "$path" ] || continue
  case "$path" in *Cargo.toml) out=cargo-manifests.txt ;; *) out=cargo-locks.txt ;; esac
  { printf '### %s\n' "$path"; cat "$path"; printf '\n'; } >>"$work/head/$out"
done < <({ git ls-files; git ls-files --others --exclude-standard; } | sort -u | grep -E "$cargo_pattern" | grep -Ev "$cargo_skip")

echo "baseline-guard: ci/baselines at HEAD against ${base_ref} (merge base ${base:0:12})"
rc=0
python3 -I "$tool" guard ${args[@]+"${args[@]}"} "$work/base" "$work/head" || rc=$?

# The wire conformance frames (VEZHA-59 M5b): a frame of proto/conformance that changed or disappeared since the merge base
# needs a new proto/CONTRACT_VERSION and a new row in proto/conformance/CHANGES.md. This job has the history the check needs
# (the Rust jobs are shallow and skip it); the label above does not accept it (CHANGES.md is the record). A base without
# the script (the change that introduces it) has nothing to compare. A tree WITHOUT the directory is compared like any
# other (VEZHA-59 M5c, Q4): deleting every frame is the largest wire change there is, and the guard fails it when the base
# has frames (it skips only where the base has none, that is where the change introduces them). The base is passed
# explicitly, so the guard never falls back to a shallow clone's previous commit here.
conf_guard="$root/scripts/ci/check-conformance-changes.sh"
if [ -f "$conf_guard" ]; then
  conf_rc=0
  bash "$conf_guard" --repo "$tree" --base "$base" || conf_rc=$?
  if [ "$conf_rc" -ne 0 ] && [ "$rc" -eq 0 ]; then rc=$conf_rc; fi
fi
exit "$rc"
