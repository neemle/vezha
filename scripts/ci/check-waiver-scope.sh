#!/usr/bin/env bash
# Check that the SCOPE claim of every audit waiver is true (VEZHA-224 / VEZHA-191 QA finding F1).
#
#   check-waiver-scope.sh [BASELINE [CARGO.LOCK [CARGO.TOML]]]
#
# Defaults: ci/baselines/audit-agent.txt, agent/Cargo.lock, agent/Cargo.toml. A waiver says in prose where its
# crate is compiled ("Windows only"); the audit gate keys on (RUSTSEC id, crate) and cannot see that. Each waiver
# therefore carries a machine-readable `# Scope-targets:` line (format: scripts/ci/baseline.py parse_scope_targets):
# the shipped target triples where the crate is EXPECTED to be in the dependency graph, or `none`, optionally with
# `; features=<list>` (the features of the shipped builds, `enigo` for the agent). For every waiver crate and
# every shipped target (SHIPPED_TARGETS below) this runs
#
#   cargo tree --locked [--features F] --target <triple> -i <crate>@<version> --manifest-path <CARGO.TOML>
#
# (the version is the one in Cargo.lock; two versions, or none, fail: the claim cannot be checked) and FAILS when
#   - the crate is in a target the waiver does not declare (the reachability reasoning does not cover it), or
#   - the crate is absent from a declared target (stale waiver: fix the advisory entry or the claim), or
#   - a waiver has no Scope-targets / a malformed one / a triple that is not a shipped target, or
#   - cargo tree fails (no network, lockfile out of date): the gate fails closed, never reads that as "absent", or
#   - a workflow names a target triple that is not in SHIPPED_TARGETS (a new shipped target must be scope-checked).
# `cargo` is looked up on PATH, so a fake `cargo` makes it injectable: scripts/ci/test-waiver-scope.sh runs this
# script against canned cargo tree output (no network, no compile). Real runs need network (cargo tree fetches
# the crates of every target) and the pinned toolchain; the agent's cfg(windows) crates are resolved, not built.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

# The targets the agent is built or may be built for: the four of ci.yml / release.yml (x86_64 linux musl, both
# macOS, windows msvc) and the usual neighbours (linux gnu, aarch64 linux, windows gnu) a Docker or cross build
# can pick. A workflow that names another triple fails this script until the list (and the waivers) are reviewed.
SHIPPED_TARGETS=(
  x86_64-unknown-linux-gnu
  aarch64-unknown-linux-gnu
  x86_64-unknown-linux-musl
  aarch64-unknown-linux-musl
  x86_64-pc-windows-msvc
  x86_64-pc-windows-gnu
  x86_64-apple-darwin
  aarch64-apple-darwin
)

root=$(cd "$(dirname "$0")/../.." && pwd)
tool="$root/scripts/ci/baseline.py"
baseline=${1:-$root/ci/baselines/audit-agent.txt}
lock=${2:-$root/agent/Cargo.lock}
manifest=${3:-$root/agent/Cargo.toml}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
status=0

# Drift guard: every target triple a workflow mentions must be in the list above.
if [ -d "$root/.github/workflows" ]; then
  triples=$(grep -h -o -E '\b(x86_64|aarch64|i686|armv7[a-z]*|riscv64[a-z0-9]*)-(unknown-linux-(gnu|musl)[a-z]*|apple-darwin|pc-windows-(msvc|gnu))\b' \
    "$root"/.github/workflows/*.yml 2>/dev/null | sort -u || true)
  for triple in $triples; do
    known=0
    for shipped in "${SHIPPED_TARGETS[@]}"; do [ "$shipped" = "$triple" ] && known=1; done
    if [ "$known" -eq 0 ]; then
      echo "FAIL: a workflow names the target ${triple}, which is not in SHIPPED_TARGETS of scripts/ci/check-waiver-scope.sh: add it and re-check every waiver's Scope-targets" >&2
      status=1
    fi
  done
fi

if ! python3 -I "$tool" scope-plan "$baseline" "$lock" "${SHIPPED_TARGETS[@]}" >"$work/plan.tsv"; then
  echo "check-waiver-scope: FAIL: the waiver scope declarations are not usable (above)" >&2
  exit 1
fi

: >"$work/results.tsv"
while IFS=$'\t' read -r waiver crate version features declared; do
  for target in "${SHIPPED_TARGETS[@]}"; do
    # no-dev: only the dependencies of the SHIPPED binary count. The dev-dependencies of the root package (the IronRDP
    # crates of the RDP tests, VEZHA-26 R1) are compiled for tests only and would otherwise put every RDP-stack crate
    # (heapless, rsa, ...) into the graph of every target.
    args=(tree --locked -e no-dev)
    [ "$features" != "-" ] && args+=(--features "$features")
    args+=(--target "$target" -i "${crate}@${version}" --manifest-path "$manifest")
    rc=0
    cargo "${args[@]}" >"$work/tree.out" 2>"$work/tree.err" || rc=$?
    if [ "$rc" -ne 0 ]; then
      tail -n 15 "$work/tree.err" >&2
      echo "check-waiver-scope: FAIL: cargo tree for ${crate}@${version} on ${target} exited ${rc} (no network / lockfile out of date?): not read as 'absent'" >&2
      exit 1
    fi
    # present when a root line `<crate> v<version>` is printed ("warning: nothing to print." goes to stderr)
    if awk -v c="$crate" -v v="v${version}" '$1 == c && $2 == v { found = 1 } END { exit !found }' "$work/tree.out"; then
      printf '%s\t%s\t%s\t1\n' "$crate" "$version" "$target" >>"$work/results.tsv"
    else
      printf '%s\t%s\t%s\t0\n' "$crate" "$version" "$target" >>"$work/results.tsv"
    fi
  done
done <"$work/plan.tsv"

python3 -I "$tool" scope-compare "$work/plan.tsv" "$work/results.tsv" "${SHIPPED_TARGETS[@]}" || status=1
exit "$status"
