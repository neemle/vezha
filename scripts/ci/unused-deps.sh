#!/usr/bin/env bash
# Unused-dependency report with cargo-machete (VEZHA-244). REPORT ONLY: findings never fail it.
#
#   unused-deps.sh
#
# Runs `cargo-machete` (taken from PATH; this script installs nothing, the workflow job does, pinned
# with --locked) in rust-backend/ and in agent/, one scan per workspace root, and prints one table
# of what it reports: root, crate, dependency, manifest. The last line is always
# `unused-deps: N findings (report-only)`. When GITHUB_STEP_SUMMARY is set the same table is
# appended to it as Markdown.
#
# Exit status:
#   0  both scans ran (machete exits 0 with nothing found, 1 with findings: both are fine here),
#      whatever they found; findings are a report, not a gate (promote it later: ci/README.md)
#   2  machete itself could not do its job: not on PATH, it crashed or was killed (any status other
#      than 0 or 1), or it exited 1 but printed nothing this script can read as a finding (a changed
#      output format would otherwise look like a clean run). A broken tool must be visible; the job
#      step is continue-on-error, so it is visible without failing CI.
#
# What machete is: a source-text scan, not a compile. A dependency is reported when its crate name
# (dashes as underscores) appears nowhere in the crate's *.rs files. It therefore (a) sees every
# cfg-gated mention, whatever the target (scrap for macOS is found in agent/src/vnc/capture.rs even
# on Linux), and (b) misses a crate that only generated code uses (tonic-prost, prost behind
# tonic::include_proto!, build-dependencies): those are false positives, and are listed in
# ci/README.md ("Unused dependencies (report only)") with the reason. Not run with
# --with-metadata: that needs `cargo metadata` and may rewrite Cargo.lock files.
#
# Needs bash, awk and the cargo-machete binary. ci/baselines/ is deliberately not involved.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
roots=(rust-backend agent)

if ! command -v cargo-machete >/dev/null 2>&1; then
  echo "unused-deps: cargo-machete is not on PATH (cargo install cargo-machete --locked --version <pinned>)" >&2
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    echo "### Unused dependencies (report only)" >>"$GITHUB_STEP_SUMMARY" || true
    echo "cargo-machete is not on PATH: nothing was scanned." >>"$GITHUB_STEP_SUMMARY" || true
  fi
  exit 2
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# parse FILE: the machete report on stdin as TSV lines `crate<TAB>manifest<TAB>dependency`.
#   crate -- ./path/Cargo.toml:        header of a crate with findings
#   <TAB>dependency                    one unused dependency of it
# Everything else (the banner, the hint text, `Done!`) is ignored. Names are checked against the
# characters crate names have, so nothing odd reaches the table or the Markdown summary.
parse() {
  awk '
    { sub(/\r$/, "") }
    /^[^ \t][^ \t]* -- .*:$/ {
      name = $1
      manifest = $0; sub(/^[^ \t]+ -- /, "", manifest); sub(/:$/, "", manifest)
      if (name ~ /^[A-Za-z0-9_.-]+$/ && manifest ~ /^[A-Za-z0-9_.\/-]+$/) cur = name; else cur = ""
      next
    }
    /^[ \t]+[A-Za-z0-9_-]+[ \t]*$/ {
      if (cur == "") next
      dep = $0; gsub(/[ \t]/, "", dep)
      print cur "\t" manifest "\t" dep
      next
    }
    /^[^ \t]/ { cur = "" }
  '
}

failed=0
total=0
: >"$work/rows"
for r in "${roots[@]}"; do
  if [ ! -f "$root/$r/Cargo.toml" ]; then
    echo "unused-deps: $r/Cargo.toml not found (nothing to scan there)" >&2
    failed=$((failed + 1))
    continue
  fi
  rc=0
  (cd "$root/$r" && cargo-machete) >"$work/$r.out" 2>"$work/$r.err" || rc=$?
  parse <"$work/$r.out" >"$work/$r.tsv"
  n=$(wc -l <"$work/$r.tsv" | tr -d ' ')
  if [ "$rc" -ne 0 ] && [ "$rc" -ne 1 ]; then
    echo "unused-deps: $r: cargo-machete failed (exit $rc); its output follows" >&2
    tail -n 20 "$work/$r.err" >&2 || true
    tail -n 20 "$work/$r.out" >&2 || true
    failed=$((failed + 1))
    continue
  fi
  if [ "$rc" -eq 1 ] && [ "$n" -eq 0 ]; then
    echo "unused-deps: $r: cargo-machete exited 1 but no finding could be read from its output (format changed?); the output follows" >&2
    tail -n 20 "$work/$r.out" >&2 || true
    failed=$((failed + 1))
    continue
  fi
  while IFS=$'\t' read -r crate manifest dep; do
    printf '%s\t%s\t%s\t%s\n' "$r" "$crate" "$dep" "$manifest" >>"$work/rows"
  done <"$work/$r.tsv"
  total=$((total + n))
done

echo "unused-deps: cargo-machete $(cargo-machete --version 2>/dev/null | head -n 1 || true), roots: ${roots[*]}"
if [ "$total" -gt 0 ]; then
  {
    printf '%-13s %-14s %-18s %s\n' ROOT CRATE DEPENDENCY MANIFEST
    while IFS=$'\t' read -r r crate dep manifest; do
      printf '%-13s %-14s %-18s %s\n' "$r" "$crate" "$dep" "$r/${manifest#./}"
    done <"$work/rows"
  }
fi

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "### Unused dependencies (report only)"
    echo
    if [ "$total" -gt 0 ]; then
      echo "| Root | Crate | Dependency | Manifest |"
      echo "|------|-------|------------|----------|"
      while IFS=$'\t' read -r r crate dep manifest; do
        echo "| $r | $crate | \`$dep\` | \`$r/${manifest#./}\` |"
      done <"$work/rows"
    else
      echo "cargo-machete reported nothing."
    fi
    echo
    echo "$total findings (report-only). Known false positives (generated code) are explained in ci/README.md."
    if [ "$failed" -gt 0 ]; then
      echo
      echo "**$failed root(s) could not be scanned: see the step log.**"
    fi
  } >>"$GITHUB_STEP_SUMMARY" || true
fi

echo "unused-deps: $total findings (report-only)"
if [ "$failed" -gt 0 ]; then
  echo "unused-deps: $failed root(s) could not be scanned: exit 2" >&2
  exit 2
fi
exit 0
