#!/usr/bin/env bash
# Guard: no file hard-codes a Rust version that differs from ci/RUST_VERSION (VEZHA-190).
#
#   check-toolchain-pin.sh
#
# ci/RUST_VERSION is the single source of the toolchain. The workflows read it
# (scripts/ci/rust-version.sh); the Dockerfiles and the README stack table cannot run a script,
# so they keep a literal (`rust:1.100-alpine`, `ARG RUST_VERSION=1.100`, `Rust 1.100`) and this
# guard fails when one of them is not the same version:
#
#   1. every Rust version literal in .github/workflows/*.yml, Dockerfile*, docker/Dockerfile*
#      and README.md (`rust:1.x`, `RUST_VERSION=1.x`, `rust-toolchain@1.x`, `toolchain: 1.x`,
#      `Rust 1.x`) must equal ci/RUST_VERSION: MAJOR.MINOR.PATCH literals the full version,
#      MAJOR.MINOR literals (the Docker tags, the patch floats) its MAJOR.MINOR;
#   2. every `uses: dtolnay/rust-toolchain@<ref>` step of a workflow must get the version from
#      the `rust-version` step (`toolchain: ${{ steps.rust-version.outputs.version }}`), and its
#      ref must not select a toolchain itself (`@1.100.0`, `@stable`, ...: the ref of that action
#      is a branch that names the toolchain, a second source of the version).
#
# Fails closed: no file to scan, or no version literal found at all, is an error. Exit 0 and a
# summary line otherwise. Needs bash, grep and awk only (the Linux runner, a Linux container).
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"

full=$(bash scripts/ci/rust-version.sh)
minor=${full%.*}

status=0
report() {
  echo "check-toolchain-pin: $*" >&2
  status=1
}

files=()
for f in .github/workflows/*.yml .github/workflows/*.yaml Dockerfile Dockerfile.* docker/Dockerfile* README.md; do
  if [ -f "$f" ]; then
    files+=("$f")
  fi
done
if [ "${#files[@]}" -eq 0 ]; then
  report "no workflow, Dockerfile or README.md found under $root (nothing was checked)"
  exit 1
fi

# 1. version literals
pattern='(rust:|RUST_VERSION=|rust-toolchain@|toolchain: *|Rust )1\.[0-9]+(\.[0-9]+)?'
checked=0
while IFS= read -r hit; do
  [ -n "$hit" ] || continue
  loc=$(printf '%s' "$hit" | cut -d: -f1,2)
  ver=$(printf '%s' "$hit" | grep -oE '1\.[0-9]+(\.[0-9]+)?$')
  if [[ $ver =~ ^1\.[0-9]+\.[0-9]+$ ]]; then
    want=$full
  else
    want=$minor
  fi
  checked=$((checked + 1))
  if [ "$ver" != "$want" ]; then
    report "$loc: Rust $ver, but ci/RUST_VERSION is $full (expected $want here)"
  fi
done < <(grep -noE "$pattern" "${files[@]}" /dev/null || true)
if [ "$checked" -eq 0 ]; then
  report "no Rust version literal found in ${#files[@]} files (nothing was checked; was the format changed?)"
fi

# 2. the dtolnay/rust-toolchain steps of the workflows
steps=0
for f in .github/workflows/*.yml .github/workflows/*.yaml; do
  [ -f "$f" ] || continue
  out=$(awk -v F="$f" '
    function flush() {
      if (need) { printf "%s:%d: dtolnay/rust-toolchain step without toolchain: ${{ steps.rust-version.outputs.version }}\n", F, ln; bad = 1 }
      need = 0
    }
    /^[[:space:]]*-[[:space:]]/ { flush() }
    /uses:[[:space:]]*dtolnay\/rust-toolchain@/ {
      ref = $0
      sub(/.*rust-toolchain@/, "", ref)
      sub(/[[:space:]#].*$/, "", ref)
      n++
      if (ref ~ /^(stable|beta|nightly|1\.[0-9]+(\.[0-9]+)?)$/) {
        printf "%s:%d: dtolnay/rust-toolchain@%s selects the toolchain by its ref (use a revision and the toolchain input)\n", F, NR, ref
        bad = 1
      }
      need = 1; ln = NR
    }
    /toolchain:[[:space:]]*[$][{][{][[:space:]]*steps[.]rust-version[.]outputs[.]version[[:space:]]*[}][}]/ { need = 0 }
    END { flush(); print "STEPS " n + 0; exit bad }
  ' "$f") && rc=0 || rc=$?
  steps=$((steps + $(printf '%s\n' "$out" | sed -n 's/^STEPS //p')))
  if [ "$rc" -ne 0 ]; then
    printf '%s\n' "$out" | grep -v '^STEPS ' | while IFS= read -r line; do echo "check-toolchain-pin: $line" >&2; done
    status=1
  fi
done

if [ "$status" -ne 0 ]; then
  echo "check-toolchain-pin: FAILED (ci/RUST_VERSION is $full)" >&2
  exit 1
fi
echo "check-toolchain-pin: OK: $checked version literals in ${#files[@]} files agree with ci/RUST_VERSION ($full); $steps dtolnay/rust-toolchain steps read it"
