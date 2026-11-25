#!/usr/bin/env bash
# One-line check (VEZHA-184, F10/F11): the Rust image tag of the three Dockerfiles that BUILD Rust
# has the same major.minor as ci/RUST_VERSION.
#
#   check-rust-version.sh
#
# Files: Dockerfile.production, docker/Dockerfile.agent-linux, Dockerfile.tests. Each must have at
# least one rust FROM line and every such tag must be major.minor-equal to ci/RUST_VERSION
# (`1.100`, `1.100.3` and `${RUST_VERSION}` resolved from the file's `ARG RUST_VERSION=1.100` all
# match 1.100.0; the patch floats in the Docker tags, so only major.minor is compared).
#
# A rust FROM line is read in any case (`from`), with `--platform=...` flags, with a registry prefix
# (`docker.io/library/rust:`; any mirror whose last path component is `rust`) and with an ARG-built
# reference (`rust:${V}-alpine`, `rust:$V`, `rust:${V:-1.100}`, `FROM ${IMAGE}` with `ARG IMAGE=rust:1.100`).
# An untagged or digest-only `rust` image is not a pinned version and fails. (VEZHA-184 QA fix: the first
# version read only the literal `FROM rust:<tag>` and so missed the spellings above.)
#
# check-toolchain-pin.sh (VEZHA-190) already scans EVERY Dockerfile, workflow and README row for a
# version literal; this is the narrow, named check the TL review asked for. It fails closed where
# that scan is silent: a missing file, a file with NO recognisable rust FROM line (a base-image change
# would otherwise drop the pin without a sound), an ARG-built reference whose ARG has no value.
# check-ci-guards.sh runs it (every Rust job runs that through setup-rust.sh). Self-test:
# test-check-rust-version.sh.
#
# Needs bash (3.2 is enough), grep, sed and cut only (the Linux runner, a Linux container). Exit 0 and a
# summary line, or 1 with one line per mismatch.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"

full=$(bash scripts/ci/rust-version.sh)
want=${full%.*}

status=0
report() {
  echo "check-rust-version: $*" >&2
  status=1
}

text=""
# the default of `ARG NAME=value` (quotes dropped; the first assignment wins: a global ARG precedes the first FROM)
argval() { # argval NAME: prints the default, returns 1 when the Dockerfile gives none
  local v
  v=$(printf '%s\n' "$text" | sed -n -E "s/^[[:space:]]*[Aa][Rr][Gg][[:space:]]+$1=[\"']?([^\"'[:space:]]*)[\"']?[[:space:]]*\$/\\1/p" | head -n 1)
  [ -n "$v" ] || return 1
  printf '%s' "$v"
}

# expand $NAME, ${NAME} and ${NAME:-default} of an image reference from the ARG defaults. Sets $expanded;
# on failure (return 1) $unresolved names the ARG that has no value.
re_braced='\$\{([A-Za-z_][A-Za-z0-9_]*)(:-([^}]*))?\}'
re_plain='\$([A-Za-z_][A-Za-z0-9_]*)'
expanded=""
unresolved=""
expand() {
  local s=$1 n=0 name dflt whole val
  unresolved=""
  while [[ $s == *'$'* ]]; do
    n=$((n + 1))
    if [ "$n" -gt 8 ]; then unresolved="(nested too deeply)"; expanded=$s; return 1; fi
    if [[ $s =~ $re_braced ]]; then
      whole=${BASH_REMATCH[0]}
      name=${BASH_REMATCH[1]}
      dflt=${BASH_REMATCH[3]:-}
    elif [[ $s =~ $re_plain ]]; then
      whole=${BASH_REMATCH[0]}
      name=${BASH_REMATCH[1]}
      dflt=""
    else
      unresolved=$s
      expanded=$s
      return 1
    fi
    val=$(argval "$name") || val=""
    [ -n "$val" ] || val=$dflt
    if [ -z "$val" ]; then unresolved=$name; expanded=$s; return 1; fi
    s=${s/"$whole"/$val}
  done
  expanded=$s
}

checked=0
for f in Dockerfile.production docker/Dockerfile.agent-linux Dockerfile.tests; do
  if [ ! -f "$f" ]; then
    report "$f is missing (nothing was checked there)"
    continue
  fi
  text=$(tr -d '\r' <"$f")
  # the image reference of every FROM line, whatever the case of the keyword and with or without `--platform=...` flags
  refs=$(printf '%s\n' "$text" | sed -n -E 's/^[[:space:]]*[Ff][Rr][Oo][Mm][[:space:]]+(--[^[:space:]]+[[:space:]]+)*([^[:space:]]+).*$/\2/p')
  found=0
  while IFS= read -r ref; do
    [ -n "$ref" ] || continue
    orig=$ref
    if [[ $ref == *'$'* ]]; then
      if ! expand "$ref"; then
        # a reference that cannot be expanded may still be the Rust image (`FROM rust:${V}` with no ARG V) or a
        # stage / another image built from an ARG with no value: only the former is this check's business
        case "$ref" in
          rust:* | */rust:* | rust@* | */rust@*)
            found=$((found + 1))
            report "$f: FROM $orig but no 'ARG ${unresolved}=<version>' line gives '${unresolved}' a value"
            ;;
        esac
        continue
      fi
      ref=$expanded
    fi
    # Docker Hub spellings and mirrors: the image name is the last path component
    name=${ref##*/}
    case "$name" in
      rust | rust:* | rust@*) ;;
      *) continue ;;
    esac
    found=$((found + 1))
    tag=""
    case "${name#rust}" in
      :*)
        tag=${name#rust:}
        tag=${tag%%@*}
        ;;
    esac
    if [ -z "$tag" ]; then
      report "$f: FROM $orig has no tag (an untagged or digest-only rust image is not a pinned version; use rust:$want-...)"
      continue
    fi
    ver=${tag%%-*}
    if ! [[ $ver =~ ^1\.[0-9]+(\.[0-9]+)?$ ]]; then
      report "$f: the tag '$tag' of FROM $orig is not a Rust version like 1.100 or 1.100.0"
      continue
    fi
    checked=$((checked + 1))
    mm=$(printf '%s\n' "$ver" | cut -d. -f1,2)
    if [ "$mm" != "$want" ]; then
      report "$f: rust:$ver is $mm, but ci/RUST_VERSION is $full (major.minor $want) [FROM $orig]"
    fi
  done <<<"$refs"
  if [ "$found" -eq 0 ]; then
    report "$f: no recognisable rust FROM line (FROM [--platform=..] [registry/]rust:<tag>, any case, ARG-expanded): the Rust version of this image is not pinned there any more"
  fi
done

if [ "$status" -ne 0 ]; then
  echo "check-rust-version: FAILED (ci/RUST_VERSION is $full; the Dockerfile tags must be $want)" >&2
  exit 1
fi
echo "check-rust-version: OK: $checked rust: tag(s) in 3 Dockerfiles are $want, as ci/RUST_VERSION ($full)"
