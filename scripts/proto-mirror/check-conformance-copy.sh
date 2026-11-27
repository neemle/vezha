#!/usr/bin/env bash
# The two copies of the wire conformance fixtures must be byte-identical.
#
#   check-conformance-copy.sh [--backend DIR] [--conformance DIR]
#
# The server implementation records the frames in rust-backend/crates/vezha-backend/wire_fixtures (its wire-compatibility
# tests write and read them); proto/conformance is the copy that ships with the contract and that the agent test
# (agent/tests/conformance.rs) reads. Until the server reads the mirrored copy itself, the two are kept identical by this
# check, which check-ci-guards.sh runs (every Rust job runs that through setup-rust.sh), so a re-recording that was not
# copied, a hand edit of one side, a file on one side only and a changed line ending all fail CI.
#
# What must hold:
#   * every file of the backend directory is a plain file named <name>.frame.hex (no other file, no directory, no symlink);
#   * proto/conformance holds exactly the same names plus README.md (the format description, which has no twin);
#   * each pair is byte-identical. The comparison ignores carriage returns (a Windows checkout with core.autocrlf
#     rewrites the line end of the backend copy, which has no .gitattributes rule) and nothing else.
# Exit 0 = identical, 1 = a difference (one line per file), 2 = usage error or a directory that cannot be read.
# Needs bash, sort, cmp, tr, comm, mktemp (no GNU-only option).
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail
export LC_ALL=C

root=$(cd "$(dirname "$0")/../.." && pwd)
backend="$root/rust-backend/crates/vezha-backend/wire_fixtures"
conformance="$root/proto/conformance"
while [ $# -gt 0 ]; do
  case "$1" in
    --backend) [ $# -ge 2 ] || { echo "check-conformance-copy: --backend needs a directory" >&2; exit 2; }; backend=$2; shift ;;
    --conformance) [ $# -ge 2 ] || { echo "check-conformance-copy: --conformance needs a directory" >&2; exit 2; }; conformance=$2; shift ;;
    -h | --help) sed -n '2,/^# Needs bash/p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2 ;;
    *) echo "check-conformance-copy: unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done
for d in "$backend" "$conformance"; do
  [ -d "$d" ] && [ ! -L "$d" ] || { echo "check-conformance-copy: not a plain directory: $d" >&2; exit 2; }
done

status=0
report() { echo "check-conformance-copy: $1" >&2; status=1; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# every entry of a directory, one name per line; a name with a newline would split into two lines and is refused below
entries() {
  local p
  for p in "$1"/* "$1"/.[!.]* "$1"/..?*; do
    if [ -e "$p" ] || [ -L "$p" ]; then printf '%s\n' "${p##*/}"; fi
  done | sort
}
entries "$backend" >"$tmp/backend.names"
entries "$conformance" >"$tmp/conformance.names"

# the backend side: only plain <name>.frame.hex files
while IFS= read -r n; do
  [ -n "$n" ] || continue
  case "$n" in
    *.frame.hex) ;;
    *) report "the backend fixture directory holds a file that is not a frame: $n"; continue ;;
  esac
  if [ -L "$backend/$n" ] || [ ! -f "$backend/$n" ]; then report "the backend fixture $n is not a plain file"; fi
done <"$tmp/backend.names"

# the shipped side: the same names plus README.md
{ cat "$tmp/backend.names"; echo README.md; } | sort -u >"$tmp/want.names"
while IFS= read -r n; do
  [ -n "$n" ] || continue
  report "proto/conformance has a file that the backend does not record: $n"
done < <(comm -13 "$tmp/want.names" "$tmp/conformance.names")
while IFS= read -r n; do
  [ -n "$n" ] || continue
  if [ "$n" = README.md ]; then report "proto/conformance/README.md is missing"; else report "proto/conformance lacks the recorded frame $n"; fi
done < <(comm -23 "$tmp/want.names" "$tmp/conformance.names")
while IFS= read -r n; do
  [ -n "$n" ] || continue
  if [ -L "$conformance/$n" ] || [ ! -f "$conformance/$n" ]; then report "proto/conformance/$n is not a plain file"; fi
done <"$tmp/conformance.names"

# the contents of every pair that exists on both sides as a plain file
while IFS= read -r n; do
  [ -n "$n" ] || continue
  case "$n" in *.frame.hex) ;; *) continue ;; esac
  a="$backend/$n"
  b="$conformance/$n"
  if [ -f "$a" ] && [ ! -L "$a" ] && [ -f "$b" ] && [ ! -L "$b" ]; then
    tr -d '\r' <"$a" >"$tmp/a"
    tr -d '\r' <"$b" >"$tmp/b"
    cmp -s "$tmp/a" "$tmp/b" || report "$n differs between rust-backend/.../wire_fixtures and proto/conformance (copy the recorded file, or revert the edit)"
  fi
done <"$tmp/backend.names"

if [ "$status" -ne 0 ]; then
  echo "check-conformance-copy: FAILED: the two copies of the wire fixtures differ (the recording is the backend's: cp its wire_fixtures/*.frame.hex to proto/conformance/, then re-pin proto.lock with scripts/proto-mirror/sync.sh --relock)" >&2
  exit 1
fi
echo "check-conformance-copy: OK: $(grep -c . "$tmp/backend.names") frames identical in rust-backend/crates/vezha-backend/wire_fixtures and proto/conformance"
