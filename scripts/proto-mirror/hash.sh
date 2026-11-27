#!/usr/bin/env bash
# Deterministic content hash of the proto tree (VEZHA-59 M4: the proto mirror of the private repository).
#
#   hash.sh [--list] [DIR]
#
# Prints the tree hash of DIR (default: proto/ of this repository) on one line: the sha256 of the sorted
# `path<TAB>sha256<LF>` list of every file below DIR.
#   * paths are relative to DIR with `/` separators and sorted bytewise (LC_ALL=C), so the result does not
#     depend on the locale, the file system order, the creation order or the modification time;
#   * a text file is hashed LF-normalised: every CR that is DIRECTLY followed by an LF is dropped (CRLF -> LF; CR CR LF
#     -> CR LF), nothing else: a lone CR, also one at the very end of the file, is content. So a Windows checkout
#     with CRLF and a Linux checkout of the same commit give the same hash; a file with a NUL byte is binary and
#     hashed as it is. The normalisation is plain bash (no sed or awk dialect: the same on Linux and macOS);
#   * the hash covers names AND contents: a renamed, added or removed file changes it;
#   * a symlink, a special file or a file or directory name outside [A-Za-z0-9._-] (a tab or a newline would break
#     the list) is refused up front (exit 2): the mirror is plain files with plain names.
#   --list   print the `path<TAB>sha256` list itself (the thing that is hashed) instead of the tree hash.
# Exit 0 = printed, 2 = usage error or a refused tree. Needs bash, find, sed, sort, tr, wc, sha256sum (or shasum).
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail
export LC_ALL=C

here=$(cd "$(dirname "$0")" && pwd)
list=0
dir=""
while [ $# -gt 0 ]; do
  case "$1" in
    --list) list=1 ;;
    -h | --help) sed -n '2,/^# Exit 0/p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2 ;;
    -*) echo "hash.sh: unknown option: $1" >&2; exit 2 ;;
    *) [ -z "$dir" ] || { echo "hash.sh: one directory only" >&2; exit 2; }; dir=$1 ;;
  esac
  shift
done
[ -n "$dir" ] || dir="$here/../../proto"
[ -d "$dir" ] || { echo "hash.sh: not a directory: $dir" >&2; exit 2; }
[ ! -L "$dir" ] || { echo "hash.sh: $dir is a symlink" >&2; exit 2; }

if command -v sha256sum >/dev/null 2>&1; then
  sha() { sha256sum | cut -c1-64; }
elif command -v shasum >/dev/null 2>&1; then
  sha() { shasum -a 256 | cut -c1-64; }
else
  echo "hash.sh: neither sha256sum nor shasum is available" >&2
  exit 2
fi

cd "$dir"
# every entry that is not a plain file or a directory (symlink, fifo, socket, device) is refused
#   `head -n 1` closes the pipe after the first line: on a tree with thousands of refused entries find then dies of SIGPIPE
#   and pipefail would make the assignment fail (exit 141, no message): the `|| true` keeps the refusal and its exit 2.
odd=$(find . -mindepth 1 ! -type f ! -type d -print | head -n 1 || true)
[ -z "$odd" ] || { echo "hash.sh: not a plain file or directory (symlink or special file): $odd" >&2; exit 2; }
# a name with a character outside [A-Za-z0-9._-] (a newline or a tab breaks the list, a space or an accent is unusual)
# is refused BEFORE any listing: the check works on find's own output, not on lines of a list built from it. Only the
# first line of such a name is shown (a name with a newline spans lines).
badname=$(find . -mindepth 1 -name '*[!A-Za-z0-9._-]*' -print | head -n 1 || true)
[ -z "$badname" ] || { echo "hash.sh: refused name (only A-Z a-z 0-9 . _ - are allowed in a file or directory name; first line of the name shown): $badname" >&2; exit 2; }
files=$(find . -mindepth 1 -type f -print | sed 's|^\./||' | sort)
if [ -n "$files" ]; then
  bad=$(printf '%s\n' "$files" | grep -v -E '^[A-Za-z0-9._/-]+$' | head -n 1 || true)
  [ -z "$bad" ] || { echo "hash.sh: refused path (only A-Z a-z 0-9 . _ / - are allowed): $bad" >&2; exit 2; }
fi

# lf_normalise FILE: the bytes of FILE with every CR that is directly followed by an LF removed; a lone CR stays.
# Plain bash, so there is no sed dialect (BSD sed does not read \r) and no trailing-newline difference between
# implementations: the "x" keeps the command substitution from eating trailing newlines. FILE is a text file (no NUL).
lf_normalise() {
  local c
  c=$(cat <"$1"; printf x)
  c=${c%x}
  printf '%s' "${c//$'\r\n'/$'\n'}"
}

emit_list() {
  local f total plain
  [ -n "$files" ] || return 0
  while IFS= read -r f; do
    # a file with a NUL byte is binary (hashed as it is); anything else is text (CRLF -> LF; an empty file too)
    total=$(wc -c <"$f")
    plain=$(tr -d '\000' <"$f" | wc -c)
    if [ "$total" != "$plain" ]; then
      printf '%s\t%s\n' "$f" "$(sha <"$f")"
    else
      printf '%s\t%s\n' "$f" "$(lf_normalise "$f" | sha)"
    fi
  done <<<"$files"
}

if [ "$list" = 1 ]; then emit_list; else emit_list | sha; fi
