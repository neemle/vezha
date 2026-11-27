#!/usr/bin/env bash
# Mirror check of the proto tree (VEZHA-59 M4). NOT ARMED: no CI job runs it yet (see "Arming the proto mirror
# check" in ci/README.md); the private CI would run it on every push, in seconds.
#
#   check-mirror.sh [--root DIR] [--lock FILE] [--proto DIR] [--require-mode monorepo|mirror]
#
# Compares proto/ with proto.lock byte for byte (through hash.sh: LF-normalised, sorted, relative paths):
#   * proto.lock must exist and be well formed (see its header): the keys mode, source_repo, public_commit,
#     contract_version, tree_sha256 once each, `file PATH SHA256` lines, nothing else;
#   * contract_version of the lock (the SemVer of the wire contract) must be MAJOR.MINOR.PATCH and must equal the one
#     line of proto/CONTRACT_VERSION (a hashed, mirrored file): the lock and the file cannot drift apart;
#   * --require-mode M: the lock must say mode=M, else the check fails. `mode=` is covered by NO hash (the tree hash
#     covers the file lines only), so after the cutover the job that arms this check passes --require-mode mirror: a
#     hand edit of mode=mirror to mode=monorepo then turns the job red instead of silently re-opening proto/ to
#     private edits (and `sync.sh --relock` re-pinning them);
#   * the lock must agree with itself: tree_sha256 must be the hash of its own file lines (a hand edit of the
#     hash or of one file line is caught here, before proto/ is even read);
#   * proto/ must equal the lock: no changed, added or removed file. The report names every such file;
#   * mode=mirror (the armed state after the cutover) needs a 40-hex public_commit and a source_repo; mode=
#     monorepo (before it) may carry UNSET in both.
# Exit 0 = proto/ is exactly what proto.lock says, 1 = it is not (or the lock is missing or malformed),
# 2 = usage error or an unreadable tree (symlink in proto/ ...).
# Needs bash >= 4 (associative arrays; the stock macOS /bin/bash is 3.2: brew install bash), find, sed, sort,
# sha256sum or shasum.
# Defaults: --root is the repository root, --lock is <root>/proto.lock, --proto is <root>/proto.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
[ "${BASH_VERSINFO[0]}" -ge 4 ] || { echo "$0: needs bash >= 4 (associative arrays); this is bash $BASH_VERSION (macOS: brew install bash)" >&2; exit 2; }
set -euo pipefail
export LC_ALL=C

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
lock=""
proto=""
require_mode=""
while [ $# -gt 0 ]; do
  case "$1" in
    --require-mode) shift; [ $# -gt 0 ] || { echo "check-mirror: --require-mode needs monorepo or mirror" >&2; exit 2; }; require_mode=$1 ;;
    --root) shift; [ $# -gt 0 ] || { echo "check-mirror: --root needs a directory" >&2; exit 2; }; root=$1 ;;
    --lock) shift; [ $# -gt 0 ] || { echo "check-mirror: --lock needs a file" >&2; exit 2; }; lock=$1 ;;
    --proto) shift; [ $# -gt 0 ] || { echo "check-mirror: --proto needs a directory" >&2; exit 2; }; proto=$1 ;;
    -h | --help) sed -n '2,/^# Defaults/p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2 ;;
    *) echo "check-mirror: unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done
case "$require_mode" in "" | monorepo | mirror) ;; *) echo "check-mirror: --require-mode must be monorepo or mirror (got '$require_mode')" >&2; exit 2 ;; esac
[ -n "$lock" ] || lock="$root/proto.lock"
[ -n "$proto" ] || proto="$root/proto"

if command -v sha256sum >/dev/null 2>&1; then sha() { sha256sum | cut -c1-64; }; else sha() { shasum -a 256 | cut -c1-64; }; fi

fail=0
bad() { echo "check-mirror FAIL: $*" >&2; fail=1; }
finish() { [ "$fail" = 0 ] || exit 1; }

[ -f "$lock" ] && [ ! -L "$lock" ] || { bad "$lock is missing (or not a plain file): the mirror has no pin; create it with scripts/proto-mirror/sync.sh --relock"; exit 1; }

# ---- parse the lock strictly -------------------------------------------------------------------------------
mode=""
source_repo=""
public_commit=""
contract_version=""
tree_sha=""
seen_mode=0; seen_repo=0; seen_commit=0; seen_cv=0; seen_tree=0
declare -A lockfile=()
lock_list=""
n=0
while IFS= read -r line || [ -n "$line" ]; do
  n=$((n + 1))
  line=${line%$'\r'}
  case "$line" in
    '' | '#'*) continue ;;
    mode=*) [ "$seen_mode" = 0 ] || bad "proto.lock line $n: mode given twice"; seen_mode=1; mode=${line#mode=} ;;
    source_repo=*) [ "$seen_repo" = 0 ] || bad "proto.lock line $n: source_repo given twice"; seen_repo=1; source_repo=${line#source_repo=} ;;
    public_commit=*) [ "$seen_commit" = 0 ] || bad "proto.lock line $n: public_commit given twice"; seen_commit=1; public_commit=${line#public_commit=} ;;
    contract_version=*) [ "$seen_cv" = 0 ] || bad "proto.lock line $n: contract_version given twice"; seen_cv=1; contract_version=${line#contract_version=} ;;
    tree_sha256=*) [ "$seen_tree" = 0 ] || bad "proto.lock line $n: tree_sha256 given twice"; seen_tree=1; tree_sha=${line#tree_sha256=} ;;
    'file '*)
      read -r _ p h extra <<<"$line"
      if [ -n "${extra:-}" ] || ! [[ "${p:-}" =~ ^[A-Za-z0-9._/-]+$ ]] || ! [[ "${h:-}" =~ ^[0-9a-f]{64}$ ]]; then
        bad "proto.lock line $n: a file line is 'file PATH SHA256' (lower-case hex), nothing else"
      elif [ -n "${lockfile[$p]+x}" ]; then
        bad "proto.lock line $n: file $p listed twice"
      else
        lockfile[$p]=$h
      fi
      ;;
    *) bad "proto.lock line $n: not a comment, key=value or file line" ;;
  esac
done <"$lock"

case "$mode" in monorepo | mirror) ;; *) bad "proto.lock: mode must be monorepo or mirror (got '${mode:-<missing>}')" ;; esac
[ -z "$require_mode" ] || [ "$mode" = "$require_mode" ] || bad "proto.lock: mode is '${mode:-<missing>}' but this check requires mode=$require_mode (mode= is covered by no hash: a hand edit of it must not pass)"
[[ "$contract_version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || bad "proto.lock: contract_version is missing or not MAJOR.MINOR.PATCH (got '${contract_version:-<missing>}')"
[[ "$tree_sha" =~ ^[0-9a-f]{64}$ ]] || bad "proto.lock: tree_sha256 is missing or not 64 lower-case hex digits"
[[ "$public_commit" == UNSET || "$public_commit" =~ ^[0-9a-f]{40}$ ]] || bad "proto.lock: public_commit must be UNSET or a 40-hex commit id (got '${public_commit:-<missing>}')"
[[ "$source_repo" == UNSET || "$source_repo" =~ ^https://[A-Za-z0-9._/-]+$ ]] || bad "proto.lock: source_repo must be UNSET or a plain https URL without credentials (got '${source_repo:-<missing>}')"
if [ "$mode" = mirror ]; then
  [[ "$public_commit" =~ ^[0-9a-f]{40}$ ]] || bad "proto.lock: mode=mirror needs a real public_commit (still UNSET or malformed)"
  [ "$source_repo" != UNSET ] && [ -n "$source_repo" ] || bad "proto.lock: mode=mirror needs a source_repo"
fi
[ "${#lockfile[@]}" -gt 0 ] || bad "proto.lock: no file line"
finish

# ---- the lock agrees with itself ---------------------------------------------------------------------------
lock_list=$(for p in "${!lockfile[@]}"; do printf '%s\t%s\n' "$p" "${lockfile[$p]}"; done | sort)
self=$(printf '%s\n' "$lock_list" | sha)
if [ "$self" != "$tree_sha" ]; then
  bad "proto.lock disagrees with itself: tree_sha256 is not the hash of its own file lines (a hand edit of the hash or of a file line; regenerate it with sync.sh, never by hand)"
  exit 1
fi

# ---- proto/ equals the lock --------------------------------------------------------------------------------
[ -d "$proto" ] || { bad "$proto is not a directory"; exit 1; }
rc=0
actual_list=$(bash "$here/hash.sh" --list "$proto") || rc=$?
[ "$rc" = 0 ] || { echo "check-mirror: $proto cannot be hashed (see above)" >&2; exit 2; }
declare -A actual=()
while IFS=$'\t' read -r p h; do
  [ -n "$p" ] || continue
  actual[$p]=$h
done <<<"$actual_list"

for p in $(printf '%s\n' "${!lockfile[@]}" | sort); do
  if [ -z "${actual[$p]+x}" ]; then
    bad "removed: $p is in proto.lock but missing in proto/"
  elif [ "${actual[$p]}" != "${lockfile[$p]}" ]; then
    bad "changed: $p (lock ${lockfile[$p]:0:12}, actual ${actual[$p]:0:12})"
  fi
done
for p in $(printf '%s\n' "${!actual[@]}" | sort); do
  [ -n "${lockfile[$p]+x}" ] || bad "added: $p is in proto/ but not in proto.lock"
done
# the contract version of the lock is the content of proto/CONTRACT_VERSION (one line MAJOR.MINOR.PATCH). The file is
# hashed with the rest, so it is already pinned; this ties the number recorded in the lock to it.
if [ -f "$proto/CONTRACT_VERSION" ] && [ ! -L "$proto/CONTRACT_VERSION" ]; then
  cv_file=$(tr -d '\r' <"$proto/CONTRACT_VERSION")
  [ "$cv_file" = "$contract_version" ] || bad "contract_version: proto.lock says '$contract_version', proto/CONTRACT_VERSION says '$(printf '%s' "$cv_file" | head -n 1)' (they must be equal: bump the file in the proto change, then remake proto.lock with sync.sh)"
else
  bad "proto/CONTRACT_VERSION is missing (or not a plain file): the wire contract has no version"
fi
actual_tree=$(printf '%s\n' "$actual_list" | sha)
[ "$fail" != 0 ] || [ "$actual_tree" = "$tree_sha" ] || bad "tree hash differs (lock $tree_sha, actual $actual_tree)"
if [ "$fail" != 0 ]; then
  echo "check-mirror: proto/ is not what proto.lock pins. After the cutover (mode=mirror) proto/ is a read-only copy of the public repository: take the change there and run scripts/proto-mirror/sync.sh <public checkout>. Before it (mode=monorepo) re-pin with: bash scripts/proto-mirror/sync.sh --relock, in the same commit as the proto change." >&2
  exit 1
fi
echo "check-mirror: proto/ matches proto.lock (mode=$mode, ${#actual[@]} files, tree $tree_sha)"
