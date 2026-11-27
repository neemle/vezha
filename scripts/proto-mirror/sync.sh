#!/usr/bin/env bash
# Writes proto.lock and, from a public checkout, proto/ (VEZHA-59 M4). NOT ARMED: nothing calls it; a person runs
# it in the private repository when the public repository has a reviewed proto change (after the cutover) or to
# re-pin proto/ while the repository is still a monorepo.
#
#   sync.sh PUBLIC_CHECKOUT --expect-commit SHA [--source-repo URL] [--arm] [--root DIR]
#   sync.sh --relock [--root DIR]
#
# PUBLIC_CHECKOUT is a git checkout of the public repository (a path; nothing is fetched, no network is used).
#   * --expect-commit is MANDATORY: the 40-hex commit the operator has reviewed (the commit a release tag
#     points to). The checkout's HEAD must be exactly that commit, else the sync fails and changes nothing;
#   * proto/ of the checkout must be clean (no modified or untracked file below it): what is copied is what is
#     committed (`git archive HEAD proto`), never the working tree;
#   * the copy is verified with hash.sh before anything of the private repository is touched, then proto/ is
#     replaced as a whole and proto.lock rewritten (public_commit = that commit, tree_sha256, file lines);
#     any failure before the swap leaves proto/ and proto.lock as they were;
#   * --source-repo URL names the public repository in the lock (plain https URL without credentials); it
#     defaults to the value already in the lock;
#   * --arm sets mode=mirror (needs a source_repo): the cutover step. Without it the mode is kept.
# --relock (mode=monorepo only, the state before the cutover): re-pins the lock to the CURRENT proto/ (public_commit
# stays UNSET). Used in the same commit as any proto change while the repository is a monorepo; refused in
# mode=mirror (there proto/ changes only through a sync from the public repository).
# --root DIR is the private repository root (default: this repository), for the self-test.
# Exit 0 = done, 1 = refused (nothing changed), 2 = usage error. Needs bash, git, tar, and the tools of hash.sh.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail
export LC_ALL=C

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
src=""
expect=""
repo_arg=""
arm=0
relock=0

die() { echo "sync: $*" >&2; exit 2; }
refuse() { echo "sync REFUSED: $*" >&2; exit 1; }
while [ $# -gt 0 ]; do
  case "$1" in
    --expect-commit) shift; [ $# -gt 0 ] || die "--expect-commit needs a commit id"; expect=$1 ;;
    --source-repo) shift; [ $# -gt 0 ] || die "--source-repo needs a URL"; repo_arg=$1 ;;
    --root) shift; [ $# -gt 0 ] || die "--root needs a directory"; root=$(cd "$1" && pwd) ;;
    --arm) arm=1 ;;
    --relock) relock=1 ;;
    -h | --help) sed -n '2,/^# Exit 0/p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2 ;;
    -*) die "unknown option: $1" ;;
    *) [ -z "$src" ] || die "one public checkout only"; src=$1 ;;
  esac
  shift
done

lock="$root/proto.lock"
proto="$root/proto"
if [ "$relock" = 1 ]; then
  [ -z "$src" ] && [ -z "$expect" ] && [ "$arm" = 0 ] && [ -z "$repo_arg" ] || die "--relock takes no checkout, --expect-commit, --source-repo or --arm"
else
  [ -n "$src" ] || die "usage: sync.sh PUBLIC_CHECKOUT --expect-commit SHA [--source-repo URL] [--arm]  |  sync.sh --relock"
  [[ "$expect" =~ ^[0-9a-f]{40}$ ]] || die "--expect-commit is mandatory and must be a full 40-hex commit id (got '${expect:-<none>}')"
fi
[ -d "$root" ] || die "no such root: $root"

# values of the existing lock (an absent lock = monorepo, nothing pinned)
old_mode=monorepo
old_repo=UNSET
if [ -f "$lock" ]; then
  old_mode=$(sed -n 's/^mode=//p' "$lock" | tr -d '\r' | head -n 1)
  old_repo=$(sed -n 's/^source_repo=//p' "$lock" | tr -d '\r' | head -n 1)
  [ -n "$old_repo" ] || old_repo=UNSET
  case "$old_mode" in monorepo | mirror) ;; *) refuse "the existing proto.lock has no valid mode line; repair it (git checkout of the committed copy) before syncing" ;; esac
fi

# write_lock OUTFILE MODE REPO COMMIT PROTO_DIR
write_lock() {
  local out=$1 mode=$2 repo=$3 commit=$4 dir=$5 list tree
  list=$(bash "$here/hash.sh" --list "$dir")
  tree=$(printf '%s\n' "$list" | { if command -v sha256sum >/dev/null 2>&1; then sha256sum; else shasum -a 256; fi; } | cut -c1-64)
  {
    echo "# proto.lock: the pin of proto/ (VEZHA-59 M4). WRITTEN BY scripts/proto-mirror/sync.sh, NEVER BY HAND."
    echo "# mode=monorepo: proto/ is edited here (the pin is re-made with sync.sh --relock in the same commit)."
    echo "# mode=mirror:   proto/ is a read-only copy of the public repository at public_commit (sync.sh <checkout>)."
    echo "# tree_sha256 = sha256 of the sorted 'path<TAB>sha256' list of the file lines below (hash.sh, LF-normalised)."
    echo "# Checked byte for byte by scripts/proto-mirror/check-mirror.sh."
    echo "mode=$mode"
    echo "source_repo=$repo"
    echo "public_commit=$commit"
    echo "tree_sha256=$tree"
    printf '%s\n' "$list" | while IFS=$'\t' read -r p h; do [ -z "$p" ] || echo "file $p $h"; done
  } >"$out"
}

if [ "$relock" = 1 ]; then
  [ "$old_mode" = monorepo ] || refuse "proto.lock says mode=mirror: proto/ is a copy of the public repository and changes only through sync.sh <public checkout>"
  [ -d "$proto" ] || refuse "$proto is not a directory"
  tmp_lock=$(mktemp "$root/.proto-lock.XXXXXX")
  trap 'rm -f "$tmp_lock"' EXIT
  write_lock "$tmp_lock" monorepo "$old_repo" UNSET "$proto"
  chmod 644 "$tmp_lock"
  mv "$tmp_lock" "$lock"
  trap - EXIT
  echo "sync: proto.lock re-pinned to the current proto/ (mode=monorepo)"
  exit 0
fi

# ---- sync from a public checkout ---------------------------------------------------------------------------
[ -d "$src" ] || refuse "not a directory: $src"
git -C "$src" rev-parse --git-dir >/dev/null 2>&1 || refuse "$src is not a git checkout: the sync needs the commit it copies from"
head=$(git -C "$src" rev-parse --verify HEAD 2>/dev/null) || refuse "$src has no commit"
[ "$head" = "$expect" ] || refuse "the checkout is at $head, not at the expected commit $expect: check out the reviewed commit, or name the right one"
git -C "$src" cat-file -e "$head:proto" 2>/dev/null || refuse "commit $head has no proto/ directory"
dirty=$(git -C "$src" status --porcelain --untracked-files=all -- proto)
[ -z "$dirty" ] || refuse "proto/ of the checkout is not clean (modified or untracked files): the sync copies the committed tree, commit or discard them first"

repo=${repo_arg:-$old_repo}
[[ "$repo" == UNSET || "$repo" =~ ^https://[A-Za-z0-9._/-]+$ ]] || die "source repository must be UNSET or a plain https URL without credentials (got '$repo')"
mode=$old_mode
if [ "$arm" = 1 ]; then
  [ "$repo" != UNSET ] || refuse "--arm needs a source repository (--source-repo URL or one already in the lock)"
  mode=mirror
fi

stage=$(mktemp -d "$root/.proto-sync.XXXXXX")
trap 'rm -rf "$stage"' EXIT
git -C "$src" archive --format=tar "$head" proto | tar -x -C "$stage"
[ -d "$stage/proto" ] || refuse "the archive of $head holds no proto/"
bash "$here/hash.sh" "$stage/proto" >/dev/null || refuse "the committed proto/ of $head cannot be hashed (symlink, special file or unusual file name)"
write_lock "$stage/proto.lock.new" "$mode" "$repo" "$head" "$stage/proto"

# swap: only now is the private repository touched
if [ -e "$proto" ]; then mv "$proto" "$stage/proto.old"; fi
mv "$stage/proto" "$proto"
mv "$stage/proto.lock.new" "$lock"
trap - EXIT
rm -rf "$stage"
echo "sync: proto/ replaced from $head, proto.lock rewritten (mode=$mode)"
