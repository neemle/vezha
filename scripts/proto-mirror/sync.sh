#!/usr/bin/env bash
# Writes proto.lock and, from a public checkout, proto/ (VEZHA-59 M4). NOT ARMED: nothing calls it; a person runs
# it in the private repository when the public repository has a reviewed proto change (after the cutover) or to
# re-pin proto/ while the repository is still a monorepo.
#
#   sync.sh PUBLIC_CHECKOUT --expect-commit SHA [--source-repo URL] [--arm] [--require-mode MODE] [--root DIR]
#   sync.sh --relock [--require-mode monorepo] [--root DIR]
#
# --require-mode MODE (monorepo|mirror): the mode the lock must have AFTER this run (mode= is covered by no hash, so
# nothing may flip it silently). With a public checkout the resulting mode is mirror when --arm is given (the cutover),
# else the mode of the existing lock; with --relock it is monorepo. A run whose resulting mode differs is refused before
# anything is touched. Operators of the armed repository pass --require-mode mirror: a hand edit of mode=mirror to
# mode=monorepo in proto.lock is then refused instead of being kept (or re-pinned by --relock).
# proto.lock also carries contract_version (the SemVer of the wire contract), copied from proto/CONTRACT_VERSION, which
# must exist (one line MAJOR.MINOR.PATCH) in the tree that is pinned.
#
# PUBLIC_CHECKOUT is a git checkout of the public repository (a path; nothing is fetched, no network is used).
#   * --expect-commit is MANDATORY: the 40-hex commit the operator has reviewed (the commit a release tag
#     points to). The checkout's HEAD must be exactly that commit, else the sync fails and changes nothing;
#   * proto/ of the checkout must be clean (no modified or untracked file below it): what is copied is what is
#     committed, never the working tree: the blobs of `git ls-tree -r HEAD proto` are read with `git cat-file blob`
#     (NOT `git archive`: it obeys the public .gitattributes: export-ignore, export-subst, eol); a symlink, a submodule,
#     an odd mode or an odd file name is refused; the copy is compared byte for byte with the blobs;
#   * the copy is verified with hash.sh before anything of the private repository is touched, then proto/ is
#     replaced as a whole and proto.lock rewritten (public_commit = that commit, tree_sha256, file lines), by a rename
#     with a rollback: proto.lock must be a regular file, and check-mirror.sh must pass on the result, else the old
#     proto/ and proto.lock are put back;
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
[ "${BASH_VERSINFO[0]}" -ge 4 ] || { echo "$0: needs bash >= 4 (it runs check-mirror.sh, which uses associative arrays); this is bash $BASH_VERSION (macOS: brew install bash)" >&2; exit 2; }
set -euo pipefail
export LC_ALL=C

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
src=""
expect=""
repo_arg=""
arm=0
relock=0
require_mode=""

die() { echo "sync: $*" >&2; exit 2; }
refuse() { echo "sync REFUSED: $*" >&2; exit 1; }
while [ $# -gt 0 ]; do
  case "$1" in
    --expect-commit) shift; [ $# -gt 0 ] || die "--expect-commit needs a commit id"; expect=$1 ;;
    --source-repo) shift; [ $# -gt 0 ] || die "--source-repo needs a URL"; repo_arg=$1 ;;
    --root) shift; [ $# -gt 0 ] || die "--root needs a directory"; root=$(cd "$1" && pwd) ;;
    --arm) arm=1 ;;
    --relock) relock=1 ;;
    --require-mode) shift; [ $# -gt 0 ] || die "--require-mode needs monorepo or mirror"; require_mode=$1 ;;
    -h | --help) sed -n '2,/^# Exit 0/p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2 ;;
    -*) die "unknown option: $1" ;;
    *) [ -z "$src" ] || die "one public checkout only"; src=$1 ;;
  esac
  shift
done

case "$require_mode" in "" | monorepo | mirror) ;; *) die "--require-mode must be monorepo or mirror (got '$require_mode')" ;; esac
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
  [ "$(grep -c '^mode=' "$lock" || true)" = 1 ] || refuse "the existing proto.lock has no mode line or more than one; repair it (git checkout of the committed copy) before syncing"
  case "$old_mode" in monorepo | mirror) ;; *) refuse "the existing proto.lock has no valid mode line; repair it (git checkout of the committed copy) before syncing" ;; esac
fi

# write_lock OUTFILE MODE REPO COMMIT PROTO_DIR
write_lock() {
  local out=$1 mode=$2 repo=$3 commit=$4 dir=$5 list tree cv
  # the version of the wire contract is the one line of CONTRACT_VERSION, which is itself one of the hashed files
  { [ -f "$dir/CONTRACT_VERSION" ] && [ ! -L "$dir/CONTRACT_VERSION" ]; } || refuse "$dir/CONTRACT_VERSION is missing: the wire contract has no version (one line MAJOR.MINOR.PATCH); nothing was changed"
  cv=$(tr -d '\r' <"$dir/CONTRACT_VERSION")
  [[ "$cv" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || refuse "$dir/CONTRACT_VERSION is not one line MAJOR.MINOR.PATCH (got '$cv'): nothing was changed"
  list=$(bash "$here/hash.sh" --list "$dir")
  tree=$(printf '%s\n' "$list" | { if command -v sha256sum >/dev/null 2>&1; then sha256sum; else shasum -a 256; fi; } | cut -c1-64)
  {
    echo "# proto.lock: the pin of proto/ (VEZHA-59 M4). WRITTEN BY scripts/proto-mirror/sync.sh, NEVER BY HAND."
    echo "# mode=monorepo: proto/ is edited here (the pin is re-made with sync.sh --relock in the same commit)."
    echo "# mode=mirror:   proto/ is a read-only copy of the public repository at public_commit (sync.sh <checkout>)."
    echo "# contract_version = the content of proto/CONTRACT_VERSION: the SemVer of the wire contract (see CONTRIBUTING.md)."
    echo "# tree_sha256 = sha256 of the sorted 'path<TAB>sha256' list of the file lines below (hash.sh, LF-normalised)."
    echo "# Checked byte for byte by scripts/proto-mirror/check-mirror.sh (mode= is covered by no hash: the armed job passes --require-mode mirror)."
    echo "mode=$mode"
    echo "source_repo=$repo"
    echo "public_commit=$commit"
    echo "contract_version=$cv"
    echo "tree_sha256=$tree"
    printf '%s\n' "$list" | while IFS=$'\t' read -r p h; do [ -z "$p" ] || echo "file $p $h"; done
  } >"$out"
}

if [ "$relock" = 1 ]; then
  [ -z "$require_mode" ] || [ "$require_mode" = monorepo ] || refuse "--require-mode $require_mode: --relock always writes mode=monorepo, so it is refused (in the armed repository proto/ changes only through sync.sh <public checkout>)"
  [ "$old_mode" = monorepo ] || refuse "proto.lock says mode=mirror: proto/ is a copy of the public repository and changes only through sync.sh <public checkout>"
  [ -d "$proto" ] || refuse "$proto is not a directory"
  { [ ! -e "$lock" ] && [ ! -L "$lock" ]; } || { [ -f "$lock" ] && [ ! -L "$lock" ]; } || refuse "$lock is not a regular file (a directory or a symlink): nothing was changed"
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
[ -z "$require_mode" ] || [ "$mode" = "$require_mode" ] || refuse "--require-mode $require_mode: this run would leave mode=$mode in proto.lock (the existing lock says mode=$old_mode; --arm sets mirror): mode= is covered by no hash, so a flipped mode is refused, not kept; nothing was changed"

# the destinations must be what the swap expects: proto.lock a regular file (or absent), proto/ a directory (or absent)
{ [ ! -e "$lock" ] && [ ! -L "$lock" ]; } || { [ -f "$lock" ] && [ ! -L "$lock" ]; } || refuse "$lock is not a regular file (a directory or a symlink): nothing was changed"
{ [ ! -e "$proto" ] && [ ! -L "$proto" ]; } || { [ -d "$proto" ] && [ ! -L "$proto" ]; } || refuse "$proto is not a directory (or is a symlink): nothing was changed"

stage=$(mktemp -d "$root/.proto-sync.XXXXXX")
keep_stage=0
cleanup() {
  if [ "$keep_stage" = 1 ]; then
    echo "sync: the swap could not be rolled back completely: the previous proto/ and proto.lock are kept in $stage/old" >&2
  else
    rm -rf "$stage"
  fi
}
trap cleanup EXIT

# COPY THE COMMITTED BLOBS, not `git archive`: git archive obeys the public repository's .gitattributes (export-ignore
# drops a committed file, export-subst rewrites its bytes, eol/text rewrite line ends), so what it writes is not what was
# reviewed. `git ls-tree` lists the committed entries and `git cat-file blob` reads each blob as it is stored.
[ "$(git -C "$src" cat-file -t "$head:proto" 2>/dev/null)" = tree ] || refuse "proto in commit $head is not a directory"
mkdir "$stage/proto"
declare -a committed=()
while IFS= read -r -d '' ent; do
  meta=${ent%%$'\t'*}
  path=${ent#*$'\t'}
  read -r emode etype esha <<<"$meta"
  [ "$etype" = blob ] || refuse "commit $head: $path is a $etype (a submodule or a nested entry), not a file"
  case "$emode" in
    100644 | 100755) ;;
    120000) refuse "commit $head: $path is a symlink: the mirror holds plain files only" ;;
    *) refuse "commit $head: $path has the unusual mode $emode: the mirror holds plain files only" ;;
  esac
  [[ "$path" == proto/* ]] && [[ "$path" =~ ^[A-Za-z0-9._/-]+$ ]] || refuse "commit $head: the file name '$path' is outside [A-Za-z0-9._/-] or outside proto/"
  rel=${path#proto/}
  mkdir -p "$stage/proto/$(dirname "$rel")"
  git -C "$src" cat-file blob "$esha" >"$stage/proto/$rel" || refuse "cannot read the blob of $path from commit $head"
  committed+=("$rel")
done < <(git -C "$src" ls-tree -r -z "$head" -- proto)
[ "${#committed[@]}" -gt 0 ] || refuse "commit $head holds no file below proto/"

# the copy must BE the committed tree: the same file set, and every file byte for byte the blob (cmp against git's own
# output, not against a hash of the copy); the tree hash of the copy is then the hash of the committed blobs
[ "$(find "$stage/proto" -type f | wc -l | tr -d ' ')" = "${#committed[@]}" ] || refuse "the copy of proto/ holds a different number of files than commit $head"
while IFS= read -r -d '' ent; do
  meta=${ent%%$'\t'*}; path=${ent#*$'\t'}; read -r _ _ esha <<<"$meta"
  [ -f "$stage/$path" ] && cmp -s "$stage/$path" <(git -C "$src" cat-file blob "$esha") || refuse "the copy of $path differs from the committed blob: nothing was changed"
done < <(git -C "$src" ls-tree -r -z "$head" -- proto)
bash "$here/hash.sh" "$stage/proto" >/dev/null || refuse "the committed proto/ of $head cannot be hashed (unusual file or directory name)"
write_lock "$stage/proto.lock.new" "$mode" "$repo" "$head" "$stage/proto"
bash "$here/check-mirror.sh" --lock "$stage/proto.lock.new" --proto "$stage/proto" >/dev/null || refuse "the new proto.lock does not describe the new proto/ (see above): nothing was changed"

# swap: only now is the private repository touched. A rename dance with a rollback: the old proto/ and proto.lock are
# parked in $stage/old, the new proto/ is renamed into place, then proto.lock; the result is checked with check-mirror
# and, when anything fails, the old state is put back (the stage, with the old copy, is kept if even that fails).
mkdir "$stage/old"
had_proto=0
had_lock=0
if [ -e "$proto" ]; then had_proto=1; mv "$proto" "$stage/old/proto" || refuse "cannot move the old proto/ aside: nothing was changed"; fi
if [ -e "$lock" ]; then had_lock=1; cp -p "$lock" "$stage/old/proto.lock" || { [ "$had_proto" = 0 ] || mv "$stage/old/proto" "$proto"; refuse "cannot back up the old proto.lock: nothing was changed"; }; fi
keep_stage=1
rollback() {
  local ok=1
  rm -rf "$proto" || ok=0
  if [ "$had_proto" = 1 ]; then mv "$stage/old/proto" "$proto" || ok=0; fi
  if [ "$had_lock" = 1 ]; then mv -f "$stage/old/proto.lock" "$lock" || ok=0; else rm -f "$lock" || ok=0; fi
  [ "$ok" = 1 ] && keep_stage=0
  return 0
}
mv "$stage/proto" "$proto" || { rollback; refuse "cannot move the new proto/ into place: the previous state was restored"; }
mv -f "$stage/proto.lock.new" "$lock" || { rollback; refuse "cannot write proto.lock: the previous state was restored"; }
if ! { [ -f "$lock" ] && [ ! -L "$lock" ] && [ -d "$proto" ] && [ ! -L "$proto" ] && bash "$here/check-mirror.sh" --root "$root" >/dev/null; }; then
  rollback
  refuse "the final check of the new proto/ and proto.lock failed: the previous state was restored"
fi
keep_stage=0
trap - EXIT
rm -rf "$stage"
echo "sync: proto/ replaced from $head, proto.lock rewritten (mode=$mode)"
