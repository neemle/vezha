#!/usr/bin/env bash
# Self-test of the proto mirror tooling (VEZHA-59 M4): hash.sh, check-mirror.sh and sync.sh. Plants one failure per
# rule in throwaway copies of the real proto/ and proto.lock and checks that the check goes red with the right
# message, that harmless variants stay green, and that a refused sync changes nothing.
#
#   test-proto-mirror.sh
#
# Offline, no network, no cargo. Needs bash >= 4, GNU sed/find/sort/tar, sha256sum and (for the sync cases) git;
# without git the sync cases print SKIP. Run it in the vezha165-live:1 container (the host may lack git/tar):
#   git archive HEAD | docker run -i --rm vezha165-live:1 bash -c 'mkdir /w && tar -x -C /w && bash /w/scripts/proto-mirror/test-proto-mirror.sh'
# Every scratch directory lives under mktemp and is removed on exit. NOT wired into CI (the mirror is not armed):
# see "Arming the proto mirror check" in ci/README.md. Exit 0 = every case behaved.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail
export LC_ALL=C

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
hash_sh="$here/hash.sh"
check_sh="$here/check-mirror.sh"
sync_sh="$here/sync.sh"
for f in "$hash_sh" "$check_sh" "$sync_sh"; do
  bash -n "$f" || { echo "test-proto-mirror: $f does not parse" >&2; exit 1; }
done
[ -d "$root/proto" ] && [ -f "$root/proto.lock" ] || { echo "test-proto-mirror: proto/ and proto.lock not found in $root" >&2; exit 2; }

tmp=$(mktemp -d)
trap "rm -rf '$tmp'" EXIT

pass=0
fail=0
ok() { pass=$((pass + 1)); printf '  ok    %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf '  FAIL  %s\n' "$1"; }

if command -v sha256sum >/dev/null 2>&1; then sha() { sha256sum | cut -c1-64; }; else sha() { shasum -a 256 | cut -c1-64; }; fi

n=0
mkroot() { # a fresh private-repo copy (real proto/ + proto.lock) in $r
  n=$((n + 1))
  r="$tmp/r$n"
  mkdir -p "$r"
  cp -R "$root/proto" "$r/proto"
  cp "$root/proto.lock" "$r/proto.lock"
}
cm() { rc=0; out=$(bash "$check_sh" --root "$r" 2>&1) || rc=$?; }
# expect_cm WANT_RC DESCRIPTION [PATTERN]: the check of $r ends with WANT_RC and (when given) names PATTERN
expect_cm() {
  local want=$1 desc=$2 pat=${3:-}
  cm
  if [ "$rc" != "$want" ]; then bad "$desc (exit $rc, wanted $want)"; printf '%s\n' "$out" | tail -4; return; fi
  if [ -n "$pat" ] && ! grep -qF -- "$pat" <<<"$out"; then bad "$desc (exit $rc but the report does not say: $pat)"; printf '%s\n' "$out" | tail -4; return; fi
  ok "$desc"
}
tree_of() { bash "$hash_sh" "$1"; }

printf '[1] hash.sh\n'
h=$(tree_of "$root/proto")
if [[ "$h" =~ ^[0-9a-f]{64}$ ]]; then ok "the tree hash is 64 lower-case hex digits"; else bad "tree hash shape: $h"; fi
locked=$(sed -n 's/^tree_sha256=//p' "$root/proto.lock")
if [ "$h" = "$locked" ]; then ok "the real proto/ hashes to the tree_sha256 of the committed proto.lock"; else bad "real proto/ ($h) differs from proto.lock ($locked): re-pin with sync.sh --relock"; fi

# known answer, computed here by a different route (printf of the expected list into sha256sum)
ka="$tmp/ka"
mkdir -p "$ka/sub"
printf 'x\n' >"$ka/a.proto"
printf 'y\n' >"$ka/sub/b.proto"
want=$(printf 'a.proto\t%s\nsub/b.proto\t%s\n' "$(printf 'x\n' | sha)" "$(printf 'y\n' | sha)" | sha)
if [ "$(tree_of "$ka")" = "$want" ]; then ok "known answer: sha256 of the sorted path<TAB>sha256 list"; else bad "known answer differs"; fi
want_list=$(printf 'a.proto\t%s\nsub/b.proto\t%s' "$(printf 'x\n' | sha)" "$(printf 'y\n' | sha)")
if [ "$(bash "$hash_sh" --list "$ka")" = "$want_list" ]; then ok "--list prints the hashed list"; else bad "--list output differs"; fi

# order, creation time and mtime do not matter
ord="$tmp/ord"
mkdir -p "$ord/sub"
printf 'y\n' >"$ord/sub/b.proto"
touch -d '2001-01-01 00:00:00' "$ord/sub/b.proto" 2>/dev/null || true
printf 'x\n' >"$ord/a.proto"
if [ "$(tree_of "$ord")" = "$want" ]; then ok "creation order and mtime do not change the hash"; else bad "hash depends on creation order or mtime"; fi
# sorting is bytewise, not locale-aware: `B.proto` sorts before `a.proto`
mkdir -p "$tmp/srt"
printf 'x\n' >"$tmp/srt/a.proto"
printf 'x\n' >"$tmp/srt/B.proto"
if [ "$(bash "$hash_sh" --list "$tmp/srt" | head -n 1 | cut -f1)" = B.proto ]; then ok "paths are sorted bytewise (B before a)"; else bad "sort order is not bytewise"; fi

# CRLF == LF for text; a lone CR and a binary file are kept as they are
mkdir -p "$tmp/lf" "$tmp/crlf" "$tmp/lone" "$tmp/binlf" "$tmp/bincrlf"
printf 'line one\nline two\n' >"$tmp/lf/t.proto"
printf 'line one\r\nline two\r\n' >"$tmp/crlf/t.proto"
printf 'line one\rline two\n' >"$tmp/lone/t.proto"
if [ "$(tree_of "$tmp/lf")" = "$(tree_of "$tmp/crlf")" ]; then ok "CRLF and LF input give the same hash"; else bad "CRLF changes the hash"; fi
if [ "$(tree_of "$tmp/lf")" != "$(tree_of "$tmp/lone")" ]; then ok "a lone CR (not before an LF) is content, not normalised away"; else bad "lone CR dropped"; fi
printf 'a\0b\nc\n' >"$tmp/binlf/f.bin"
printf 'a\0b\r\nc\n' >"$tmp/bincrlf/f.bin"
if [ "$(tree_of "$tmp/binlf")" != "$(tree_of "$tmp/bincrlf")" ]; then ok "a binary file (NUL byte) is hashed as it is, CR included"; else bad "binary file was LF-normalised"; fi

# every change of the tree changes the hash
mkdir -p "$tmp/chg"
cp -R "$ka/." "$tmp/chg/"
printf 'x!\n' >"$tmp/chg/a.proto"
if [ "$(tree_of "$tmp/chg")" != "$want" ]; then ok "an edited file changes the hash"; else bad "edit not seen"; fi
mkdir -p "$tmp/ren"
cp -R "$ka/." "$tmp/ren/"
mv "$tmp/ren/a.proto" "$tmp/ren/c.proto"
if [ "$(tree_of "$tmp/ren")" != "$want" ]; then ok "a renamed file (same content) changes the hash"; else bad "rename not seen"; fi
mkdir -p "$tmp/emp"
cp -R "$ka/." "$tmp/emp/"
: >"$tmp/emp/empty.proto"
if [ "$(tree_of "$tmp/emp")" != "$want" ]; then ok "an added empty file changes the hash"; else bad "added empty file not seen"; fi
mkdir -p "$tmp/dir"
cp -R "$ka/." "$tmp/dir/"
mkdir -p "$tmp/dir/emptydir"
if [ "$(tree_of "$tmp/dir")" = "$want" ]; then ok "an empty directory is not content"; else bad "empty directory changed the hash"; fi
mkdir -p "$tmp/none"
if [ "$(tree_of "$tmp/none")" = "$(printf '' | sha)" ]; then ok "an empty tree hashes to the sha256 of the empty list"; else bad "empty tree hash"; fi

# refused trees (exit 2)
rc=0; bash "$hash_sh" "$tmp/does-not-exist" >/dev/null 2>&1 || rc=$?
if [ "$rc" = 2 ]; then ok "a missing directory is refused (exit 2)"; else bad "missing directory: exit $rc"; fi
mkdir -p "$tmp/sp"
printf 'x\n' >"$tmp/sp/a b.proto"
rc=0; bash "$hash_sh" "$tmp/sp" >/dev/null 2>&1 || rc=$?
if [ "$rc" = 2 ]; then ok "a file name with a space is refused (exit 2)"; else bad "space in file name: exit $rc"; fi
mkdir -p "$tmp/sl"
printf 'x\n' >"$tmp/sl/a.proto"
if ln -s a.proto "$tmp/sl/link.proto" 2>/dev/null && [ -L "$tmp/sl/link.proto" ]; then
  rc=0; bash "$hash_sh" "$tmp/sl" >/dev/null 2>&1 || rc=$?
  if [ "$rc" = 2 ]; then ok "a symlink inside the tree is refused (exit 2)"; else bad "symlink: exit $rc"; fi
else
  printf '  SKIP  symlinks cannot be created here\n'
fi

printf '[2] check-mirror.sh: the real tree and the planted failures\n'
mkroot
expect_cm 0 "control: the real proto/ matches the real proto.lock" "matches proto.lock"

mkroot
sed -i 's/License levels/license levels/' "$r/proto/vezha/v1/common.proto"
expect_cm 1 "one edited byte in a .proto without a lock change is red" "changed: vezha/v1/common.proto"

mkroot
printf '\n' >>"$r/proto/vezha/v1/events.proto"
expect_cm 1 "one appended newline is red (the normalisation hides CR only)" "changed: vezha/v1/events.proto"

mkroot
printf 'syntax = "proto3";\n' >"$r/proto/vezha/v1/extra.proto"
expect_cm 1 "an added file is red" "added: vezha/v1/extra.proto"

mkroot
rm "$r/proto/vezha/v1/live_view.proto"
expect_cm 1 "a removed file is red" "removed: vezha/v1/live_view.proto"

mkroot
mv "$r/proto/vezha/v1/common.proto" "$r/proto/vezha/v1/common2.proto"
expect_cm 1 "a renamed file is red (one removed, one added)" "removed: vezha/v1/common.proto"

mkroot
for f in "$r"/proto/vezha/v1/*.proto; do sed -i 's/$/\r/' "$f"; done
expect_cm 0 "every file converted to CRLF stays green (equivalence)" "matches proto.lock"

mkroot
sed -i 's/^tree_sha256=\(.\)/tree_sha256=0\1/; s/^tree_sha256=\(.\{64\}\).*/tree_sha256=\1/' "$r/proto.lock"
expect_cm 1 "the lock tree hash edited by hand is red" "disagrees with itself"

mkroot
sed -i '0,/^file vezha\/v1\/common.proto [0-9a-f]\{4\}/s//file vezha\/v1\/common.proto 0000/' "$r/proto.lock"
expect_cm 1 "a file line of the lock edited by hand is red" "disagrees with itself"

mkroot
rm "$r/proto.lock"
expect_cm 1 "a missing lock is red" "is missing"

mkroot
: >"$r/proto.lock"
expect_cm 1 "an empty lock is red"

mkroot
printf 'mode=monorepo\n' >>"$r/proto.lock"
expect_cm 1 "a key given twice is red" "given twice"

mkroot
printf 'surprise=1\n' >>"$r/proto.lock"
expect_cm 1 "an unknown line in the lock is red" "not a comment, key=value or file line"

mkroot
sed -i 's/^mode=monorepo/mode=wild/' "$r/proto.lock"
expect_cm 1 "an unknown mode is red" "mode must be"

mkroot
sed -i 's/^public_commit=UNSET/public_commit=abc123/' "$r/proto.lock"
expect_cm 1 "a malformed public commit is red" "public_commit must be"

mkroot
sed -i 's#^source_repo=UNSET#source_repo=https://user:secret@example.invalid/x#' "$r/proto.lock"
expect_cm 1 "a source repository with credentials is red" "source_repo must be"

mkroot
sed -i 's/^mode=monorepo/mode=mirror/' "$r/proto.lock"
expect_cm 1 "mode=mirror with an UNSET public commit is red" "mode=mirror needs a real public_commit"

mkroot
sed -i 's/^mode=monorepo/mode=mirror/; s/^public_commit=UNSET/public_commit=0123456789abcdef0123456789abcdef01234567/; s#^source_repo=UNSET#source_repo=https://example.invalid/org/repo#' "$r/proto.lock"
expect_cm 0 "mode=mirror with a commit and a source repository is green when the bytes match" "mode=mirror"

mkroot
rm -r "$r/proto"
expect_cm 1 "a missing proto/ is red" "is not a directory"

mkroot
if ln -s common.proto "$r/proto/vezha/v1/link.proto" 2>/dev/null && [ -L "$r/proto/vezha/v1/link.proto" ]; then
  expect_cm 2 "a symlink in proto/ is refused (exit 2)" "cannot be hashed"
fi

mkroot
printf 'syntax = "proto3";\n' >"$r/proto/vezha/v1/extra.proto"
rc=0; bash "$sync_sh" --relock --root "$r" >/dev/null 2>&1 || rc=$?
if [ "$rc" = 0 ]; then ok "sync.sh --relock after a proto change exits 0"; else bad "relock exit $rc"; fi
# the report names the number of files: of the whole tree (it grows with every conformance frame; the old literal
# "7 files" only matched by accident, as the tail of "37 files")
nfiles=$(find "$r/proto" -type f | wc -l | tr -d ' ')
expect_cm 0 "after the re-pin (same commit as the change) the check is green again" ", ${nfiles} files,"

printf '[3] sync.sh: relock rules\n'
mkroot
sed -i 's/^mode=monorepo/mode=mirror/' "$r/proto.lock"
rc=0; out=$(bash "$sync_sh" --relock --root "$r" 2>&1) || rc=$?
if [ "$rc" = 1 ] && grep -q 'mode=mirror' <<<"$out"; then ok "--relock is refused in mode=mirror"; else bad "relock in mirror mode: exit $rc"; fi
mkroot
cp "$r/proto.lock" "$tmp/lock.before"
bash "$sync_sh" --relock --root "$r" >/dev/null
if cmp -s "$r/proto.lock" "$tmp/lock.before"; then ok "--relock on an unchanged tree rewrites the same lock (deterministic)"; else bad "relock is not idempotent"; fi
rc=0; bash "$sync_sh" --relock --root "$r" --arm >/dev/null 2>&1 || rc=$?
if [ "$rc" = 2 ]; then ok "--relock with --arm is a usage error"; else bad "relock --arm: exit $rc"; fi

printf '[4] sync.sh: from a public checkout\n'
if ! command -v git >/dev/null 2>&1; then
  printf '  SKIP  git is not available here: the sync-from-checkout cases need it\n'
else
  gitq() { git -C "$1" -c user.name=Fixture -c user.email=fixture@example.com -c commit.gpgsign=false -c core.autocrlf=false "${@:2}"; }
  # a public repository whose proto/ differs from the private one (one added message, one removed file)
  pub="$tmp/pub"
  mkdir -p "$pub"
  cp -R "$root/proto" "$pub/proto"
  printf '\n// added in the public repository\nmessage PublicOnly {}\n' >>"$pub/proto/vezha/v1/common.proto"
  rm "$pub/proto/vezha/v1/live_view.proto"
  printf '# public repo\n' >"$pub/README.md"
  gitq "$pub" init -q
  gitq "$pub" add -A
  gitq "$pub" commit -q -m initial
  c1=$(gitq "$pub" rev-parse HEAD)
  repo_url=https://example.invalid/org/vezha-agent
  snap() { { bash "$hash_sh" "$1/proto"; cat "$1/proto.lock"; } | sha; }
  leftovers() { find "$1" -maxdepth 1 -name '.proto-sync.*' -o -maxdepth 1 -name '.proto-lock.*' | head -n 1; }

  mkroot
  rc=0; out=$(bash "$sync_sh" "$pub" --expect-commit "$c1" --source-repo "$repo_url" --root "$r" 2>&1) || rc=$?
  if [ "$rc" = 0 ]; then ok "sync from a clean checkout at the expected commit exits 0"; else bad "sync exit $rc"; printf '%s\n' "$out" | tail -3; fi
  expect_cm 0 "after the sync the check is green" "mode=monorepo"
  if [ "$(tree_of "$r/proto")" = "$(tree_of "$pub/proto")" ]; then ok "proto/ is byte-equal to the public proto/ (the removed file is gone too)"; else bad "proto/ differs from the public tree"; fi
  if grep -q "^public_commit=$c1\$" "$r/proto.lock" && grep -q "^source_repo=$repo_url\$" "$r/proto.lock"; then ok "the lock names the public commit and the source repository"; else bad "lock lacks the commit or repository"; fi
  if [ -z "$(leftovers "$r")" ]; then ok "no scratch directory is left behind"; else bad "scratch left: $(leftovers "$r")"; fi

  mkroot
  rc=0; bash "$sync_sh" "$pub" --expect-commit "$c1" --source-repo "$repo_url" --arm --root "$r" >/dev/null 2>&1 || rc=$?
  if [ "$rc" = 0 ]; then ok "sync --arm exits 0"; else bad "sync --arm exit $rc"; fi
  expect_cm 0 "armed: mode=mirror with the real commit passes the check" "mode=mirror"
  if ! grep -q '^mode=mirror$' "$r/proto.lock"; then bad "--arm did not set mode=mirror"; fi

  mkroot
  rc=0; bash "$sync_sh" "$pub" --expect-commit "$c1" --arm --root "$r" >/dev/null 2>&1 || rc=$?
  if [ "$rc" = 1 ]; then ok "--arm without a source repository is refused"; else bad "arm without repo: exit $rc"; fi

  # refused syncs change nothing
  mkroot
  before=$(snap "$r")
  wrong="${c1%?}0"
  [ "$wrong" != "$c1" ] || wrong="${c1%?}1"
  rc=0; out=$(bash "$sync_sh" "$pub" --expect-commit "$wrong" --root "$r" 2>&1) || rc=$?
  if [ "$rc" = 1 ] && grep -q 'not at the expected commit' <<<"$out"; then ok "a wrong public commit fails"; else bad "wrong commit: exit $rc"; fi
  if [ "$before" = "$(snap "$r")" ] && [ -z "$(leftovers "$r")" ]; then ok "  ... and proto/ and proto.lock are untouched"; else bad "wrong commit changed the private repository"; fi

  rc=0; bash "$sync_sh" "$pub" --root "$r" >/dev/null 2>&1 || rc=$?
  if [ "$rc" = 2 ]; then ok "a sync without --expect-commit is a usage error"; else bad "no expect-commit: exit $rc"; fi
  rc=0; bash "$sync_sh" "$pub" --expect-commit abc123 --root "$r" >/dev/null 2>&1 || rc=$?
  if [ "$rc" = 2 ]; then ok "a short --expect-commit is a usage error"; else bad "short commit: exit $rc"; fi
  rc=0; bash "$sync_sh" "$pub" --expect-commit "$c1" --source-repo 'https://user:pw@example.invalid/x' --root "$r" >/dev/null 2>&1 || rc=$?
  if [ "$rc" = 2 ] && [ "$before" = "$(snap "$r")" ]; then ok "a source repository with credentials is refused, nothing changed"; else bad "credential URL: exit $rc"; fi

  rc=0; bash "$sync_sh" "$tmp/lf" --expect-commit "$c1" --root "$r" >/dev/null 2>&1 || rc=$?
  if [ "$rc" = 1 ] && [ "$before" = "$(snap "$r")" ]; then ok "a directory that is not a git checkout is refused"; else bad "non-git source: exit $rc"; fi

  # a dirty public proto/
  dirty="$tmp/pubdirty"
  cp -R "$pub" "$dirty"
  printf '// local edit\n' >>"$dirty/proto/vezha/v1/events.proto"
  rc=0; out=$(bash "$sync_sh" "$dirty" --expect-commit "$c1" --root "$r" 2>&1) || rc=$?
  if [ "$rc" = 1 ] && grep -q 'not clean' <<<"$out" && [ "$before" = "$(snap "$r")" ]; then ok "a modified public proto/ is refused, nothing changed"; else bad "dirty source: exit $rc"; fi
  untr="$tmp/pubuntracked"
  cp -R "$pub" "$untr"
  printf 'x\n' >"$untr/proto/vezha/v1/untracked.proto"
  rc=0; out=$(bash "$sync_sh" "$untr" --expect-commit "$c1" --root "$r" 2>&1) || rc=$?
  if [ "$rc" = 1 ] && grep -q 'not clean' <<<"$out" && [ "$before" = "$(snap "$r")" ]; then ok "an untracked file in the public proto/ is refused, nothing changed"; else bad "untracked source file: exit $rc"; fi

  # a public commit without proto/
  nop="$tmp/pubnop"
  mkdir -p "$nop"
  printf 'x\n' >"$nop/README.md"
  gitq "$nop" init -q
  gitq "$nop" add -A
  gitq "$nop" commit -q -m initial
  cn=$(gitq "$nop" rev-parse HEAD)
  rc=0; out=$(bash "$sync_sh" "$nop" --expect-commit "$cn" --root "$r" 2>&1) || rc=$?
  if [ "$rc" = 1 ] && grep -q 'no proto/' <<<"$out" && [ "$before" = "$(snap "$r")" ]; then ok "a public commit without proto/ is refused"; else bad "no proto/: exit $rc"; fi

  # a committed symlink in the public proto/
  sym="$tmp/pubsym"
  cp -R "$pub" "$sym"
  if ln -s common.proto "$sym/proto/vezha/v1/link.proto" 2>/dev/null && [ -L "$sym/proto/vezha/v1/link.proto" ]; then
    gitq "$sym" add -A
    gitq "$sym" commit -q -m symlink
    cs=$(gitq "$sym" rev-parse HEAD)
    rc=0; out=$(bash "$sync_sh" "$sym" --expect-commit "$cs" --root "$r" 2>&1) || rc=$?
    if [ "$rc" = 1 ] && [ "$before" = "$(snap "$r")" ] && [ -z "$(leftovers "$r")" ]; then ok "a symlink committed in the public proto/ is refused, nothing changed"; else bad "symlink source: exit $rc"; fi
  else
    printf '  SKIP  symlinks cannot be created here\n'
  fi

  # the sync takes the COMMITTED tree, not the working tree: a CRLF working copy of a clean checkout is not "dirty"
  # for git on every platform, but here it is simply enough that HEAD content is what lands
  mkroot
  bash "$sync_sh" "$pub" --expect-commit "$c1" --root "$r" >/dev/null
  if cmp -s "$r/proto/vezha/v1/common.proto" "$pub/proto/vezha/v1/common.proto"; then ok "the copied file is the committed content"; else bad "copied content differs"; fi
fi

printf '\n%d ok, %d failed\n' "$pass" "$fail"
[ "$fail" = 0 ]
