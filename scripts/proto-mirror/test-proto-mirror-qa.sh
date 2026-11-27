#!/usr/bin/env bash
# Independent QA self-test of the proto mirror tooling (VEZHA-59 M4 QA): cases the developer's self-test
# (test-proto-mirror.sh) does not cover. Offline, no network, scratch under mktemp (removed on exit).
#
#   test-proto-mirror-qa.sh
#
# Two kinds of case:
#   ok    behaviour that must hold today (a regression turns the run red, exit 1);
#   GAP   a defect found by QA and reported, NOT fixed here (the production script is not touched by QA): the case states
#         the behaviour that SHOULD hold. A GAP is printed and counted but does not fail the run; when the script is fixed
#         the case turns into "ok (gap closed)". QA_STRICT=1 makes every open GAP a failure.
# The second implementation of the tree hash is Python 3 (skipped, loudly, where python3 is missing).
# Needs bash >= 4, git, GNU find/sed/sort/tr, sha256sum. Run in the vezha165-live:1 container where the host lacks them.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -uo pipefail
export LC_ALL=C

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
H="$here/hash.sh"
C="$here/check-mirror.sh"
S="$here/sync.sh"
tmp=$(mktemp -d)
trap "rm -rf '$tmp'" EXIT

pass=0; fail=0; gaps=0
ok() { pass=$((pass + 1)); printf '  ok    %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf '  FAIL  %s\n' "$1"; }
# gap DESCRIPTION STATUS : STATUS 0 = the desired behaviour holds (gap closed)
gap() {
  if [ "$2" = 0 ]; then pass=$((pass + 1)); printf '  ok    %s (gap closed)\n' "$1"
  else gaps=$((gaps + 1)); printf '  GAP   %s\n' "$1"; [ "${QA_STRICT:-0}" != 1 ] || fail=$((fail + 1)); fi
}
# fixed DESCRIPTION STATUS: a finding of the QA that the QA-fix batch closed: STATUS 0 holds, anything else is a plain failure (not a gap)
fixed() { if [ "$2" = 0 ]; then ok "$1"; else bad "$1"; fi; }
want() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }
sha() { sha256sum | cut -c1-64; }

# a small tree with a name set that tells sort orders apart
mk() { rm -rf "$tmp/p"; mkdir -p "$tmp/p/vezha/v1"; printf 'syntax = "proto3";\nmessage A {}\n' >"$tmp/p/vezha/v1/a.proto"; }
tree_hash() { bash "$H" "$1" 2>/dev/null; }
# the second implementation (python): NUL = binary raw, else CRLF -> LF, bytewise sort of paths, sha256 of path<TAB>sha<LF> lines
pyhash() {
  python3 -I - "$1" <<'PY'
import os, sys, hashlib
root = sys.argv[1]
ents = []
for dp, dn, fn in os.walk(root):
    for f in fn:
        p = os.path.join(dp, f)
        rel = os.path.relpath(p, root).replace(os.sep, '/')
        b = open(p, 'rb').read()
        if b'\0' not in b:
            b = b.replace(b'\r\n', b'\n')
        ents.append((rel.encode(), hashlib.sha256(b).hexdigest()))
ents.sort()
print(hashlib.sha256(b''.join(r + b'\t' + h.encode() + b'\n' for r, h in ents)).hexdigest())
PY
}

printf '[1] the hash against an independent implementation\n'
if command -v python3 >/dev/null 2>&1; then
  want "the real proto/ tree hash equals the python recomputation" '[ "$(tree_hash "$root/proto")" = "$(pyhash "$root/proto")" ]'
  want "the committed proto.lock tree_sha256 equals the python recomputation" 'grep -qx "tree_sha256=$(pyhash "$root/proto")" "$root/proto.lock"'
  mk; for f in Z B a-b a.b a_b A.proto z.proto; do printf 'x%s' "$f" >"$tmp/p/$f"; done; mkdir -p "$tmp/p/a"; printf 'y' >"$tmp/p/a/b"; printf 'h' >"$tmp/p/.hidden"; printf 'bin\0\r\n' >"$tmp/p/bin"; printf 'c\r\nd\r\n' >"$tmp/p/crlf"; printf 'foo\r' >"$tmp/p/cr_eof"; printf 'a\r\r\nb\r' >"$tmp/p/crcr_eof"; printf '\r' >"$tmp/p/only_cr"; printf '\r\n' >"$tmp/p/only_crlf"
  want "an awkward name set (case, - . _ and / neighbours, hidden file, binary, CRLF) hashes like the python recomputation" '[ "$(tree_hash "$tmp/p")" = "$(pyhash "$tmp/p")" ]'
else
  echo "  SKIP  python3 is not available: the second implementation was not run"
fi

printf '[2] canonical form\n'
mk; a=$(tree_hash "$tmp/p")
want "LC_ALL=C.utf8 or LANG changes nothing (the script pins its own locale)" '[ "$(LC_ALL=C.utf8 LANG=C.utf8 bash "$H" "$tmp/p" 2>/dev/null || LC_ALL=C bash "$H" "$tmp/p")" = "$a" ]'
mk; printf 'a\rb\n' >"$tmp/p/f"; x=$(tree_hash "$tmp/p"); printf 'ab\n' >"$tmp/p/f"; y=$(tree_hash "$tmp/p")
want "a lone CR inside a line is content (not normalised away)" '[ "$x" != "$y" ]'
mk; printf 'foo\r\r\n' >"$tmp/p/f"; x=$(tree_hash "$tmp/p"); printf 'foo\r\n' >"$tmp/p/f"; y=$(tree_hash "$tmp/p"); printf 'foo\n' >"$tmp/p/f"; z=$(tree_hash "$tmp/p")
want "CR CR LF differs from CR LF (only ONE CR before an LF is dropped); CR LF equals LF" '[ "$x" != "$y" ] && [ "$y" = "$z" ]'
mk; printf 'foo\n' >"$tmp/p/f"; x=$(tree_hash "$tmp/p"); printf 'foo' >"$tmp/p/f"; y=$(tree_hash "$tmp/p")
want "the newline at the end of a file is content" '[ "$x" != "$y" ]'
mk; printf 'foo\r' >"$tmp/p/f"; x=$(tree_hash "$tmp/p"); printf 'foo' >"$tmp/p/f"; y=$(tree_hash "$tmp/p")
fixed "a CR at the very end of a file (no LF after it) is content" "$([ "$x" != "$y" ] && echo 0 || echo 1)"
mk; printf 'foo\r\r' >"$tmp/p/f"; x=$(tree_hash "$tmp/p"); printf 'foo\r' >"$tmp/p/f"; y=$(tree_hash "$tmp/p"); printf 'foo' >"$tmp/p/f"; z=$(tree_hash "$tmp/p")
want "N7: CR CR at the end, one CR at the end and none are three different contents" '[ "$x" != "$y" ] && [ "$y" != "$z" ] && [ "$x" != "$z" ]'
mk; printf 'a\r\nb\r' >"$tmp/p/f"; x=$(tree_hash "$tmp/p"); printf 'a\nb\r' >"$tmp/p/f"; y=$(tree_hash "$tmp/p"); printf 'a\nb' >"$tmp/p/f"; z=$(tree_hash "$tmp/p")
want "N7: a CRLF line followed by a last line that ends with a lone CR: the CRLF is an LF, the lone CR stays" '[ "$x" = "$y" ] && [ "$y" != "$z" ]'
mk; printf '\r' >"$tmp/p/f"; x=$(tree_hash "$tmp/p"); : >"$tmp/p/f"; y=$(tree_hash "$tmp/p")
want "N7: a file that is one CR differs from an empty file" '[ "$x" != "$y" ]'
mk; printf 'a\r\nb\0\r\n' >"$tmp/p/f"; x=$(tree_hash "$tmp/p"); printf 'a\nb\0\n' >"$tmp/p/f"; y=$(tree_hash "$tmp/p")
want "a file with a NUL byte is binary: its CRLF is NOT normalised" '[ "$x" != "$y" ]'
mk; a=$(tree_hash "$tmp/p"); mkdir -p "$tmp/p/empty/deeper"; chmod +x "$tmp/p/vezha/v1/a.proto"; b=$(tree_hash "$tmp/p")
want "empty directories and permission bits are not part of the hash (documented, git does not track them either)" '[ "$a" = "$b" ]'
mk; a=$(tree_hash "$tmp/p"); printf 'h' >"$tmp/p/.hidden"; b=$(tree_hash "$tmp/p")
want "a hidden file is part of the hash" '[ "$a" != "$b" ]'
mk; printf 'x' >"$tmp/p/A.proto"; printf 'x' >"$tmp/p/a.proto"
want "names that differ only by case are both listed (a case-insensitive checkout loses one: the check then reports it)" '[ "$(bash "$H" --list "$tmp/p" | cut -f1 | grep -ci "^a.proto$")" = 2 ]'
mk; ln -s vezha "$tmp/p/dirlink" 2>/dev/null && { bash "$H" "$tmp/p" >/dev/null 2>&1; rc=$?; want "a symlink to a directory is refused with exit 2" '[ "$rc" = 2 ]'; } || echo "  SKIP  symlinks cannot be created here"
for nm in 'a b' 'é' $'a\tb'; do
  mk; printf 'x' >"$tmp/p/$nm"; bash "$H" "$tmp/p" >/dev/null 2>&1; rc=$?
  want "a file name outside [A-Za-z0-9._/-] is refused (exit 2): $(printf '%q' "$nm")" '[ "$rc" = 2 ]'
done
# a file name with a newline: the name check works on lines, so 'x<LF>y.proto' looks like the two names x and y.proto
mk; printf 'x' >"$tmp/p/x"; printf 'y' >"$tmp/p/y.proto"; printf 'evil' >"$tmp/p/x"$'\n'"y.proto"; bash "$H" "$tmp/p" >/dev/null 2>&1; rc=$?
fixed "a file name with a newline is refused with exit 2" "$([ "$rc" = 2 ] && echo 0 || echo 1)"
mk; printf 'evil' >"$tmp/p/a"$'\n'"b"; bash "$H" "$tmp/p" >/dev/null 2>&1; rc=$?
fixed "a lone newline-named file is refused with exit 2" "$([ "$rc" = 2 ] && echo 0 || echo 1)"
mk; mkdir "$tmp/p/d"$'\n'"e"; printf 'evil' >"$tmp/p/d"$'\n'"e/f.proto"; err=$(bash "$H" "$tmp/p" 2>&1 >/dev/null); rc=$?
want "N6: a DIRECTORY name with a newline is refused with exit 2 and a clear message" '[ "$rc" = 2 ] && grep -q "refused name" <<<"$err"'
mk; printf 'evil' >"$tmp/p/a"$'\n'"b"; err=$(bash "$H" --list "$tmp/p" 2>&1 >/dev/null); rc=$?
want "N6: --list refuses a newline name too and prints no list (exit 2)" '[ "$rc" = 2 ] && [ -z "$(bash "$H" --list "$tmp/p" 2>/dev/null)" ]'

printf '[3] check-mirror: lock handling and modes\n'
fresh() { rm -rf "$tmp/r"; mkdir -p "$tmp/r"; cp -R "$root/proto" "$tmp/r/proto"; cp "$root/proto.lock" "$tmp/r/proto.lock"; }
cm() { rc=0; out=$(bash "$C" --root "$tmp/r" "$@" 2>&1) || rc=$?; }
red() { local d=$1 want_rc=$2 pat=$3; shift 3; cm "$@"; if [ "$rc" = "$want_rc" ] && grep -qF -- "$pat" <<<"$out"; then ok "$d"; else bad "$d (rc $rc, wanted $want_rc, pattern: $pat)"; printf '%s\n' "$out" | tail -2; fi; }
fresh; cm; want "the real tree and lock are green" '[ "$rc" = 0 ]'
rc=0; out=$(cd / && bash "$C" --root "$root" 2>&1) || rc=$?; want "the check works from another working directory" '[ "$rc" = 0 ]'
fresh; : >"$tmp/r/proto.lock"; red "an empty lock is red" 1 "mode must be"
fresh; head -c 200 /dev/urandom | tr -d '\n=' >"$tmp/r/proto.lock"; red "a garbled (random bytes) lock is red" 1 "not a comment"
fresh; echo 'extra=1' >>"$tmp/r/proto.lock"; red "an unknown key in the lock is red" 1 "not a comment, key=value or file line"
fresh; sed -i 's/^mode=monorepo/mode=mirror/' "$tmp/r/proto.lock"; red "mode=mirror with an UNSET commit is red (UNSET is allowed in monorepo mode only)" 1 "mode=mirror needs a real public_commit"
fresh; sed -i 's/^mode=monorepo/mode=mirror/; s/^public_commit=UNSET/public_commit=0123456789abcdef0123456789abcdef01234567/; s#^source_repo=UNSET#source_repo=https://example.invalid/o/r#' "$tmp/r/proto.lock"; cm; want "mode=mirror with a 40-hex commit and a source_repo is green" '[ "$rc" = 0 ] && grep -q "mode=mirror" <<<"$out"'
fresh; sed -i 's/^public_commit=UNSET/public_commit=0123456789ABCDEF0123456789abcdef01234567/' "$tmp/r/proto.lock"; red "an upper-case commit id is red" 1 "public_commit must be"
fresh; sed -i 's#^source_repo=UNSET#source_repo=http://example.invalid/o/r#' "$tmp/r/proto.lock"; red "an http:// source_repo is red" 1 "source_repo must be"
fresh; sed -i 's/$/\r/' "$tmp/r/proto.lock"; cm; want "a lock with CRLF line ends is read like an LF lock (a Windows checkout of the lock)" '[ "$rc" = 0 ]'
fresh; printf '%s' "$(cat "$tmp/r/proto.lock")" >"$tmp/r/proto.lock"; cm; want "a lock without a final newline is read" '[ "$rc" = 0 ]'
fresh; rm "$tmp/r/proto.lock"; mkdir "$tmp/r/proto.lock"; red "a lock that is a directory is red" 1 "missing"
fresh; mv "$tmp/r/proto.lock" "$tmp/r/real.lock"; if ln -s real.lock "$tmp/r/proto.lock" 2>/dev/null; then red "a lock that is a symlink is red" 1 "missing"; else echo "  SKIP  symlinks cannot be created here"; fi
fresh; sed -i 's#^file vezha/v1/common.proto#file ../common.proto#' "$tmp/r/proto.lock"; cm; want "a lock path with .. is red" '[ "$rc" = 1 ]'
fresh; sed -i '/^file /d' "$tmp/r/proto.lock"; red "a lock without file lines is red" 1 "no file line"
fresh; rm -rf "$tmp/r/proto"; red "a missing proto/ is red" 1 "not a directory"
fresh; printf 'x' >"$tmp/r/proto/vezha/v1/extra.proto"; red "an added file is named" 1 "added: vezha/v1/extra.proto"
fresh; rm "$tmp/r/proto/vezha/v1/common.proto"; red "a removed file is named" 1 "removed: vezha/v1/common.proto"
fresh; printf '\n' >>"$tmp/r/proto/vezha/v1/common.proto"; red "one appended newline is a change" 1 "changed: vezha/v1/common.proto"
fresh; mkdir "$tmp/r/proto/vezha/v1/emptydir"; cm; want "an added empty directory is invisible (green, documented)" '[ "$rc" = 0 ]'
red "an unknown option is a usage error (exit 2)" 2 "unknown argument" --bogus
red "a missing --lock value is a usage error (exit 2)" 2 "--lock needs" --lock
fresh; sed -i 's/^mode=monorepo/mode=/' "$tmp/r/proto.lock"; echo 'mode=monorepo' >>"$tmp/r/proto.lock"; cm
fixed "N8: a key given twice is red even when the first one is empty" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
for k in source_repo public_commit tree_sha256; do
  fresh; sed -i "s/^$k=.*/$k=/" "$tmp/r/proto.lock"; grep "^$k=" "$root/proto.lock" >>"$tmp/r/proto.lock"; cm
  fixed "N8: $k given twice (an empty first value, the real one second) is red, rc $rc" "$([ "$rc" = 1 ] && grep -q "given twice" <<<"$out" && echo 0 || echo 1)"
done
fresh; sed -i 's/^file vezha\/v1\/common.proto \(.\)/file vezha\/v1\/common.proto   \1/' "$tmp/r/proto.lock"; cm
want "extra blanks inside a file line are tolerated (the self-hash is over the parsed list, not the lock bytes)" '[ "$rc" = 0 ]'

printf '[4] sync\n'
if ! command -v git >/dev/null 2>&1; then echo "  SKIP  git is not available"; else
  export GIT_CONFIG_GLOBAL="$tmp/gitconfig"; export GIT_CONFIG_NOSYSTEM=1
  git config --global user.email qa@example.invalid; git config --global user.name qa; git config --global init.defaultBranch main
  pub() { rm -rf "$tmp/pub"; mkdir -p "$tmp/pub"; cp -R "$root/proto" "$tmp/pub/proto"; ( cd "$tmp/pub" && git init -q . && git add -A && git commit -q -m c1 && git rev-parse HEAD ); }
  priv() { rm -rf "$tmp/priv"; mkdir -p "$tmp/priv"; cp -R "$root/proto" "$tmp/priv/proto"; cp "$root/proto.lock" "$tmp/priv/proto.lock"; }
  snap() { ( cd "$tmp/priv" && find . -type f | sort | xargs sha256sum | sha256sum | cut -c1-16 ); }
  pubcommit() { ( cd "$tmp/pub" && git add -A 2>/dev/null &&git commit -q -m "$1" && git rev-parse HEAD ); }
  sy() { rc=0; out=$(bash "$S" "$tmp/pub" --expect-commit "$1" --root "$tmp/priv" "${@:2}" 2>&1) || rc=$?; }
  URL=https://example.invalid/o/r
  c=$(pub); priv; sy "$c" --source-repo "$URL" --arm
  want "a sync of the unchanged tree with --arm gives a green mirror-mode check" '[ "$rc" = 0 ] && bash "$C" --root "$tmp/priv" >/dev/null 2>&1 && grep -q "^mode=mirror" "$tmp/priv/proto.lock" && grep -q "^public_commit=$c" "$tmp/priv/proto.lock"'
  want "no scratch directory is left in the private root after a sync" '[ -z "$(find "$tmp/priv" -maxdepth 1 -name ".proto-*" | head -n 1)" ]'
  c=$(pub); ( cd "$tmp/pub" && git rm -q proto/vezha/v1/live_view.proto ); c=$(pubcommit rm); priv; sy "$c"
  want "a file removed upstream is removed in the mirror and the lock follows" '[ "$rc" = 0 ] && [ ! -e "$tmp/priv/proto/vezha/v1/live_view.proto" ] && bash "$C" --root "$tmp/priv" >/dev/null 2>&1'
  c=$(pub); priv; b=$(snap); rc=0; out=$(bash "$S" "$tmp/pub/proto" --expect-commit "$c" --root "$tmp/priv" 2>&1) || rc=$?
  want "a checkout path that is a subdirectory of the repository is refused or fails, and nothing changes" '[ "$rc" != 0 ] && [ "$b" = "$(snap)" ]'
  c=$(pub); ( cd "$tmp/pub" && git tag -a v1 -m t ); t1=$( cd "$tmp/pub" && git rev-parse v1 ); priv; b=$(snap); sy "$t1"
  want "the id of an annotated tag object is not accepted as the commit (nothing changes)" '[ "$rc" = 1 ] && [ "$b" = "$(snap)" ]'
  c=$(pub); priv; b=$(snap); sy "$(printf '%s' "$c" | tr a-f A-F)"
  want "an upper-case --expect-commit is a usage error (exit 2) and nothing changes" '[ "$rc" = 2 ] && [ "$b" = "$(snap)" ]'
  priv; sed -i 's/^mode=monorepo/mode=mirror/' "$tmp/priv/proto.lock"; b=$(snap); rc=0; out=$(bash "$S" --relock --root "$tmp/priv" 2>&1) || rc=$?
  want "--relock is refused in mode=mirror and changes nothing" '[ "$rc" = 1 ] && [ "$b" = "$(snap)" ]'
  priv; if ln -s common.proto "$tmp/priv/proto/vezha/v1/l.proto" 2>/dev/null; then b=$(snap); rc=0; out=$(bash "$S" --relock --root "$tmp/priv" 2>&1) || rc=$?; want "--relock with a symlink in proto/ fails (exit 2) and leaves proto.lock alone" '[ "$rc" = 2 ] && [ "$b" = "$(snap)" ]'; else echo "  SKIP  symlinks cannot be created here"; fi
  # the sync reads the committed blobs (git ls-tree + git cat-file), not git archive: the .gitattributes of the public repository
  # (export-ignore, export-subst, eol) must not act on what is mirrored (finding N1, fixed in the QA-fix batch)
  c=$(pub); printf 'proto/vezha/v1/live_view.proto export-ignore\n' >"$tmp/pub/.gitattributes"; c=$(pubcommit ea); priv; sy "$c"
  committed=$( cd "$tmp/pub" && git ls-tree -r --name-only HEAD proto | wc -l )
  fixed "a sync mirrors every committed file of proto/ although the public .gitattributes says export-ignore for one ($(find "$tmp/priv/proto" -type f | wc -l) of $committed files mirrored, rc $rc)" "$([ "$rc" = 0 ] && [ "$(find "$tmp/priv/proto" -type f | wc -l)" = "$committed" ] && [ -f "$tmp/priv/proto/vezha/v1/live_view.proto" ] && bash "$C" --root "$tmp/priv" >/dev/null 2>&1 && echo 0 || echo 1)"
  c=$(pub); printf 'proto/vezha/v1/common.proto export-subst\n' >"$tmp/pub/.gitattributes"; echo '// $Format:%H$' >>"$tmp/pub/proto/vezha/v1/common.proto"; c=$(pubcommit es); priv; sy "$c"
  fixed "the mirrored bytes are the committed bytes although the public .gitattributes says export-subst (the \$Format\$ placeholder is not expanded, rc $rc)" "$([ "$rc" = 0 ] && cmp -s "$tmp/priv/proto/vezha/v1/common.proto" <( cd "$tmp/pub" && git show HEAD:proto/vezha/v1/common.proto ) && grep -qF '$Format:%H$' "$tmp/priv/proto/vezha/v1/common.proto" && echo 0 || echo 1)"
  c=$(pub); printf '*.proto text eol=crlf\n' >"$tmp/pub/.gitattributes"; c=$(pubcommit eol); priv; sy "$c"
  fixed "the mirrored bytes are the committed bytes although the public .gitattributes says eol=crlf (no CR is written into the mirror, rc $rc)" "$([ "$rc" = 0 ] && [ -z "$(grep -rl "$(printf '\r')" "$tmp/priv/proto" | head -n 1)" ] && cmp -s "$tmp/priv/proto/vezha/v1/common.proto" <( cd "$tmp/pub" && git show HEAD:proto/vezha/v1/common.proto ) && echo 0 || echo 1)"
  c=$(pub); priv; rm "$tmp/priv/proto.lock"; mkdir "$tmp/priv/proto.lock"; ( cd "$tmp/pub" && echo '// c' >>proto/vezha/v1/common.proto ); c=$(pubcommit e); b=$(snap); sy "$c"
  fixed "a sync that cannot write proto.lock (it is a directory) is refused (exit 1) and changes nothing: proto/ is not replaced (rc $rc)" "$([ "$rc" = 1 ] && [ "$b" = "$(snap)" ] && [ -d "$tmp/priv/proto.lock" ] && [ -z "$(find "$tmp/priv" -maxdepth 1 -name '.proto-*' | head -n 1)" ] && echo 0 || echo 1)"
  priv; rm "$tmp/priv/proto.lock"; mkdir "$tmp/priv/proto.lock"; b=$(snap); rc=0; out=$(bash "$S" --relock --root "$tmp/priv" 2>&1) || rc=$?
  fixed "N9: --relock with a proto.lock that is a directory is refused (exit 1) and changes nothing (rc $rc)" "$([ "$rc" = 1 ] && [ "$b" = "$(snap)" ] && [ -d "$tmp/priv/proto.lock" ] && echo 0 || echo 1)"
  # N9: the swap checks its result and rolls back. A copy of the scripts whose check-mirror.sh passes the first call (before the
  # swap) and fails the second (the final check) stands for any failure after the rename.
  rm -rf "$tmp/stubs"; cp -R "$here" "$tmp/stubs"; mv "$tmp/stubs/check-mirror.sh" "$tmp/stubs/check-mirror.real.sh"
  cat >"$tmp/stubs/check-mirror.sh" <<'STUB'
#!/usr/bin/env bash
d=$(cd "$(dirname "$0")" && pwd)
n=$(cat "$d/cnt" 2>/dev/null || echo 0); n=$((n + 1)); echo "$n" >"$d/cnt"
if [ "$n" = 1 ]; then exec bash "$d/check-mirror.real.sh" "$@"; fi
echo "stub check-mirror: the final check fails" >&2
exit 1
STUB
  c=$(pub); ( cd "$tmp/pub" && echo '// d' >>proto/vezha/v1/common.proto ); c=$(pubcommit rb); priv; b=$(snap); rm -f "$tmp/stubs/cnt"
  rc=0; out=$(bash "$tmp/stubs/sync.sh" "$tmp/pub" --expect-commit "$c" --root "$tmp/priv" 2>&1) || rc=$?
  fixed "N9: when the final check fails after the swap the old proto/ and proto.lock are put back and no scratch directory is left (rc $rc)" "$([ "$rc" = 1 ] && grep -q "previous state was restored" <<<"$out" && [ "$b" = "$(snap)" ] && [ -z "$(find "$tmp/priv" -maxdepth 1 -name '.proto-*' | head -n 1)" ] && bash "$C" --root "$tmp/priv" >/dev/null 2>&1 && echo 0 || echo 1)"
  c=$(pub); ( cd "$tmp/pub" && echo '// d' >>proto/vezha/v1/common.proto ); c=$(pubcommit ok2); priv; rm -f "$tmp/stubs/cnt"; sed -i 's/^if \[ "\$n" = 1 \]/if true/' "$tmp/stubs/check-mirror.sh"
  rc=0; out=$(bash "$tmp/stubs/sync.sh" "$tmp/pub" --expect-commit "$c" --root "$tmp/priv" 2>&1) || rc=$?
  want "N9: control: the same copy of the scripts with a check that always runs the real one syncs fine" '[ "$rc" = 0 ] && bash "$C" --root "$tmp/priv" >/dev/null 2>&1 && grep -q "^public_commit=$c" "$tmp/priv/proto.lock"'
  # N1: refusals of the blob reader
  c=$(pub); ( cd "$tmp/pub" && mkdir -p proto/vezha/v1/sub && git update-index --add --cacheinfo "160000,$c,proto/vezha/v1/sub" && git commit -q -m gitlink && git rev-parse HEAD >"$tmp/gl" ); c=$(cat "$tmp/gl"); priv; b=$(snap); sy "$c"
  want "N1: a committed gitlink (submodule entry) under proto/ is refused and nothing changes" '[ "$rc" = 1 ] && grep -q "commit $c" <<<"$out" && [ "$b" = "$(snap)" ]'
  c=$(pub); ( cd "$tmp/pub" && printf 'x' >"proto/vezha/v1/a b.proto" && git add -A && git commit -q -m sp && git rev-parse HEAD >"$tmp/sp" ); c=$(cat "$tmp/sp"); priv; b=$(snap); sy "$c"
  want "N1: a committed file name with a space is refused and nothing changes" '[ "$rc" = 1 ] && [ "$b" = "$(snap)" ]'
  c=$(pub); ( cd "$tmp/pub" && chmod +x proto/vezha/v1/common.proto && git update-index --chmod=+x proto/vezha/v1/common.proto && git commit -q -m x && git rev-parse HEAD >"$tmp/x" ); c=$(cat "$tmp/x"); priv; sy "$c"
  want "N1: a committed 100755 file is copied as a plain file (the mode is not part of the mirror) and the mirror is green" '[ "$rc" = 0 ] && bash "$C" --root "$tmp/priv" >/dev/null 2>&1'
  c=$(pub); ( cd "$tmp/pub" && git mv proto proto_x 2>/dev/null; git commit -q -m mv; git rev-parse HEAD >"$tmp/mv" ); c=$(cat "$tmp/mv"); priv; b=$(snap); sy "$c"
  want "N1: a public commit without proto/ is refused and nothing changes" '[ "$rc" = 1 ] && [ "$b" = "$(snap)" ]'
fi

printf '\n%s ok, %s failed, %s open gaps (QA_STRICT=1 turns gaps into failures)\n' "$pass" "$fail" "$gaps"
[ "$fail" = 0 ]
