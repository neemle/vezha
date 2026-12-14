#!/usr/bin/env bash
# Self-test of the public-export tooling (VEZHA-58, slices S1 and S2): plants failures and checks that
# every one is caught.
#
#   test-public-export.sh            syntax checks, scan.sh --selftest, export.sh on synthetic repositories,
#                                    licence tooling self-test (test-licences.sh)
#   test-public-export.sh --real     additionally exports the REAL repository (HEAD) into a scratch
#                                    directory and prints the scan result (informational: it does not
#                                    fail the self-test, the scan of the real tree has its own verdict)
#
# Runs offline. Needs bash, git, tar, awk, sed, grep; the licence part needs python3 >= 3.11 and
# skips itself with a notice without it. Works in Git Bash and in the vezha165-live:1 container:
#   docker run --rm -v <repo>:/work:ro vezha165-live:1 bash /work/scripts/public-export/test-public-export.sh
# Every scratch directory lives under mktemp and is removed on exit. Exit 0 = every case behaved.
# shellcheck disable=SC2016 # fixtures name literal ${...} text
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
real=0
[ "${1:-}" != "--real" ] || real=1

tmp=$(mktemp -d)
trap "rm -rf '$tmp'" EXIT

pass=0
fail=0
ok() { pass=$((pass + 1)); printf '  ok    %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf '  FAIL  %s\n' "$1"; }
# check DESCRIPTION CONDITION-EXIT-CODE
check() { if [ "$2" = 0 ]; then ok "$1"; else bad "$1"; fi; }

printf '[1] syntax\n'
for f in "$here"/*.sh; do
  if bash -n "$f" 2>/dev/null; then ok "bash -n $(basename "$f")"; else bad "bash -n $(basename "$f")"; fi
done
if command -v shellcheck >/dev/null 2>&1; then
  for f in "$here"/*.sh; do
    if shellcheck -x "$f" >/dev/null 2>&1; then ok "shellcheck $(basename "$f")"; else bad "shellcheck $(basename "$f")"; fi
  done
else
  printf '  skip  shellcheck is not installed here\n'
fi

printf '[2] scan.sh --selftest\n'
rc=0
bash "$here/scan.sh" --selftest >"$tmp/scan-selftest.out" 2>&1 || rc=$?
tail -1 "$tmp/scan-selftest.out"
if [ "$rc" = 0 ]; then ok "scan.sh --selftest"; else cat "$tmp/scan-selftest.out"; bad "scan.sh --selftest"; fi

# S-RAW-0b (QA finding 12 of S-RAW-0): an awk that cannot read a hash-bound entry of the exceptions file used to ignore EVERY
# exception silently (mawk has no `{64}` interval). scan.sh must now give the SAME answer under mawk and refuse, with a message,
# under an awk that does not parse the entries at all.
printf '[2b] scan.sh and the awk that reads its exceptions\n'
awk_dir="$tmp/awk-shim"
mkdir -p "$awk_dir/tree"
printf 'plain text\n' >"$awk_dir/tree/a.txt"
real_awk=$(command -v awk)
{
  printf '#!/bin/sh\n'
  printf 'for a in "$@"; do case "$a" in *"length(f[4]) == 69"*) cat >/dev/null; exit 0 ;; esac; done\n'
  printf 'exec %s "$@"\n' "$real_awk"
} >"$awk_dir/awk"
chmod +x "$awk_dir/awk"
rc=0
PATH="$awk_dir:$PATH" bash "$here/scan.sh" --denylist /nonexistent --exceptions /nonexistent "$awk_dir/tree" >"$tmp/awk-bad.out" 2>&1 || rc=$?
if [ "$rc" = 2 ] && grep -q 'does not read a hash-bound entry' "$tmp/awk-bad.out"; then
  ok "scan.sh REFUSES (exit 2, with a message) under an awk that ignores every hash-bound exception"
else
  cat "$tmp/awk-bad.out"
  bad "scan.sh under an awk that ignores the exceptions: exit $rc"
fi
if command -v mawk >/dev/null 2>&1; then
  mkdir -p "$awk_dir/mawk"
  ln -s "$(command -v mawk)" "$awk_dir/mawk/awk"
  rc=0
  PATH="$awk_dir/mawk:$PATH" bash "$here/scan.sh" --denylist /nonexistent --exceptions /nonexistent "$awk_dir/tree" >"$tmp/awk-mawk.out" 2>&1 || rc=$?
  if ! grep -q 'does not read a hash-bound entry' "$tmp/awk-mawk.out"; then ok "scan.sh runs under mawk (no interval expression in the exceptions parser)"; else cat "$tmp/awk-mawk.out"; bad "scan.sh under mawk was refused"; fi
else
  printf '  skip  mawk is not installed here\n'
fi

printf '[3] export.sh on synthetic repositories\n'
mk_repo() { # mk_repo DIR : an empty repository with a fixed identity
  mkdir -p "$1"
  git -C "$1" init -q
  git -C "$1" config user.name Fixture
  git -C "$1" config user.email fixture@example.com
  git -C "$1" config core.autocrlf false
  git -C "$1" config commit.gpgsign false
}
put() { mkdir -p "$(dirname "$1/$2")"; printf '%s\n' "$3" >"$1/$2"; }
export_in() { # export_in REPO OUT [args...] : runs export.sh against REPO with the REAL allow-list
  local r=$1 o=$2
  shift 2
  bash "$here/export.sh" --repo "$r" --allowlist "$root/ci/public-export/allowlist.txt" \
    --denylist /nonexistent --exceptions /nonexistent --known /nonexistent --allow-unfilled-denylist --no-overlay "$@" "$o"
}
export_strict_deny() { # export_strict_deny REPO OUT DENYLIST [args...] : like export_in, but the denylist state is NOT waved through
  local r=$1 o=$2 d=$3
  shift 3
  bash "$here/export.sh" --repo "$r" --allowlist "$root/ci/public-export/allowlist.txt" \
    --denylist "$d" --exceptions /nonexistent --known /nonexistent --no-overlay "$@" "$o"
}

repo="$tmp/repo"
mk_repo "$repo"
put "$repo" agent/src/lib.rs 'pub fn f() {}'
put "$repo" agent/Cargo.toml '[package]'
put "$repo" proto/vezha/v1/a.proto 'syntax = "proto3";'
put "$repo" ci/RUST_VERSION '1.100.0'
# everything below must NOT reach the public tree
put "$repo" stack/stack.env 'X=1'
put "$repo" stack/DEPLOY.md 'x'
put "$repo" rust-backend/crates/a/src/lib.rs 'x'
put "$repo" docs/plan.md 'x'
put "$repo" claude.md 'x'
put "$repo" task.md 'x'
put "$repo" .mcp.json '{}'
put "$repo" .claude/settings.json '{}'
put "$repo" docker/geoip/GeoLite2-Country.mmdb 'x'
put "$repo" docker/keycloak/vezha-realm.json '{}'
put "$repo" secrets/unlisted.txt 'unlisted file outside every allow-list line'
put "$repo" agent/local.env 'A=1'           # allow-listed directory, but `!**/*.env` wins
put "$repo" agent/key.pem 'x'               # same for `!**/*.pem`
put "$repo" agent/target/debug/out.bin 'x'  # same for `!**/target/**`
put "$repo" scripts/public-export/scan.sh 'the tooling itself is not exported'
put "$repo" ci/public-export/denylist.patterns 'x'
git -C "$repo" add -A
git -C "$repo" commit -q -m base
base=$(git -C "$repo" rev-parse HEAD)

out1="$tmp/out1"
rc=0
export_in "$repo" "$out1" >"$tmp/o1.txt" 2>&1 || rc=$?
check "clean export exits 0" "$rc"
for p in agent/src/lib.rs agent/Cargo.toml proto/vezha/v1/a.proto ci/RUST_VERSION; do
  if [ -f "$out1/$p" ]; then ok "allow-listed $p is exported"; else bad "allow-listed $p is missing"; fi
done
for p in stack/stack.env stack/DEPLOY.md rust-backend/crates/a/src/lib.rs docs/plan.md claude.md task.md .mcp.json \
  .claude/settings.json docker/geoip/GeoLite2-Country.mmdb docker/keycloak/vezha-realm.json secrets/unlisted.txt \
  agent/local.env agent/key.pem agent/target/debug/out.bin scripts/public-export/scan.sh ci/public-export/denylist.patterns; do
  if [ -e "$out1/$p" ]; then bad "$p must NOT be exported (deny by default / exclude wins)"; else ok "$p is refused"; fi
done
if [ -e "$out1/.git" ]; then bad "the export contains .git"; else ok "the export has no .git"; fi
n=$(find "$out1" -type f | wc -l | tr -d ' ')
if [ "$n" = 4 ]; then ok "exactly the 4 allow-listed files are exported"; else bad "exported $n files, expected 4"; fi

# --list copies nothing and agrees with the export
rc=0
bash "$here/export.sh" --repo "$repo" --allowlist "$root/ci/public-export/allowlist.txt" --no-overlay --list 2>/dev/null | sort >"$tmp/list.txt" || rc=$?
(cd "$out1" && find . -type f | sed 's#^\./##' | sort) >"$tmp/have.txt"
if [ "$rc" = 0 ] && cmp -s "$tmp/list.txt" "$tmp/have.txt"; then ok "--list equals the exported file set"; else bad "--list differs from the export"; fi

# untracked files and uncommitted edits are never exported
put "$repo" agent/src/untracked.rs 'untracked'
put "$repo" agent/src/lib.rs 'pub fn edited_but_uncommitted() {}'
out2="$tmp/out2"
rc=0
export_in "$repo" "$out2" >"$tmp/o2.txt" 2>&1 || rc=$?
if [ ! -e "$out2/agent/src/untracked.rs" ]; then ok "an untracked file in an allow-listed directory is not exported"; else bad "untracked file was exported"; fi
if ! grep -q edited_but_uncommitted "$out2/agent/src/lib.rs"; then ok "uncommitted edits are not exported (the committed blob is)"; else bad "uncommitted edit was exported"; fi
git -C "$repo" checkout -q -- agent/src/lib.rs
rm -f "$repo/agent/src/untracked.rs"

# a non-empty or file output directory is refused (nothing overwritten or merged), exit 2
mkdir -p "$tmp/out3"
printf 'x' >"$tmp/out3/keep"
rc=0; export_in "$repo" "$tmp/out3" >/dev/null 2>&1 || rc=$?
if [ "$rc" = 2 ] && [ -f "$tmp/out3/keep" ] && [ "$(find "$tmp/out3" -type f | wc -l | tr -d ' ')" = 1 ]; then ok "a non-empty output directory is refused and left alone"; else bad "non-empty output directory handling (rc=$rc)"; fi
printf 'x' >"$tmp/afile"
rc=0; export_in "$repo" "$tmp/afile" >/dev/null 2>&1 || rc=$?
if [ "$rc" = 2 ]; then ok "an output path that is a file is refused"; else bad "output path being a file: rc=$rc"; fi
rc=0; export_in "$repo" "$tmp/out-badrev" --rev no-such-revision >/dev/null 2>&1 || rc=$?
if [ "$rc" = 2 ] && [ ! -e "$tmp/out-badrev/agent" ]; then ok "an unknown revision exits 2"; else bad "unknown revision: rc=$rc"; fi

# an allow-list without include lines, and a missing allow-list, fail closed
printf '# only comments\n!**/*.env\n' >"$tmp/empty-allow.txt"
rc=0; bash "$here/export.sh" --repo "$repo" --allowlist "$tmp/empty-allow.txt" "$tmp/out4" >/dev/null 2>&1 || rc=$?
if [ "$rc" = 2 ] && [ ! -e "$tmp/out4/agent" ]; then ok "an allow-list with no include line exports nothing (exit 2)"; else bad "empty allow-list: rc=$rc"; fi
rc=0; bash "$here/export.sh" --repo "$repo" --allowlist "$tmp/missing.txt" "$tmp/out5" >/dev/null 2>&1 || rc=$?
if [ "$rc" = 2 ]; then ok "a missing allow-list exits 2"; else bad "missing allow-list: rc=$rc"; fi
printf 'secrets/**\n' >"$tmp/only-secrets.txt"
rc=0; bash "$here/export.sh" --repo "$repo" --allowlist "$tmp/only-secrets.txt" --no-scan --denylist /nonexistent "$tmp/out6" >/dev/null 2>&1 || rc=$?
if [ "$rc" = 0 ] && [ -f "$tmp/out6/secrets/unlisted.txt" ] && [ ! -e "$tmp/out6/agent" ]; then ok "only what a line lists is exported (an allow-list for another path exports exactly that)"; else bad "custom allow-list: rc=$rc"; fi

# planted failures in a committed, ALLOW-LISTED path: the scan stops the export (exit 1), no value is printed
tg="123456789:$(printf 'Q%.0s' $(seq 1 35))"
put "$repo" agent/src/leak.rs "const T: &str = \"$tg\";"
git -C "$repo" add agent/src/leak.rs
git -C "$repo" commit -q -m leak
out7="$tmp/out7"
rc=0; export_in "$repo" "$out7" >"$tmp/o7.txt" 2>&1 || rc=$?
if [ "$rc" = 1 ] && grep -q '^FAIL  C02  agent/src/leak.rs:1' "$tmp/o7.txt"; then ok "a token committed under an allow-listed path fails the export (exit 1, rule C02, file:line)"; else bad "planted token: rc=$rc"; fi
if grep -qF "$tg" "$tmp/o7.txt"; then bad "the token VALUE appears in the export output"; else ok "the token value is not printed"; fi
rc=0; export_in "$repo" "$tmp/out7b" --no-scan >/dev/null 2>&1 || rc=$?
check "--no-scan exports without scanning (exit 0, warns)" "$rc"
git -C "$repo" rm -q -f agent/src/leak.rs
git -C "$repo" commit -q -m unleak

# an allow-listed directory that holds a forbidden NAME (assistant file, key by name): the scan catches it
put "$repo" agent/CLAUDE.md 'assistant notes'
put "$repo" agent/docs/notes.md 'x'
git -C "$repo" add -A
git -C "$repo" commit -q -m names
rc=0; export_in "$repo" "$tmp/out8" >"$tmp/o8.txt" 2>&1 || rc=$?
if [ "$rc" = 1 ] && grep -q '^FAIL  N05  agent/CLAUDE.md' "$tmp/o8.txt" && grep -q '^FAIL  N06  agent/docs' "$tmp/o8.txt"; then ok "forbidden names under an allow-listed directory fail the export (N05, N06)"; else bad "forbidden names: rc=$rc"; fi
git -C "$repo" rm -q -f agent/CLAUDE.md agent/docs/notes.md
git -C "$repo" commit -q -m unname

# git identities: an author address of the HISTORY, found in an exported file, fails the export without being printed
GIT_AUTHOR_EMAIL='someone@acme-employer-fixture.example' GIT_COMMITTER_EMAIL='someone@acme-employer-fixture.example' \
  git -C "$repo" commit -q --allow-empty -m 'employer commit'
put "$repo" agent/README.md 'maintained at https://git.acme-employer-fixture.example/team'
git -C "$repo" add agent/README.md
git -C "$repo" commit -q -m readme
rc=0; export_in "$repo" "$tmp/out9" >"$tmp/o9.txt" 2>&1 || rc=$?
if [ "$rc" = 1 ] && grep -q '^FAIL  I08  agent/README.md:1' "$tmp/o9.txt"; then ok "an author domain from the history in an exported file fails (I08)"; else bad "git identities: rc=$rc"; fi
if grep -q 'acme-employer-fixture' "$tmp/o9.txt"; then bad "the derived domain was printed"; else ok "the derived domain is not printed"; fi
rc=0; export_in "$repo" "$tmp/out9b" --no-identities >"$tmp/o9b.txt" 2>&1 || rc=$?
if [ "$rc" = 0 ]; then ok "--no-identities skips the derived rules"; else bad "--no-identities: rc=$rc"; fi
git -C "$repo" rm -q -f agent/README.md
git -C "$repo" commit -q -m unreadme

# --strict: WARN findings (tracker tags) fail
put "$repo" agent/src/tagged.rs '// VEZHA-1 internal ticket'
git -C "$repo" add agent/src/tagged.rs
git -C "$repo" commit -q -m tag
rc=0; export_in "$repo" "$tmp/out10" >"$tmp/o10.txt" 2>&1 || rc=$?
if [ "$rc" = 0 ] && grep -q '^T01 ' "$tmp/o10.txt"; then ok "tracker tags are a WARN (exit 0) and show in the summary"; else bad "tracker tag without --strict: rc=$rc"; fi
rc=0; export_in "$repo" "$tmp/out11" --strict >/dev/null 2>&1 || rc=$?
if [ "$rc" = 1 ]; then ok "--strict makes the tracker tag fail the export"; else bad "--strict: rc=$rc"; fi

# a symlink in the selection (mode 120000 recorded without touching the file system) is refused
blob=$(printf 'target' | git -C "$repo" hash-object -w --stdin)
git -C "$repo" update-index --add --cacheinfo "120000,$blob,agent/linked"
git -C "$repo" commit -q -m symlink
rc=0; export_in "$repo" "$tmp/out12" >"$tmp/o12.txt" 2>&1 || rc=$?
if [ "$rc" = 2 ] && grep -q 'refusing a symlink' "$tmp/o12.txt"; then ok "a tracked symlink under an allow-listed path is refused"; else bad "symlink: rc=$rc"; fi
git -C "$repo" rm -q --cached agent/linked
git -C "$repo" commit -q -m unsymlink

# QA run 8 (survivors of the first mutation round): a submodule (gitlink, mode 160000) in the selection is refused,
# and an allow-list whose include lines match no tracked file exits 2 instead of exporting an empty tree
sha=$(git -C "$repo" rev-parse HEAD)
git -C "$repo" update-index --add --cacheinfo "160000,$sha,agent/sub"
git -C "$repo" commit -q -m submodule
rc=0; export_in "$repo" "$tmp/out14" >"$tmp/o14.txt" 2>&1 || rc=$?
if [ "$rc" = 2 ] && grep -q 'refusing a submodule' "$tmp/o14.txt"; then ok "a tracked submodule under an allow-listed path is refused"; else bad "submodule: rc=$rc"; fi
git -C "$repo" rm -q --cached agent/sub
git -C "$repo" commit -q -m unsubmodule
printf 'no-such-dir/**\n' >"$tmp/nomatch-allow.txt"
rc=0; bash "$here/export.sh" --repo "$repo" --allowlist "$tmp/nomatch-allow.txt" --no-scan "$tmp/out15" >"$tmp/o15.txt" 2>&1 || rc=$?
if [ "$rc" = 2 ] && grep -q 'selects no tracked file' "$tmp/o15.txt"; then ok "an allow-list that matches no tracked file exits 2"; else bad "no-match allow-list: rc=$rc"; fi

# the older revision still exports (REV is honoured, not the tip)
rc=0; export_in "$repo" "$tmp/out13" --rev "$base" >/dev/null 2>&1 || rc=$?
if [ "$rc" = 0 ] && [ ! -e "$tmp/out13/agent/src/tagged.rs" ]; then ok "--rev exports that revision, not the tip"; else bad "--rev: rc=$rc"; fi

printf '[3b] QA-fix batch: denylist state, allow-list hygiene, NUL files, defect markers, ratchet\n'
repo2="$tmp/repo2"
mk_repo "$repo2"
put "$repo2" agent/src/lib.rs 'pub fn f() {}'
put "$repo2" agent/Cargo.toml '[package]'
put "$repo2" stack/stack.env 'X=1'
put "$repo2" docker/geoip/x.txt 'x'
put "$repo2" docker/Dockerfile.agent-linux 'FROM scratch'
git -C "$repo2" add -A
git -C "$repo2" commit -q -m base

# an unfilled owner denylist stops the export (exit 1, banner) unless --allow-unfilled-denylist says so
printf '# comments only (the shipped placeholder state)\n' >"$tmp/deny-comments"
printf 'DENY-X  zebra-quokka-[p]laceholder\n' >"$tmp/deny-filled"
printf 'EMPLOYER  employer-placeholder-gmbh\n' >"$tmp/deny-placeholder"
for dn in /nonexistent "$tmp/deny-comments" "$tmp/deny-placeholder"; do
  rc=0; export_strict_deny "$repo2" "$tmp/o-dn-$(basename "$dn")" "$dn" >"$tmp/o-dn.txt" 2>&1 || rc=$?
  if [ "$rc" = 1 ] && grep -q '^!!! WARN: the owner denylist is UNFILLED' "$tmp/o-dn.txt"; then ok "export with an unfilled denylist ($(basename "$dn")) exits 1 with the banner"; else bad "unfilled denylist ($dn): rc=$rc"; fi
  rc=0; export_in "$repo2" "$tmp/o-dn2-$(basename "$dn")" --denylist "$dn" >"$tmp/o-dn.txt" 2>&1 || rc=$?
  if [ "$rc" = 0 ] && grep -q '^!!! WARN' "$tmp/o-dn.txt"; then ok "--allow-unfilled-denylist lets it through (banner stays)"; else bad "--allow-unfilled-denylist ($dn): rc=$rc"; fi
done
rc=0; export_strict_deny "$repo2" "$tmp/o-dn-filled" "$tmp/deny-filled" >"$tmp/o-dn.txt" 2>&1 || rc=$?
if [ "$rc" = 0 ] && ! grep -q UNFILLED "$tmp/o-dn.txt"; then ok "a filled denylist exports without the banner"; else bad "filled denylist: rc=$rc"; fi

# allow-list entries are normalised, and refused when they carry `..` or resolve into a denied tree
n=0
for entry in '../agent/**' 'agent/../stack/**' './stack/**' 'stack/**' 'stack' '/etc/passwd' ':(top)agent' '**' '*/stack.env' 'docker/**' 'docker/geoip/**' 'agent/**/..' '!../x' 'a\b'; do
  n=$((n + 1))
  printf 'agent/**\n%s\n' "$entry" >"$tmp/bad-allow.txt"
  rc=0; bash "$here/export.sh" --repo "$repo2" --allowlist "$tmp/bad-allow.txt" --no-scan "$tmp/o-al-$n" >"$tmp/o-al.txt" 2>&1 || rc=$?
  if [ "$rc" = 2 ] && [ ! -e "$tmp/o-al-$n/agent" ]; then ok "allow-list entry '$entry' is refused (exit 2, nothing exported)"; else bad "allow-list entry '$entry' was not refused (rc=$rc)"; fi
done
printf './agent//src/./**\n' >"$tmp/norm-allow.txt"
rc=0; bash "$here/export.sh" --repo "$repo2" --allowlist "$tmp/norm-allow.txt" --no-scan "$tmp/o-norm" >/dev/null 2>&1 || rc=$?
if [ "$rc" = 0 ] && [ -f "$tmp/o-norm/agent/src/lib.rs" ] && [ ! -e "$tmp/o-norm/agent/Cargo.toml" ]; then ok "an entry with ./ and // is normalised (agent/src/**) and exports exactly that"; else bad "normalised allow-list entry: rc=$rc"; fi

# a NUL byte hides nothing: the file fails (B01) unless the policy lists path + sha256, and is scanned as text anyway
put "$repo2" agent/readme.txt 'plain text'
printf 'a\0b\n' >"$repo2/agent/blob.bin"
tg="123456789:$(printf 'Q%.0s' $(seq 1 35))"
printf 'x\0\nconst T: &str = "%s";\n' "$tg" >"$repo2/agent/secret.bin"
git -C "$repo2" add -A
git -C "$repo2" commit -q -m binary
: >"$tmp/empty-policy"
rc=0; export_in "$repo2" "$tmp/o-bin1" --policy "$tmp/empty-policy" >"$tmp/o-bin1.txt" 2>&1 || rc=$?
if [ "$rc" = 1 ] && grep -q '^FAIL  B01  agent/blob.bin' "$tmp/o-bin1.txt" && grep -q '^FAIL  C02  agent/secret.bin:2' "$tmp/o-bin1.txt"; then ok "an exported NUL-byte file fails (B01) and the token inside it is found (C02 on its line)"; else bad "NUL-byte file: rc=$rc"; fi
if grep -qF "$tg" "$tmp/o-bin1.txt"; then bad "the token VALUE appears in the export output"; else ok "the token value of the NUL-byte file is not printed"; fi
bsha=$(sha256sum <"$repo2/agent/blob.bin" | cut -d' ' -f1)
ssha=$(sha256sum <"$repo2/agent/secret.bin" | cut -d' ' -f1)
printf 'binary agent/blob.bin %s\nbinary agent/secret.bin %s\n' "$bsha" "$ssha" >"$tmp/bin-policy"
rc=0; export_in "$repo2" "$tmp/o-bin2" --policy "$tmp/bin-policy" >"$tmp/o-bin2.txt" 2>&1 || rc=$?
if grep -q '^FAIL  C02' "$tmp/o-bin2.txt" && ! grep -q 'B01' "$tmp/o-bin2.txt"; then ok "a listed binary (path + sha256) is not a B01 finding"; else bad "binary allow-list"; fi
if grep -q '^FAIL  C02  agent/secret.bin:2' "$tmp/o-bin2.txt" && [ "$rc" = 1 ]; then ok "a listed binary is still scanned: its token still fails the export"; else bad "listed binary scan: rc=$rc"; fi
printf 'binary agent/blob.bin %s\n' "$(printf 'z%.0s' $(seq 1 64))" >"$tmp/bin-policy2"
rc=0; export_in "$repo2" "$tmp/o-bin3" --policy "$tmp/bin-policy2" >"$tmp/o-bin3.txt" 2>&1 || rc=$?
if grep -q '^FAIL  B01  agent/blob.bin' "$tmp/o-bin3.txt"; then ok "a binary whose sha256 differs from the policy entry is a B01 finding"; else bad "binary hash mismatch"; fi
git -C "$repo2" rm -q -f agent/blob.bin agent/secret.bin
git -C "$repo2" commit -q -m unbinary

# unfixed-defect markers (D01) fail the export; the ratchet accepts the recorded count and not one more
put "$repo2" agent/notes.txt 'this endpoint is STILL VULNERABLE'
git -C "$repo2" add -A
git -C "$repo2" commit -q -m marker
rc=0; export_in "$repo2" "$tmp/o-d1" >"$tmp/o-d1.txt" 2>&1 || rc=$?
if [ "$rc" = 1 ] && grep -q '^FAIL  D01  agent/notes.txt:1' "$tmp/o-d1.txt"; then ok "an unfixed-defect marker in an exported file fails the export (D01)"; else bad "D01: rc=$rc"; fi
printf 'D01 agent/notes.txt 1\n' >"$tmp/known1"
rc=0; export_in "$repo2" "$tmp/o-d2" --known "$tmp/known1" >"$tmp/o-d2.txt" 2>&1 || rc=$?
if [ "$rc" = 0 ] && grep -q 'RESULT: PASS' "$tmp/o-d2.txt"; then ok "the ratchet accepts the recorded finding (export exits 0)"; else bad "ratchet accepts: rc=$rc"; fi
put "$repo2" agent/notes.txt 'this endpoint is STILL VULNERABLE
and the OWNER DECISION is open'
git -C "$repo2" add -A
git -C "$repo2" commit -q -m marker2
rc=0; export_in "$repo2" "$tmp/o-d3" --known "$tmp/known1" >"$tmp/o-d3.txt" 2>&1 || rc=$?
if [ "$rc" = 1 ] && grep -q '^FAIL  D01  agent/notes.txt:2' "$tmp/o-d3.txt"; then ok "a NEW finding beyond the ratchet fails the export"; else bad "ratchet exceeded: rc=$rc"; fi
git -C "$repo2" rm -q -f agent/notes.txt
git -C "$repo2" commit -q -m unmarker

# a colon in a path keeps its findings (skipped where the host file system refuses such a name)
case "$(uname -s)" in MINGW* | MSYS* | CYGWIN*) win=1 ;; *) win=0 ;; esac   # Git Bash maps ':' in a name, but `git archive | tar` still cannot extract it
if [ "$win" = 0 ] && ( : >"$tmp/colon:probe" ) 2>/dev/null && [ -f "$tmp/colon:probe" ]; then
  put "$repo2" 'agent/src/a:b.rs' "const T: &str = \"$tg\";"
  git -C "$repo2" add -A
  git -C "$repo2" commit -q -m colon
  rc=0; export_in "$repo2" "$tmp/o-colon" >"$tmp/o-colon.txt" 2>&1 || rc=$?
  if [ "$rc" = 1 ] && grep -qF 'FAIL  C02  agent/src/a:b.rs:1' "$tmp/o-colon.txt"; then ok "a token in a file whose name contains ':' fails the export"; else bad "colon in path: rc=$rc"; fi
else
  printf '  skip  colon-in-path (this host cannot create such a file name; the container run covers it)\n'
fi

printf '[4] the real allow-list never selects a private path\n'
if git -C "$root" rev-parse --verify --quiet HEAD >/dev/null 2>&1; then
  bash "$here/export.sh" --repo "$root" --list 2>/dev/null >"$tmp/real-list.txt" || true
  if [ -s "$tmp/real-list.txt" ]; then
    if grep -qE '(^|/)(stack|docs|rust-backend|frontend|\.claude)/|(^|/)(claude|agents|task)\.md$|\.mmdb$|\.pem$|\.key$|\.env$|\.mcp\.json$' "$tmp/real-list.txt"; then
      bad "the real allow-list selects a private path"
    else
      ok "no private path among the $(wc -l <"$tmp/real-list.txt" | tr -d ' ') files the real allow-list selects"
    fi
  else
    bad "the real allow-list selects nothing"
  fi
else
  printf '  skip  %s is not a usable git checkout here (the synthetic cases above stand on their own)\n' "$root"
fi

printf '[5] licence tooling\n'
if command -v python3 >/dev/null 2>&1 && python3 -c 'import tomllib' 2>/dev/null; then
  rc=0
  bash "$here/test-licences.sh" >"$tmp/lic.out" 2>&1 || rc=$?
  tail -1 "$tmp/lic.out"
  if [ "$rc" = 0 ]; then ok "test-licences.sh"; else cat "$tmp/lic.out"; bad "test-licences.sh"; fi
else
  printf '  skip  python3 >= 3.11 is not available here: run this self-test in the vezha165-live:1 container\n'
fi

printf '[6] agent Dockerfiles: no internal CA specifics, safe defaults kept (VEZHA-58 B1)\n'
ad="$tmp/ad"
ad_fresh() { # ad_fresh NAME : a fresh copy of the three Dockerfiles and the three build scripts under $tmp/ad/NAME
  local d="$ad/$1" os
  mkdir -p "$d/docker" "$d/scripts"
  for os in linux macos windows; do
    cp "$root/docker/Dockerfile.agent-$os" "$d/docker/"
    cp "$root/scripts/build-agent-$os.sh" "$d/scripts/"
  done
}
ad_run() { # ad_run NAME : prints "<checker rc> <scan rc>"
  local d="$ad/$1" a=0 b=0
  bash "$here/check-agent-dockerfiles.sh" "$d" >"$tmp/ad-$1.chk" 2>&1 || a=$?
  bash "$here/scan.sh" --denylist /nonexistent --exceptions /nonexistent "$d" >"$tmp/ad-$1.scan" 2>&1 || b=$?
  printf '%s %s' "$a" "$b"
}
ad_fresh clean
if [ "$(ad_run clean)" = "0 0" ]; then ok "the real agent Dockerfiles and build scripts pass the contract and the scan (FAIL rules)"; else bad "the real agent Dockerfiles: $(ad_run clean)"; fi
if [ ! -s "$tmp/real-list.txt" ]; then
  printf '  skip  no usable git checkout here: the allow-list selection of the Dockerfiles is not checked\n'
elif [ "$(grep -cE '^docker/Dockerfile\.agent-(linux|macos|windows)$' "$tmp/real-list.txt")" = 3 ]; then
  ok "the real allow-list exports all three (so the contract above is what the public repository gets)"
else
  bad "the real allow-list does not export the three agent Dockerfiles"
fi
# planted failures: each must turn red in the right place (checker rc, scan rc)
ad_plant() { # ad_plant NAME EXPECTED "description" : EXPECTED is "<checker rc> <scan rc>"; the plant itself is done by the caller
  local got
  got=$(ad_run "$1")
  if [ "$got" = "$2" ]; then ok "planted: $3 -> checker/scan exit '$got'"; else bad "planted: $3 -> '$got' (want '$2')"; fi
}
ad_fresh p1
printf 'RUN cp /tmp/certs/custom-ca.crt /usr/local/share/ca-certificates/x.crt\n' >>"$ad/p1/docker/Dockerfile.agent-linux"
ad_plant p1 "0 1" "a custom-ca reference re-added (scan I04)"
grep -q '^FAIL  I04  docker/Dockerfile.agent-linux:' "$tmp/ad-p1.scan" && ok "  ... named as I04 on that file" || bad "  ... I04 not named"
ad_fresh p2
sed -i 's/^ARG CARGO_HTTP_CHECK_REVOKE=true$/ARG CARGO_HTTP_CHECK_REVOKE=false/' "$ad/p2/docker/Dockerfile.agent-windows"
ad_plant p2 "1 1" "revocation checking off by default (checker and scan I04)"
ad_fresh p3
sed -i 's/^ARG CARGO_HTTP_CHECK_REVOKE=true$/ARG CARGO_HTTP_CHECK_REVOKE/' "$ad/p3/docker/Dockerfile.agent-macos"
ad_plant p3 "1 0" "the ARG default dropped (checker only: an empty value is invisible to the scan)"
ad_fresh p4
sed -i 's#^COPY --from=certs / /tmp/certs/$#COPY .docker-certs/ /tmp/certs/#' "$ad/p4/docker/Dockerfile.agent-macos"
ad_plant p4 "1 1" "the old unconditional COPY of the internal directory back (checker and scan I04)"
ad_fresh p5
printf 'RUN curl -k https://example.com/x\n' >>"$ad/p5/docker/Dockerfile.agent-linux"
ad_plant p5 "1 0" "TLS verification switched off in a command (checker)"
ad_fresh p6
sed -i 's/^  \${extra_ca\[@\]+"\${extra_ca\[@\]}"} \\$//' "$ad/p6/scripts/build-agent-windows.sh"
ad_plant p6 "1 0" "a build script that no longer passes the optional context (checker)"
ad_fresh p7
sed -i 's/^FROM scratch AS certs$/FROM alpine AS certs/' "$ad/p7/docker/Dockerfile.agent-windows"
ad_plant p7 "1 0" "the certs stage no longer empty by default (checker)"
# independent QA mutants that survived the first checker (spellings of "TLS verification off" the line-start and
# "curl before the flag" rules missed); each is appended to a fresh copy: ad_mut NAME FILE TEXT EXPECTED DESCRIPTION
ad_mut() {
  ad_fresh "$1"
  printf '%b\n' "$3" >>"$ad/$1/$2"
  ad_plant "$1" "$4" "$5"
}
ad_mut q01 docker/Dockerfile.agent-linux   'RUN curl -sSLk https://example.com/x' "1 0" "curl with -k inside a flag cluster (-sSLk)"
ad_mut q02 docker/Dockerfile.agent-linux   'RUN curl https://example.com/x -k' "1 0" "curl -k as the last word of the line"
ad_mut q03 docker/Dockerfile.agent-macos   'RUN sh -c "curl -k https://example.com/x"' "1 0" "curl -k inside a quoted sh -c string"
ad_mut q04 docker/Dockerfile.agent-windows 'RUN curl -sS \\\n    -k https://example.com/x' "1 0" "curl -k on a continuation line"
ad_mut q05 docker/Dockerfile.agent-linux   'RUN export GIT_SSL_NO_VERIFY=true && cargo fetch' "1 0" "GIT_SSL_NO_VERIFY exported before the command"
ad_mut q06 docker/Dockerfile.agent-linux   'ENV OPENSSL_STATIC=1 \\\n    NODE_TLS_REJECT_UNAUTHORIZED=0' "1 0" "NODE_TLS_REJECT_UNAUTHORIZED=0 on an ENV continuation line"
ad_mut q07 docker/Dockerfile.agent-linux   'ENV SSL_CERT_FILE=/dev/null' "1 0" "the trust store pointed at /dev/null"
ad_mut q08 docker/Dockerfile.agent-windows 'ENV CARGO_HTTP_CAINFO=/dev/null' "1 0" "CARGO_HTTP_CAINFO pointed at /dev/null"
ad_mut q09 docker/Dockerfile.agent-linux   'ENV CURL_CA_BUNDLE=' "1 0" "CURL_CA_BUNDLE emptied"
ad_mut q10 docker/Dockerfile.agent-macos   'RUN git config --global http.sslVerify false' "1 0" "git http.sslVerify false (space form)"
ad_mut q11 docker/Dockerfile.agent-linux   'RUN cargo --config http.check-revoke=false fetch' "1 0" "cargo --config http.check-revoke=false (invisible to the I04 text rule)"
ad_mut q12 docker/Dockerfile.agent-linux   'RUN echo insecure >> ~/.curlrc' "1 0" "insecure written to .curlrc"
ad_mut q13 scripts/build-agent-linux.sh    'export GIT_SSL_NO_VERIFY=1' "1 0" "a build script that exports GIT_SSL_NO_VERIFY"
# the guard against false alarms: ordinary lines that mention curl, -k, comments or the safe settings must pass
ad_mut g01 docker/Dockerfile.agent-linux   'RUN apk add --no-cache curl && curl -fsSL https://example.com/x -o /tmp/x\n# never curl -k here, never --insecure, GIT_SSL_NO_VERIFY stays unset\nRUN tar -xkf /tmp/x.tar && git config --global http.sslVerify true\nRUN curl -K /tmp/curl.cfg https://example.com/y' "0 0" "ordinary curl, tar -k, comments and sslVerify true are not flagged"

# the shape of the CA install step (VEZHA-58 integration, B1 QA notes 1 and 2): `set -e` so that a failed cat,
# cp or update-ca-certificates fails the build instead of being masked by the exit status of the final
# `rm -r /tmp/certs`, `rm` last, no `|| true`, and a newline written after every appended or installed file
ad_sed() { # ad_sed NAME FILE SED-EXPRESSION PHRASE DESCRIPTION : the plant is a sed on a fresh copy; the checker must name PHRASE
  ad_fresh "$1"
  sed -i "$3" "$ad/$1/$2"
  ad_plant "$1" "1 0" "$5"
  if grep -qF -- "$4" "$tmp/ad-$1.chk"; then ok "  ... reported as: $4"; else bad "  ... '$4' not reported"; fi
}
ad_sed r01 docker/Dockerfile.agent-linux   's/^RUN set -eu; \\$/RUN true; \\/' "does not start with 'set -e'" "Linux CA step without set -e (the \`; rm -r\` masking is back)"
ad_sed r02 docker/Dockerfile.agent-windows 's/^RUN set -eu; \\$/RUN true; \\/' "does not start with 'set -e'" "Windows CA step without set -e (the \`fi; rm -r\` masking is back)"
ad_sed r03 docker/Dockerfile.agent-macos   's/^RUN set -eu; \\$/RUN true; \\/' "CA install step 2 does not start with 'set -e'" "macOS CA steps without set -e (both stages)"
ad_sed r04 docker/Dockerfile.agent-linux   '/^      echo >> \/etc\/ssl\/certs\/ca-certificates\.crt; \\$/d' "does not write a newline after each appended file" "Linux CA loop without the newline after cat (certificates fuse)"
ad_sed r05 docker/Dockerfile.agent-windows '/^      echo >> "\/usr\/local\/share\/ca-certificates\/extra-\$n\.crt"; \\$/d' "does not write a newline after each installed file" "Windows CA loop without the newline after cp"
ad_sed r06 docker/Dockerfile.agent-macos   '0,/^      echo >> "\/usr\/local\/share\/ca-certificates\/extra-\$n\.crt"; \\$/{//d}' "CA install step 1 does not write a newline" "macOS first CA stage without the newline"
ad_sed r07 docker/Dockerfile.agent-windows 's/then update-ca-certificates; fi; \\$/then update-ca-certificates || true; fi; \\/' "discards a failure" "update-ca-certificates failure discarded with || true"
ad_sed r08 docker/Dockerfile.agent-linux   's/^    rm -r \/tmp\/certs$/    rm -r \/tmp\/certs; true/' "does not end with 'rm -r /tmp/certs'" "a command after the final rm (its status is no longer the last word)"
ad_sed r09 docker/Dockerfile.agent-linux   's/^RUN set -eu; \\$/RUN set -u; \\/' "does not start with 'set -e'" "set -u alone is not set -e"
ad_fresh g02
printf 'RUN apk add --no-cache git || true\nRUN set +e; true\n' >>"$ad/g02/docker/Dockerfile.agent-linux"
ad_plant g02 "0 0" "an unrelated RUN with || true outside the CA step is not flagged"

printf '[7] workflow validator and overlay (VEZHA-62)\n'
if command -v python3 >/dev/null 2>&1; then
  rc=0
  bash "$here/test-public-workflows.sh" >"$tmp/wf.out" 2>&1 || rc=$?
  tail -1 "$tmp/wf.out"
  if [ "$rc" = 0 ]; then ok "test-public-workflows.sh"; else cat "$tmp/wf.out"; bad "test-public-workflows.sh"; fi
else
  printf '  skip  python3 is not available here: run this self-test in the vezha165-live:1 container\n'
fi

if [ "$real" = 1 ]; then
  printf '[real] export of the real repository (HEAD), informational\n'
  rc=0
  bash "$here/export.sh" --repo "$root" "$tmp/real-out" || rc=$?
  printf '[real] export.sh exit code: %s\n' "$rc"
fi

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" = 0 ]
