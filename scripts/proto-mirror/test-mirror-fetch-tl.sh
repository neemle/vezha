#!/usr/bin/env bash
# Tech-lead review self-test of the proto mirror and the client fetch (VEZHA-59 M4, M7 TL review): cases that the
# developer's and the QA suites do not cover. Offline, no network, scratch under mktemp (removed on exit).
#
#   test-mirror-fetch-tl.sh
#
# Two kinds of case, as in the QA suites:
#   ok    behaviour that must hold today (a regression turns the run red, exit 1);
#   GAP   a finding of the TL review that is reported, NOT fixed here (production scripts are not touched by the
#         review): the case states the behaviour that SHOULD hold. A GAP is printed and counted but does not fail
#         the run; when the script is fixed the case turns into "ok (gap closed)". TL_STRICT=1 makes every open
#         GAP a failure.
# The [1] and [2] cases are mutant killers: they fail when the LC_ALL=C pin of hash.sh / check-mirror.sh is removed
# (H1 of the QA mutation run, "equivalent" there only because the image has no locale with another collation: a
# shim `sort` that folds case unless LC_ALL=C stands for such a locale), or when the duplicate-file-line refusal of
# check-mirror.sh is removed (an identical duplicate line is otherwise swallowed by the associative array).
# Needs bash >= 4, GNU find/sed/sort/tr, sha256sum, cp. NOT wired into CI.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -uo pipefail
export LC_ALL=C

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
H="$here/hash.sh"
C="$here/check-mirror.sh"
S="$here/sync.sh"
F="$root/scripts/client/fetch-client-artifacts.sh"
tmp=$(mktemp -d)
trap "rm -rf '$tmp'" EXIT
unset VEZHA_VERIFY_CMD

pass=0; fail=0; gaps=0
ok() { pass=$((pass + 1)); printf '  ok    %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf '  FAIL  %s\n' "$1"; }
want() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }
# gap DESCRIPTION STATUS : STATUS 0 = the desired behaviour holds (gap closed)
gap() {
  if [ "$2" = 0 ]; then pass=$((pass + 1)); printf '  ok    %s (gap closed)\n' "$1"
  else gaps=$((gaps + 1)); printf '  GAP   %s\n' "$1"; [ "${TL_STRICT:-0}" != 1 ] || fail=$((fail + 1)); fi
}
sha() { sha256sum | cut -c1-64; }

# ---- [1] the locale pin: a host whose collation is not bytewise must not change a hash --------------------------
printf '[1] locale independence (a case-folding sort stands for a non-C collation)\n'
real_sort=$(command -v sort)
mkdir -p "$tmp/shim" "$tmp/t/sub"
printf '#!/bin/sh\nif [ "${LC_ALL:-}" = C ]; then exec "%s" "$@"; else exec "%s" -f "$@"; fi\n' "$real_sort" "$real_sort" >"$tmp/shim/sort"
chmod +x "$tmp/shim/sort"
printf 'one\n' >"$tmp/t/B.proto"; printf 'two\n' >"$tmp/t/a.proto"; printf 'three\n' >"$tmp/t/sub/Z.proto"; printf 'four\n' >"$tmp/t/sub/c.proto"
want "the shim really sorts differently without LC_ALL=C (the test is not vacuous)" '[ "$(printf "B\na\n" | LC_ALL=en_US.UTF-8 PATH="$tmp/shim:$PATH" sort)" != "$(printf "B\na\n" | sort)" ]'
a=$(bash "$H" --list "$tmp/t" 2>/dev/null)
b=$(PATH="$tmp/shim:$PATH" LC_ALL=en_US.UTF-8 bash "$H" --list "$tmp/t" 2>/dev/null)
want "hash.sh --list gives the bytewise order whatever LC_ALL the caller has (B.proto before a.proto)" '[ "$a" = "$b" ] && [ "$(printf "%s\n" "$a" | cut -f1 | head -n 1)" = B.proto ]'
a=$(bash "$H" "$tmp/t" 2>/dev/null)
b=$(PATH="$tmp/shim:$PATH" LC_ALL=en_US.UTF-8 bash "$H" "$tmp/t" 2>/dev/null)
want "hash.sh tree hash is the same under a foreign collation" '[ -n "$a" ] && [ "$a" = "$b" ]'
mkdir -p "$tmp/r1"; cp -R "$tmp/t" "$tmp/r1/proto"
bash "$S" --relock --root "$tmp/r1" >/dev/null 2>&1
want "sync.sh --relock wrote a lock for the mixed-case tree" '[ -f "$tmp/r1/proto.lock" ]'
want "check-mirror.sh is green on it under a foreign collation (its own sorts are pinned too)" 'PATH="$tmp/shim:$PATH" LC_ALL=en_US.UTF-8 bash "$C" --root "$tmp/r1" >/dev/null 2>&1'
want "and green under the normal environment" 'bash "$C" --root "$tmp/r1" >/dev/null 2>&1'
mkdir -p "$tmp/r1b"; cp -R "$tmp/t" "$tmp/r1b/proto"
PATH="$tmp/shim:$PATH" LC_ALL=en_US.UTF-8 bash "$S" --relock --root "$tmp/r1b" >/dev/null 2>&1
want "sync.sh --relock under a foreign collation writes the same lock bytes" 'cmp -s "$tmp/r1b/proto.lock" "$tmp/r1/proto.lock"'

# ---- [2] a duplicate file line, identical to the first, is refused ----------------------------------------------
printf '[2] strict lock\n'
mkdir -p "$tmp/r2"; cp -R "$root/proto" "$tmp/r2/proto"; cp "$root/proto.lock" "$tmp/r2/proto.lock"
dup=$(grep -m1 '^file ' "$tmp/r2/proto.lock")
printf '%s\n' "$dup" >>"$tmp/r2/proto.lock"
out=$(bash "$C" --root "$tmp/r2" 2>&1); rc=$?
want "an identical duplicate 'file' line is red (rc 1, 'listed twice'), not swallowed" '[ "$rc" = 1 ] && grep -q "listed twice" <<<"$out"'

# ---- [3] hygiene of the new scripts ---------------------------------------------------------------------------
printf '[3] script hygiene\n'
CR=$(printf '\r')
for f in scripts/proto-mirror/hash.sh scripts/proto-mirror/check-mirror.sh scripts/proto-mirror/sync.sh scripts/client/fetch-client-artifacts.sh; do
  want "$f: shebang is '#!/usr/bin/env bash', no CR, executable" '[ "$(head -n 1 "$root/$f")" = "#!/usr/bin/env bash" ] && ! grep -q "$CR" "$root/$f" && [ -x "$root/$f" ]'
done
want "the lock files carry no CR and no BOM" '! grep -q "$CR" "$root/proto.lock" "$root/client.lock" && [ "$(head -c 3 "$root/proto.lock" | od -An -tx1 | tr -d " ")" != efbbbf ]'

# ---- [4] findings reported by the TL review (GAP = desired behaviour, open today) ---------------------------------
printf '[4] open findings (TL_STRICT=1 turns them into failures)\n'
# G1: many refused entries: the refusal message is printed and the exit status is 2 (today SIGPIPE: status 141, no message)
mkdir -p "$tmp/many"
i=0; while [ "$i" -lt 3000 ]; do : >"$tmp/many/a b $i.proto"; i=$((i + 1)); done
rc=0; err=$(bash "$H" "$tmp/many" 2>&1 >/dev/null) || rc=$?
gap "hash.sh on a tree with thousands of refused names exits 2 and says why (SIGPIPE of '| head -n 1' under pipefail gives 141 and no message)" "$([ "$rc" = 2 ] && [ -n "$err" ] && echo 0 || echo 1)"
# G2: the post-cutover job must be able to REQUIRE mode=mirror (a hand edit of mode= is covered by no hash)
rc=0; bash "$C" --root "$root" --require-mode mirror >/dev/null 2>&1 || rc=$?
gap "check-mirror.sh --require-mode mirror is red (rc 1) on the committed mode=monorepo lock (option does not exist: rc 2)" "$([ "$rc" = 1 ] && echo 0 || echo 1)"
# G3: the wire-contract version is recorded
gap "proto.lock records contract_version (the SemVer of the wire contract, architect decision f199f53e)" "$(grep -q '^contract_version=' "$root/proto.lock" && echo 0 || echo 1)"
# G4: signature_required=no needs an acknowledgement that names the tag (a dedicated, visible commit; expires with the tag)
rel="$tmp/rel"; out="$tmp/out"; mkdir -p "$rel"
A=vezha-agent-linux-musl-x86_64
printf 'agent bytes\n' >"$rel/$A"
h=$(sha <"$rel/$A")
mklock() { # mklock FILE SIGREQ [EXTRA LINE]
  { echo "release_tag=v1.2.3"; echo "source_repo=https://example.invalid/o/r"; echo "signature_required=$2"; echo "key_id=k1"
    [ -z "${3:-}" ] || echo "$3"; echo "asset $A $h $A.sig"; } >"$1"
}
mklock "$tmp/l_no" no
rc=0; GITHUB_REF_TYPE=tag bash "$F" --from "$rel" --out "$tmp/o1" --lock "$tmp/l_no" >/dev/null 2>&1 || rc=$?
gap "signature_required=no without an acknowledgement for this tag is refused (today: exit 0 with a warning, also on a tag build)" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
mklock "$tmp/l_ack" no "unsigned_ack=v1.2.3"
rc=0; bash "$F" --from "$rel" --out "$tmp/o2" --lock "$tmp/l_ack" >/dev/null 2>&1 || rc=$?
gap "signature_required=no with unsigned_ack=<release_tag> is accepted (the disclosed first release)" "$([ "$rc" = 0 ] && echo 0 || echo 1)"
mklock "$tmp/l_stale" no "unsigned_ack=v1.2.2"
rc=0; bash "$F" --from "$rel" --out "$tmp/o3" --lock "$tmp/l_stale" >/dev/null 2>&1 || rc=$?
want "an acknowledgement for ANOTHER tag never lets signature_required=no through (it is refused today as an unknown line, and must stay refused)" '[ "$rc" != 0 ]'
# G5: the verifier is told the scope explicitly (os, arch), not left to parse the asset name
printf 'SIG\n' >"$rel/$A.sig"
cat >"$tmp/v.sh" <<'EOT'
#!/usr/bin/env bash
printf '%s %s\n' "${VEZHA_VERIFY_OS:-}" "${VEZHA_VERIFY_ARCH:-}" >"$VERIFY_DUMP"
exit 0
EOT
chmod +x "$tmp/v.sh"
mklock "$tmp/l_yes" yes
VERIFY_DUMP="$tmp/dump" VEZHA_VERIFY_CMD="$tmp/v.sh" bash "$F" --from "$rel" --out "$tmp/o4" --lock "$tmp/l_yes" >/dev/null 2>&1
want "(control) the verifier ran and got the four documented variables" '[ -f "$tmp/dump" ]'
gap "the verifier gets VEZHA_VERIFY_OS=linux and VEZHA_VERIFY_ARCH=x86_64 for $A (the signed scope), not only the asset name to parse" "$([ "$(cat "$tmp/dump" 2>/dev/null)" = "linux x86_64" ] && echo 0 || echo 1)"

printf '\n%s ok, %s failed, %s open gaps (TL_STRICT=1 turns gaps into failures)\n' "$pass" "$fail" "$gaps"
[ "$fail" = 0 ]
