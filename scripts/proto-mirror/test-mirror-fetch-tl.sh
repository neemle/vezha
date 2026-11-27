#!/usr/bin/env bash
# Tech-lead review self-test of the proto mirror and the client fetch (VEZHA-59 M4, M7 TL review): cases that the
# developer's and the QA suites do not cover. Offline, no network, scratch under mktemp (removed on exit).
#
#   test-mirror-fetch-tl.sh
#
# Two kinds of case, as in the QA suites:
#   ok    behaviour that must hold today (a regression turns the run red, exit 1);
#   GAP   a finding of the TL review: the case states the behaviour that SHOULD hold. The TL-notes batch (patches
#         P1 to P4, F3, F9) closed every gap of the review, so the run is now STRICT by default: an open GAP is a
#         failure (a regression of a fixed finding). TL_STRICT=0 restores the report-only mode of the review.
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
# the contract version of the real tree: the checks that compare with it follow a bump of proto/CONTRACT_VERSION
cvnow=$(tr -d '\r\n' <"$root/proto/CONTRACT_VERSION")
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
  else gaps=$((gaps + 1)); printf '  GAP   %s\n' "$1"; [ "${TL_STRICT:-1}" != 1 ] || fail=$((fail + 1)); fi
}
sha() { sha256sum | cut -c1-64; }

# ---- [1] the locale pin: a host whose collation is not bytewise must not change a hash --------------------------
printf '[1] locale independence (a case-folding sort stands for a non-C collation)\n'
real_sort=$(command -v sort)
mkdir -p "$tmp/shim" "$tmp/t/sub"
printf '#!/bin/sh\nif [ "${LC_ALL:-}" = C ]; then exec "%s" "$@"; else exec "%s" -f "$@"; fi\n' "$real_sort" "$real_sort" >"$tmp/shim/sort"
chmod +x "$tmp/shim/sort"
printf '1.0.0\n' >"$tmp/t/CONTRACT_VERSION"; printf 'one\n' >"$tmp/t/B.proto"; printf 'two\n' >"$tmp/t/a.proto"; printf 'three\n' >"$tmp/t/sub/Z.proto"; printf 'four\n' >"$tmp/t/sub/c.proto"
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

# a REAL foreign locale, when the host or image has one whose collation differs from bytewise (H1 of the QA mutation
# run needs it as a witness: the vezha165-live:1 image has none, so there this case reports SKIP and the shim above and the
# pinned-source case below carry the weight; on a developer host with en_US.UTF-8 it is the genuine witness)
foreign=""
for l in $(locale -a 2>/dev/null | tr '\n' ' '); do
  case "$l" in C | POSIX | C.* | c.*) continue ;; esac
  if [ "$(printf 'B\na\n' | LC_ALL=$l "$real_sort" 2>/dev/null)" != "$(printf 'B\na\n' | LC_ALL=C "$real_sort")" ]; then foreign=$l; break; fi
done
if [ -n "$foreign" ]; then
  a=$(bash "$H" --list "$tmp/t" 2>/dev/null)
  b=$(LC_ALL=$foreign bash "$H" --list "$tmp/t" 2>/dev/null)
  want "REAL locale $foreign (its collation differs from bytewise): hash.sh --list is the same as under C" '[ -n "$a" ] && [ "$a" = "$b" ]'
  want "REAL locale $foreign: check-mirror.sh is green on the lock written under C" 'LC_ALL=$foreign bash "$C" --root "$tmp/r1" >/dev/null 2>&1'
else
  printf '  SKIP  no installed locale with a non-bytewise collation (locale -a: %s): the shim and the pinned-source case stand in\n' "$(locale -a 2>/dev/null | tr '\n' ' ')"
fi
# pinned source: every script exports LC_ALL=C BEFORE its first sort or find (a mutant without the line, or with it moved
# below the first use, fails here on any host, whatever locales it has)
for f in scripts/proto-mirror/hash.sh scripts/proto-mirror/check-mirror.sh scripts/proto-mirror/sync.sh scripts/client/fetch-client-artifacts.sh; do
  want "$f: 'export LC_ALL=C' exists and comes before the first sort/find/sed/hash use" '
    e=$(grep -n "^export LC_ALL=C\$" "$root/$f" | head -n 1 | cut -d: -f1)
    u=$(grep -vn "^[[:space:]]*#" "$root/$f" | grep -E "(^|[^A-Za-z_-])(sort|find|sed|sha256sum|shasum)([^A-Za-z_-]|\$)" | head -n 1 | cut -d: -f1)
    [ -n "$e" ] && { [ -z "$u" ] || [ "$e" -lt "$u" ]; }'
done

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
printf '[4] the findings of the review (closed by the TL-notes batch; TL_STRICT=0 would only report a regression)\n'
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
want "an acknowledgement for ANOTHER tag never lets signature_required=no through" '[ "$rc" != 0 ]'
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

# ---- [5] the TL-notes batch: P1 to P4, F3, F9 -----------------------------------------------------------------------------
printf '[5] TL-notes batch (P1 hash.sh refusals, P2 --require-mode, P3 verifier scope and bash guard, P4 unsigned_ack, F3, F9)\n'
# P1 / F6: bounded output, a reason and exit 2, also for thousands of special files (symlinks) and for the tree check-mirror reads
lines=$(printf '%s\n' "$err" | wc -l | tr -d ' ')
want "P1: the refusal of a tree with 3000 bad names is ONE bounded message (<= 2 lines), not a flood" '[ "$lines" -le 2 ] && grep -q "refused name" <<<"$err"'
mkdir -p "$tmp/links"
i=0; lk_ok=1
while [ "$i" -lt 4000 ]; do ln -s x "$tmp/links/l$i" 2>/dev/null && [ -L "$tmp/links/l$i" ] || { lk_ok=0; break; }; i=$((i + 1)); done
if [ "$lk_ok" = 1 ]; then
  rc=0; err2=$(bash "$H" "$tmp/links" 2>&1 >/dev/null) || rc=$?
  want "P1: 4000 symlinks: exit 2 with a message that names the cause (symlink), not 141 and silence" '[ "$rc" = 2 ] && grep -q "symlink or special file" <<<"$err2" && [ "$(printf "%s\n" "$err2" | wc -l | tr -d " ")" -le 2 ]'
else
  printf '  SKIP  symlinks cannot be created here (the 4000-symlink case)\n'
fi
mkdir -p "$tmp/many_root"; cp -R "$root/proto" "$tmp/many_root/proto"; cp "$root/proto.lock" "$tmp/many_root/proto.lock"
i=0; while [ "$i" -lt 3000 ]; do : >"$tmp/many_root/proto/a b $i.proto"; i=$((i + 1)); done
rc=0; out=$(bash "$C" --root "$tmp/many_root" 2>&1) || rc=$?
want "P1: check-mirror.sh on that tree exits 2 and the reason is in its output (not 'see above' with nothing above)" '[ "$rc" = 2 ] && grep -q "refused name" <<<"$out"'

# P2 / F2: a public clone, an armed private repository, and a one-line hand edit of mode=
gitq() { git -C "$1" -c user.name=Fixture -c user.email=fixture@example.com -c commit.gpgsign=false -c core.autocrlf=false "${@:2}"; }
if command -v git >/dev/null 2>&1; then
  pub="$tmp/pub"; mkdir -p "$pub"; cp -R "$root/proto" "$pub/proto"
  gitq "$pub" init -q; gitq "$pub" add -A; gitq "$pub" commit -q -m initial
  c1=$(gitq "$pub" rev-parse HEAD)
  url=https://example.invalid/org/vezha-agent
  arm="$tmp/arm"; mkdir -p "$arm"; cp -R "$root/proto" "$arm/proto"; cp "$root/proto.lock" "$arm/proto.lock"
  rc=0; bash "$S" "$pub" --expect-commit "$c1" --source-repo "$url" --arm --require-mode mirror --root "$arm" >/dev/null 2>&1 || rc=$?
  want "P2: the cutover (sync --arm --require-mode mirror) is accepted and writes mode=mirror" '[ "$rc" = 0 ] && grep -q "^mode=mirror\$" "$arm/proto.lock"'
  want "P2: check-mirror.sh --require-mode mirror is green on the armed lock" 'bash "$C" --root "$arm" --require-mode mirror >/dev/null 2>&1'
  want "P2: the armed lock records the contract version of the tree" 'grep -q "^contract_version=$cvnow\$" "$arm/proto.lock"'
  rc=0; bash "$S" "$pub" --expect-commit "$c1" --require-mode mirror --root "$arm" >/dev/null 2>&1 || rc=$?
  want "P2: a re-sync with --require-mode mirror on the armed lock is accepted" '[ "$rc" = 0 ]'
  flip="$tmp/flip"; mkdir -p "$flip"; cp -R "$arm/proto" "$flip/proto"; sed 's/^mode=mirror/mode=monorepo/' "$arm/proto.lock" >"$flip/proto.lock"
  want "P2: (the hole) the hand-flipped lock passes the plain check: mode= is covered by no hash" 'bash "$C" --root "$flip" >/dev/null 2>&1'
  rc=0; out=$(bash "$C" --root "$flip" --require-mode mirror 2>&1) || rc=$?
  want "P2: ... and is red under --require-mode mirror, the message names the mode" '[ "$rc" = 1 ] && grep -q "requires mode=mirror" <<<"$out"'
  before=$({ cat "$flip/proto.lock"; bash "$H" "$flip/proto"; } | sha)
  rc=0; out=$(bash "$S" --relock --require-mode mirror --root "$flip" 2>&1) || rc=$?
  want "P2: sync.sh --relock --require-mode mirror is refused (rc 1) and changes nothing" '[ "$rc" = 1 ] && [ "$({ cat "$flip/proto.lock"; bash "$H" "$flip/proto"; } | sha)" = "$before" ]'
  rc=0; out=$(bash "$S" "$pub" --expect-commit "$c1" --require-mode mirror --root "$flip" 2>&1) || rc=$?
  want "P2: a sync that would keep the flipped mode=monorepo is refused under --require-mode mirror, nothing changed" '[ "$rc" = 1 ] && grep -q "require-mode mirror" <<<"$out" && [ "$({ cat "$flip/proto.lock"; bash "$H" "$flip/proto"; } | sha)" = "$before" ]'
  rc=0; bash "$S" --relock --require-mode monorepo --root "$flip" >/dev/null 2>&1 || rc=$?
  want "P2: --relock --require-mode monorepo on a monorepo lock is accepted" '[ "$rc" = 0 ]'
  rc=0; bash "$S" --relock --require-mode sideways --root "$flip" >/dev/null 2>&1 || rc=$?
  want "P2: an unknown --require-mode value is a usage error (rc 2), also for check-mirror.sh" '[ "$rc" = 2 ] && { rc=0; bash "$C" --root "$flip" --require-mode sideways >/dev/null 2>&1 || rc=$?; [ "$rc" = 2 ]; }'
  rc=0; bash "$C" --root "$flip" --require-mode >/dev/null 2>&1 || rc=$?
  want "P2: --require-mode without a value is a usage error (rc 2)" '[ "$rc" = 2 ]'
else
  printf '  SKIP  git is not available: the P2 sync cases need it\n'
fi
want "P2: --require-mode monorepo is green on the committed (monorepo) lock" 'bash "$C" --root "$root" --require-mode monorepo >/dev/null 2>&1'

# F3: contract_version of the lock and proto/CONTRACT_VERSION
mkcv() { rm -rf "$tmp/cv"; mkdir -p "$tmp/cv"; cp -R "$root/proto" "$tmp/cv/proto"; cp "$root/proto.lock" "$tmp/cv/proto.lock"; }
want "F3: the committed proto/CONTRACT_VERSION is one line MAJOR.MINOR.PATCH and equals contract_version of the lock" '[ "$(wc -l <"$root/proto/CONTRACT_VERSION" | tr -d " ")" = 1 ] && [ "$(cat "$root/proto/CONTRACT_VERSION")" = "$(sed -n "s/^contract_version=//p" "$root/proto.lock")" ]'
mkcv; sed -i 's/^contract_version=.*/contract_version=1.0.1/' "$tmp/cv/proto.lock"
rc=0; out=$(bash "$C" --root "$tmp/cv" 2>&1) || rc=$?
want "F3: a lock whose contract_version differs from proto/CONTRACT_VERSION is red (the number is in no hash)" '[ "$rc" = 1 ] && grep -q "contract_version" <<<"$out"'
mkcv; sed -i '/^contract_version=/d' "$tmp/cv/proto.lock"
rc=0; out=$(bash "$C" --root "$tmp/cv" 2>&1) || rc=$?
want "F3: a lock without contract_version is red" '[ "$rc" = 1 ] && grep -q "contract_version is missing" <<<"$out"'
mkcv; sed -i 's/^contract_version=.*/contract_version=1.0/' "$tmp/cv/proto.lock"
rc=0; out=$(bash "$C" --root "$tmp/cv" 2>&1) || rc=$?
want "F3: contract_version=1.0 (not MAJOR.MINOR.PATCH) is red" '[ "$rc" = 1 ] && grep -q "MAJOR.MINOR.PATCH" <<<"$out"'
mkcv; cvline=$(grep '^contract_version=' "$tmp/cv/proto.lock"); printf '%s\n' "$cvline" >>"$tmp/cv/proto.lock"
rc=0; out=$(bash "$C" --root "$tmp/cv" 2>&1) || rc=$?
want "F3: contract_version given twice is red" '[ "$rc" = 1 ] && grep -q "given twice" <<<"$out"'
mkcv; printf '9.9.9\n' >"$tmp/cv/proto/CONTRACT_VERSION"
rc=0; out=$(bash "$C" --root "$tmp/cv" 2>&1) || rc=$?
want "F3: bumping proto/CONTRACT_VERSION without re-pinning is red" '[ "$rc" = 1 ] && grep -q "CONTRACT_VERSION" <<<"$out"'
rc=0; bash "$S" --relock --root "$tmp/cv" >/dev/null 2>&1 || rc=$?
want "F3: ... and --relock records the new version and the check is green" '[ "$rc" = 0 ] && grep -q "^contract_version=9.9.9\$" "$tmp/cv/proto.lock" && bash "$C" --root "$tmp/cv" >/dev/null 2>&1'
mkcv; rm "$tmp/cv/proto/CONTRACT_VERSION"; sed -i '/^file CONTRACT_VERSION /d' "$tmp/cv/proto.lock"
rc=0; out=$(bash "$S" --relock --root "$tmp/cv" 2>&1) || rc=$?
want "F3: --relock refuses a proto/ without CONTRACT_VERSION (rc 1)" '[ "$rc" = 1 ] && grep -q "CONTRACT_VERSION is missing" <<<"$out"'
rc=0; out=$(bash "$C" --root "$tmp/cv" 2>&1) || rc=$?
want "F3: check-mirror.sh on a proto/ without CONTRACT_VERSION is red" '[ "$rc" = 1 ]'
mkcv; printf 'v1.0.0\n' >"$tmp/cv/proto/CONTRACT_VERSION"
rc=0; out=$(bash "$S" --relock --root "$tmp/cv" 2>&1) || rc=$?
want "F3: --relock refuses CONTRACT_VERSION=v1.0.0 (rc 1)" '[ "$rc" = 1 ] && grep -q "MAJOR.MINOR.PATCH" <<<"$out"'
mkcv; printf '%s\r\n' "$cvnow" >"$tmp/cv/proto/CONTRACT_VERSION"
rc=0; bash "$S" --relock --root "$tmp/cv" >/dev/null 2>&1 || rc=$?
want "F3: a CRLF CONTRACT_VERSION (Windows checkout) re-pins to the same contract_version ($cvnow) and the lock hash is the LF one" '[ "$rc" = 0 ] && grep -q "^contract_version=$cvnow\$" "$tmp/cv/proto.lock" && [ "$(sed -n "s/^tree_sha256=//p" "$tmp/cv/proto.lock")" = "$(sed -n "s/^tree_sha256=//p" "$root/proto.lock")" ]'
want "F3: CONTRIBUTING.md (the public repository) states the contract version, the expand/contract rule and the major bump" 'grep -q "CONTRACT_VERSION" "$root/ci/public-export/repo-files/CONTRIBUTING.md" && grep -qi "expand" "$root/ci/public-export/repo-files/CONTRIBUTING.md" && grep -q "vezha.v2" "$root/ci/public-export/repo-files/CONTRIBUTING.md"'

# P3 / F7: the bash guard prints a message and exits 2 (a copy whose threshold is raised stands for bash < 4)
for f in scripts/proto-mirror/check-mirror.sh scripts/proto-mirror/sync.sh scripts/client/fetch-client-artifacts.sh; do
  mkdir -p "$tmp/g/$(dirname "$f")"; sed 's/-ge 4 \]/-ge 99 ]/' "$root/$f" >"$tmp/g/$f"
  rc=0; out=$(bash "$tmp/g/$f" --help 2>&1) || rc=$?
  want "P3: $f on a bash that is too old: exit 2 with 'needs bash >= 4' and the way out" '[ "$rc" = 2 ] && grep -q "needs bash >= 4" <<<"$out" && grep -q "brew install bash" <<<"$out"'
  want "P3: $f carries the BASH_VERSINFO guard" 'grep -q "BASH_VERSINFO\[0\]}\" -ge 4" "$root/$f"'
done

# P3 / F5: the verifier is told the scope, derived from the asset name, never from the caller's environment
cat >"$tmp/vs.sh" <<'EOT'
#!/usr/bin/env bash
printf '%s %s %s\n' "$VEZHA_VERIFY_ASSET" "${VEZHA_VERIFY_OS-UNSET}" "${VEZHA_VERIFY_ARCH-UNSET}" >>"$VERIFY_DUMP"
exit 0
EOT
chmod +x "$tmp/vs.sh"
rel2="$tmp/rel2"; mkdir -p "$rel2"
names="vezha-agent-linux-musl-x86_64 vezha-agent-macos-x86_64 vezha-agent-macos-aarch64 vezha-agent-windows-x86_64.exe"
{ echo "release_tag=v1.2.3"; echo "source_repo=https://example.invalid/o/r"; echo "signature_required=yes"; echo "key_id=k1"
  for nm in $names; do printf 'bytes of %s\n' "$nm" >"$rel2/$nm"; printf 'SIG\n' >"$rel2/$nm.sig"; echo "asset $nm $(sha <"$rel2/$nm") $nm.sig"; done; } >"$tmp/l_four"
: >"$tmp/dump4"
rc=0; VEZHA_VERIFY_OS=evil VEZHA_VERIFY_ARCH=evil VERIFY_DUMP="$tmp/dump4" VEZHA_VERIFY_CMD="$tmp/vs.sh" bash "$F" --from "$rel2" --out "$tmp/o5" --lock "$tmp/l_four" >/dev/null 2>&1 || rc=$?
want "P3: all four real assets verify (exit 0)" '[ "$rc" = 0 ]'
want "P3: linux-musl-x86_64 -> linux x86_64" 'grep -qx "vezha-agent-linux-musl-x86_64 linux x86_64" "$tmp/dump4"'
want "P3: macos-x86_64 -> macos x86_64" 'grep -qx "vezha-agent-macos-x86_64 macos x86_64" "$tmp/dump4"'
want "P3: macos-aarch64 -> macos aarch64" 'grep -qx "vezha-agent-macos-aarch64 macos aarch64" "$tmp/dump4"'
want "P3: windows-x86_64.exe -> windows x86_64 (the .exe suffix does not hide the arch)" 'grep -qx "vezha-agent-windows-x86_64.exe windows x86_64" "$tmp/dump4"'
want "P3: a caller's VEZHA_VERIFY_OS / VEZHA_VERIFY_ARCH is never passed through (no 'evil' reached the verifier)" '! grep -q evil "$tmp/dump4"'
nm=vezha-agent-freebsd-x86_64
printf 'bytes\n' >"$rel2/$nm"; printf 'SIG\n' >"$rel2/$nm.sig"
{ echo "release_tag=v1.2.3"; echo "source_repo=https://example.invalid/o/r"; echo "signature_required=yes"; echo "key_id=k1"; echo "asset $nm $(sha <"$rel2/$nm") $nm.sig"; } >"$tmp/l_bsd"
: >"$tmp/dump5"
rc=0; out=$(VERIFY_DUMP="$tmp/dump5" VEZHA_VERIFY_CMD="$tmp/vs.sh" bash "$F" --from "$rel2" --out "$tmp/o6" --lock "$tmp/l_bsd" 2>&1) || rc=$?
want "P3: an asset name that yields no os is a failure (rc 1), the verifier is not called with an empty scope, nothing staged" '[ "$rc" = 1 ] && grep -q "cannot derive the os and arch" <<<"$out" && [ ! -s "$tmp/dump5" ] && [ -z "$(find "$tmp/o6" -mindepth 1 2>/dev/null | head -n 1)" ]'
want "P3: the verifier contract (script header, ci/README.md) documents VEZHA_VERIFY_OS and VEZHA_VERIFY_ARCH" 'grep -q "VEZHA_VERIFY_OS" "$F" && grep -q "VEZHA_VERIFY_ARCH" "$F" && grep -q "VEZHA_VERIFY_OS" "$root/ci/README.md" && grep -q "VEZHA_VERIFY_ARCH" "$root/ci/README.md"'

# P4 / F4: unsigned_ack
mklock2() { # mklock2 FILE SIGREQ [LINE]...
  local f=$1 sr=$2; shift 2
  { echo "release_tag=v1.2.3"; echo "source_repo=https://example.invalid/o/r"; echo "signature_required=$sr"; echo "key_id=k1"
    for l in "$@"; do echo "$l"; done; echo "asset $A $h $A.sig"; } >"$f"
}
mklock2 "$tmp/a0" no
rc=0; out=$(GITHUB_REF_TYPE=tag bash "$F" --from "$rel" --out "$tmp/p0" --lock "$tmp/a0" 2>&1) || rc=$?
want "P4: signature_required=no without unsigned_ack: rc 1, the message names unsigned_ack=v1.2.3, nothing staged, no warning-only pass" '[ "$rc" = 1 ] && grep -q "unsigned_ack=v1.2.3" <<<"$out" && [ ! -e "$tmp/p0" ]'
mklock2 "$tmp/a1" no "unsigned_ack=v1.2.2"
rc=0; out=$(bash "$F" --from "$rel" --out "$tmp/p1" --lock "$tmp/a1" 2>&1) || rc=$?
want "P4: an acknowledgement of ANOTHER tag (v1.2.2 for v1.2.3) is refused: it lapses when release_tag moves" '[ "$rc" = 1 ] && grep -q "unsigned_ack" <<<"$out" && [ ! -e "$tmp/p1" ]'
mklock2 "$tmp/a2" no "unsigned_ack=1.2.3"
rc=0; bash "$F" --from "$rel" --out "$tmp/p2" --lock "$tmp/a2" >/dev/null 2>&1 || rc=$?
want "P4: the tag without its v is not the release tag: refused" '[ "$rc" = 1 ]'
mklock2 "$tmp/a3" no "unsigned_ack="
rc=0; bash "$F" --from "$rel" --out "$tmp/p3" --lock "$tmp/a3" >/dev/null 2>&1 || rc=$?
want "P4: an empty unsigned_ack is refused" '[ "$rc" = 1 ]'
mklock2 "$tmp/a4" no "unsigned_ack=v1.2.3" "unsigned_ack=v1.2.3"
rc=0; out=$(bash "$F" --from "$rel" --out "$tmp/p4" --lock "$tmp/a4" 2>&1) || rc=$?
want "P4: unsigned_ack twice is refused" '[ "$rc" = 1 ] && grep -q "given twice" <<<"$out"'
mklock2 "$tmp/a5" no "unsigned_ack=v1.2.3"
rc=0; out=$(bash "$F" --from "$rel" --out "$tmp/p5" --lock "$tmp/a5" 2>&1) || rc=$?
want "P4: the exact tag passes, with the sha256-only warning on stderr" '[ "$rc" = 0 ] && grep -q "NOT verified" <<<"$out" && [ -f "$tmp/p5/$A" ]'
mklock2 "$tmp/a6" yes "unsigned_ack=v1.2.3"
rc=0; VERIFY_DUMP="$tmp/dump6" VEZHA_VERIFY_CMD="$tmp/vs.sh" bash "$F" --from "$rel" --out "$tmp/p6" --lock "$tmp/a6" >/dev/null 2>&1 || rc=$?
want "P4: a leftover ack under signature_required=yes does nothing: the verifier still runs and is required" '[ "$rc" = 0 ] && [ -s "$tmp/dump6" ]'
rc=0; out=$(bash "$F" --from "$rel" --out "$tmp/p7" --lock "$tmp/a6" 2>&1) || rc=$?
want "P4: ... and without a verifier it still fails closed" '[ "$rc" = 1 ] && grep -q "no verifier is configured" <<<"$out"'
mklock2 "$tmp/a7" no
rc=0; out=$(VEZHA_VERIFY_CMD="$tmp/vs.sh" VERIFY_DUMP="$tmp/dump7" bash "$F" --from "$rel" --out "$tmp/p8" --lock "$tmp/a7" 2>&1) || rc=$?
want "P4: a configured verifier does not waive the ack: no under signature_required=no still needs it" '[ "$rc" = 1 ] && grep -q "unsigned_ack" <<<"$out"'
want "P4: client.lock documents unsigned_ack and the committed lock still says signature_required=yes" 'grep -q "unsigned_ack" "$root/client.lock" && grep -qx "signature_required=yes" "$root/client.lock"'

# F9: the eol attributes agree with the hash (a CRLF working tree is committed as LF and hashes the same)
if command -v git >/dev/null 2>&1; then
  eolr="$tmp/eolr"; mkdir -p "$eolr/proto/vezha/v1"; cp "$root/.gitattributes" "$eolr/.gitattributes"
  printf 'syntax = "proto3";\r\npackage x;\r\n' >"$eolr/proto/vezha/v1/x.proto"; printf 'mode=monorepo\r\n' >"$eolr/proto.lock"; printf 'signature_required=yes\r\n' >"$eolr/client.lock"
  mkdir -p "$eolr/other"; printf 'a\r\n' >"$eolr/other/y.txt"
  gitq "$eolr" init -q; gitq "$eolr" add -A >/dev/null 2>&1
  eol=$(gitq "$eolr" ls-files --eol 2>/dev/null)
  want "F9: proto/**, proto.lock and client.lock are stored as LF (i/lf) with attr 'text eol=lf' even when the working tree has CRLF" 'grep -E "proto/vezha/v1/x.proto$" <<<"$eol" | grep -q "i/lf .*attr/text eol=lf" && grep -E "[[:space:]]proto.lock$" <<<"$eol" | grep -q "i/lf .*attr/text eol=lf" && grep -E "[[:space:]]client.lock$" <<<"$eol" | grep -q "i/lf .*attr/text eol=lf"'
  want "F9: (control) an unrelated file keeps its CRLF in the index (the rules are not a blanket)" 'grep -E "other/y.txt$" <<<"$eol" | grep -q "i/crlf"'
  mkdir -p "$tmp/lfcopy/vezha/v1"; printf 'syntax = "proto3";\npackage x;\n' >"$tmp/lfcopy/vezha/v1/x.proto"
  want "F9: hash.sh gives the same tree hash for the CRLF working copy and the LF copy that git stores (the hash and the attribute agree)" '[ "$(bash "$H" "$eolr/proto")" = "$(bash "$H" "$tmp/lfcopy")" ]'
else
  printf '  SKIP  git is not available: the F9 case needs it\n'
fi
want "F9: .gitattributes carries the three rules" 'grep -qx "proto/\*\* text eol=lf" "$root/.gitattributes" && grep -qx "/proto.lock text eol=lf" "$root/.gitattributes" && grep -qx "/client.lock text eol=lf" "$root/.gitattributes"'

printf '\n%s ok, %s failed, %s open gaps (strict by default: TL_STRICT=0 would only report gaps)\n' "$pass" "$fail" "$gaps"
[ "$fail" = 0 ]
