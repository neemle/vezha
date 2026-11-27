#!/usr/bin/env bash
# Independent QA self-test of fetch-client-artifacts.sh (VEZHA-59 M7 QA): the trust boundary between a public release and
# the private build. Cases the developer's self-test (test-fetch-client-artifacts.sh) does not cover. Offline, local files
# only, scratch under mktemp (removed on exit).
#
#   test-fetch-client-artifacts-qa.sh
#
# Two kinds of case (as in test-proto-mirror-qa.sh):
#   ok    behaviour that must hold today (a regression turns the run red, exit 1);
#   GAP   a defect found by QA, reported and NOT fixed here (QA does not touch the production script): the case states the
#         behaviour that SHOULD hold; a GAP is printed and counted, it does not fail the run until it is closed
#         ("ok (gap closed)"). QA_STRICT=1 makes every open GAP a failure.
# Needs bash >= 4, GNU sed/find, sha256sum, cp, mv, timeout. Symlink cases are skipped where ln -s fails.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -uo pipefail
export LC_ALL=C

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
F="$here/fetch-client-artifacts.sh"
tmp=$(mktemp -d)
trap "rm -rf '$tmp'" EXIT
unset VEZHA_VERIFY_CMD

pass=0; fail=0; gaps=0
ok() { pass=$((pass + 1)); printf '  ok    %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf '  FAIL  %s\n' "$1"; }
gap() {
  if [ "$2" = 0 ]; then pass=$((pass + 1)); printf '  ok    %s (gap closed)\n' "$1"
  else gaps=$((gaps + 1)); printf '  GAP   %s\n' "$1"; [ "${QA_STRICT:-0}" != 1 ] || fail=$((fail + 1)); fi
}
# fixed DESCRIPTION STATUS: a finding of the QA that the QA-fix batch closed: STATUS 0 holds, anything else is a plain failure (not a gap)
fixed() { if [ "$2" = 0 ]; then ok "$1"; else bad "$1"; fi; }
want() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }

tag=v1.2.3; kid=owner-qa
A1=vezha-agent-linux-musl-x86_64
A2=vezha-agent-windows-x86_64.exe
rel="$tmp/release"; mkdir -p "$rel"
printf 'linux agent bytes\n' >"$rel/$A1"; printf 'windows agent bytes\n' >"$rel/$A2"
s1=$(sha256sum "$rel/$A1" | cut -c1-64); s2=$(sha256sum "$rel/$A2" | cut -c1-64)
printf 'sig1' >"$rel/$A1.sig"; printf 'sig2' >"$rel/$A2.sig"
mklock() {
  cat >"$1" <<EOF
release_tag=$tag
source_repo=https://example.invalid/org/vezha-agent
signature_required=${2:-yes}
key_id=$kid
asset $A1 $s1 $A1.sig
asset $A2 $s2 $A2.sig
EOF
  # signature_required=no is refused without unsigned_ack=<release_tag> (TL-notes batch, F4): the unsigned locks carry it
  if [ "${2:-yes}" = no ]; then printf 'unsigned_ack=%s\n' "$tag" >>"$1"; fi
}
good="$tmp/good.lock"; mklock "$good"
nosig="$tmp/nosig.lock"; mklock "$nosig" no
mkv() { printf '#!/bin/sh\n%s\n' "$2" >"$tmp/$1"; chmod +x "$tmp/$1"; }
mkv accept.sh 'exit 0'
mkv reject.sh 'exit 1'
mkv tamper.sh 'printf TAMPER >> "$1"; exit 0'
mkv slow.sh 'sleep 30'
n=0
mkout() { n=$((n + 1)); o="$tmp/out$n"; }
# run ARGS... (the verifier is taken from V when set)
run() { rc=0; out=$(VEZHA_VERIFY_CMD="${V:-}" bash "$F" "$@" 2>&1) || rc=$?; }
runv() { V="$1"; shift; run "$@"; V=""; }
empty() { [ ! -d "$1" ] || [ -z "$(find "$1" -mindepth 1 ! -type l -print 2>/dev/null | head -n 1)" ]; }
red() { local d=$1 pat=$2; shift 2; run "$@"; if [ "$rc" = 1 ] && grep -qF -- "$pat" <<<"$out" && empty "$o"; then ok "$d"; else bad "$d (rc $rc, pattern: $pat, out empty: $(empty "$o" && echo yes || echo no))"; printf '%s\n' "$out" | tail -2; fi; }
V=""

printf '[1] the lock: hash spelling, keys, names\n'
mkout; sed "s/$s1/$(printf '%s' "$s1" | tr a-f A-F)/" "$good" >"$tmp/l"; red "an upper-case sha256 in the lock is refused" "neither UNSET nor 64 lower-case hex" --from "$rel" --out "$o" --lock "$tmp/l"
mkout; sed "s/$s1/${s1:0:60}/" "$good" >"$tmp/l"; red "a 60-digit sha256 is refused" "neither UNSET nor 64" --from "$rel" --out "$o" --lock "$tmp/l"
mkout; sed "s/$s1/${s1:0:63}z/" "$good" >"$tmp/l"; red "a non-hex sha256 is refused" "neither UNSET nor 64" --from "$rel" --out "$o" --lock "$tmp/l"
mkout; sed "s/$s1/${s1}0/" "$good" >"$tmp/l"; red "a 65-digit sha256 is refused" "neither UNSET nor 64" --from "$rel" --out "$o" --lock "$tmp/l"
mkout; { cat "$good"; echo 'foo=bar'; } >"$tmp/l"; red "an unknown key is refused" "not a comment, key=value or asset line" --from "$rel" --out "$o" --lock "$tmp/l"
mkout; { cat "$good"; echo "asset $A1 $s1 $A1.sig"; } >"$tmp/l"; red "an asset listed twice is refused" "listed twice" --from "$rel" --out "$o" --lock "$tmp/l"
mkout; { cat "$good"; echo "release_tag=v9.9.9"; } >"$tmp/l"; red "release_tag given twice is refused" "given twice" --from "$rel" --out "$o" --lock "$tmp/l"
mkout; sed 's/^signature_required=yes/signature_required=Yes/' "$good" >"$tmp/l"; red "signature_required=Yes (any spelling but yes/no) is refused" "signature_required must be yes or no" --from "$rel" --out "$o" --lock "$tmp/l"
mkout; sed '/^signature_required/d' "$good" >"$tmp/l"; red "a lock without signature_required is refused (no silent default)" "signature_required must be yes or no" --from "$rel" --out "$o" --lock "$tmp/l"
mkout; sed 's/^release_tag=.*/release_tag=1.2.3/' "$good" >"$tmp/l"; red "a tag without the leading v is refused" "not vMAJOR.MINOR.PATCH" --from "$rel" --out "$o" --lock "$tmp/l"
mkout; sed 's#^source_repo=.*#source_repo=https://user:pw@example.invalid/o/r#' "$good" >"$tmp/l"; red "a source_repo with credentials is refused" "source_repo must be" --from "$rel" --out "$o" --lock "$tmp/l"
for nm in '../evil' '/abs/evil' 'a/b' '.hidden' '-dash' 'a..b' 'a\b' ''; do
  mkout; sed "s#^asset $A1 #asset ${nm:-%} #" "$good" >"$tmp/l"; red "asset name [$nm] is refused" "fetch FAIL" --from "$rel" --out "$o" --lock "$tmp/l"
done
mkout; sed "s#$A1.sig#../x.sig#" "$good" >"$tmp/l"; red "a sidecar name with .. is refused" "sidecar name" --from "$rel" --out "$o" --lock "$tmp/l"
mkout; sed "s#$A1.sig#/etc/passwd#" "$good" >"$tmp/l"; red "an absolute sidecar name is refused" "sidecar name" --from "$rel" --out "$o" --lock "$tmp/l"
long=$(printf 'a%.0s' $(seq 1 130)); mkout; sed "s#^asset $A1 #asset $long #" "$good" >"$tmp/l"; red "an asset name of 130 characters is refused" "fetch FAIL" --from "$rel" --out "$o" --lock "$tmp/l"
mkout; sed 's/$/\r/' "$good" >"$tmp/l"; V="$tmp/accept.sh" run --from "$rel" --out "$o" --lock "$tmp/l"; want "a lock with CRLF line ends is read like an LF lock" '[ "$rc" = 0 ]'
mkout; run --from "$rel" --out "$o"; want "without --lock the committed client.lock is used and it is unarmed (exit 1, nothing staged)" '[ "$rc" = 1 ] && grep -q "not armed" <<<"$out" && empty "$o"'
mkout; { echo 'release_tag='; cat "$good"; } >"$tmp/l"; V="$tmp/accept.sh" run --from "$rel" --out "$o" --lock "$tmp/l"
fixed "N8: a key given twice is refused even when the first value is empty" "$([ "$rc" != 0 ] && echo 0 || echo 1)"

printf '[2] the verifier: how it is executed, what it can and cannot do\n'
mkout; mkdir -p "$tmp/inj"
for v in "$tmp/accept.sh; touch $tmp/inj/p1" "$tmp/accept.sh \$(touch $tmp/inj/p2)" "\$(touch $tmp/inj/p3)" "$tmp/accept.sh --flag" "\`touch $tmp/inj/p4\`" "$tmp/accept.sh && touch $tmp/inj/p5" "$tmp/accept.sh | touch $tmp/inj/p6"; do
  mkout; runv "$v" --from "$rel" --out "$o" --lock "$good"
  want "VEZHA_VERIFY_CMD with shell syntax is one file name: refused, not executed ($(printf '%s' "$v" | cut -c1-40 | sed "s#$tmp#T#g"))" '[ "$rc" = 1 ] && grep -q "not an executable file" <<<"$out" && empty "$o"'
done
want "none of the injection payloads ran" '[ -z "$(ls "$tmp/inj")" ]'
mkout; printf '#!/bin/sh\nexit 0\n' >"$tmp/sp ace.sh"; chmod +x "$tmp/sp ace.sh"; runv "$tmp/sp ace.sh" --from "$rel" --out "$o" --lock "$good"; want "a verifier path with a space is executed as one file" '[ "$rc" = 0 ]'
mkout; run --from "$rel" --out "$o" --lock "$good"; want "signature_required=yes without VEZHA_VERIFY_CMD fails (no skip)" '[ "$rc" = 1 ] && grep -q "no verifier is configured" <<<"$out" && empty "$o"'
mkout; V="" run --from "$rel" --out "$o" --lock "$good"; want "VEZHA_VERIFY_CMD set to the empty string counts as not configured: fails under signature_required=yes" '[ "$rc" = 1 ] && empty "$o"'
mkout; runv " " --from "$rel" --out "$o" --lock "$good"; want "VEZHA_VERIFY_CMD set to a blank fails (not an executable file)" '[ "$rc" = 1 ] && empty "$o"'
mkout; printf 'data' >"$tmp/notexec"; runv "$tmp/notexec" --from "$rel" --out "$o" --lock "$good"; want "a verifier that is not executable fails" '[ "$rc" = 1 ] && empty "$o"'
mkout; runv "$tmp" --from "$rel" --out "$o" --lock "$good"; want "a verifier that is a directory fails" '[ "$rc" = 1 ] && empty "$o"'
mkout; runv "$tmp/reject.sh" --from "$rel" --out "$o" --lock "$nosig"; want "a configured verifier is mandatory even under signature_required=no (it rejects: fails, nothing staged)" '[ "$rc" = 1 ] && empty "$o"'
mkout; runv "$tmp/accept.sh" --from "$rel" --out "$o" --lock "$nosig"; want "a configured verifier under signature_required=no: sidecars are required and staged" '[ "$rc" = 0 ] && [ -f "$o/$A1.sig" ]'
mkout; printf 'garbage' >"$rel/$A1.sig"; runv "$tmp/accept.sh" --from "$rel" --out "$o" --lock "$good"; printf 'sig1' >"$rel/$A1.sig"
want "CONTRACT: the script trusts the verifier's exit status alone (a verifier that exits 0 accepts a garbage sidecar: VEZHA_VERIFY_CMD must be the real signer tool, never true/placeholder)" '[ "$rc" = 0 ]'
mkout; printf '#!/bin/sh\nexit 3\n' >"$tmp/e3.sh"; chmod +x "$tmp/e3.sh"; runv "$tmp/e3.sh" --from "$rel" --out "$o" --lock "$good"; want "any non-zero verifier status is a rejection and the status is reported" '[ "$rc" = 1 ] && grep -q "exit 3" <<<"$out" && empty "$o"'
mkout; printf '#!/nonexistent/interp\nexit 0\n' >"$tmp/broken.sh"; chmod +x "$tmp/broken.sh"; runv "$tmp/broken.sh" --from "$rel" --out "$o" --lock "$good"; want "a verifier that cannot start (bad interpreter) is a rejection" '[ "$rc" = 1 ] && empty "$o"'
mkout; printf '#!/bin/sh\nenv | grep "^VEZHA_VERIFY_" | sort | tr "\\n" " " >&2; echo "ARGS=$#" >&2; exit 0\n' >"$tmp/env.sh"; chmod +x "$tmp/env.sh"; runv "$tmp/env.sh" --from "$rel" --out "$o" --lock "$good" --asset "$A1"
want "the verifier gets exactly two arguments and the four VEZHA_VERIFY_* variables (plus the command itself)" 'grep -q "ARGS=2" <<<"$out" && grep -q "VEZHA_VERIFY_ASSET=$A1" <<<"$out" && grep -q "VEZHA_VERIFY_KEY_ID=$kid" <<<"$out" && grep -q "VEZHA_VERIFY_SHA256=$s1" <<<"$out" && grep -q "VEZHA_VERIFY_TAG=$tag" <<<"$out"'
mkout; mkdir -p "$tmp/cwd" "$tmp/pathdir"; rm -f "$tmp/cwd/ran" "$tmp/pathdir/ran"
printf '#!/bin/sh\ntouch "%s/cwd/ran"\nexit 1\n' "$tmp" >"$tmp/cwd/verifier"; printf '#!/bin/sh\ntouch "%s/pathdir/ran"\nexit 0\n' "$tmp" >"$tmp/pathdir/verifier"; chmod +x "$tmp/cwd/verifier" "$tmp/pathdir/verifier"
rc=0; out=$(cd "$tmp/cwd" && PATH="$tmp/pathdir:$PATH" VEZHA_VERIFY_CMD=verifier bash "$F" --from "$rel" --out "$o" --lock "$good" 2>&1) || rc=$?
fixed "N3: a bare verifier name is resolved ONCE through PATH and exactly that file is run (the PATH verifier ran and accepted, the one in the current directory never ran, rc $rc)" "$([ "$rc" = 0 ] && [ -f "$tmp/pathdir/ran" ] && [ ! -f "$tmp/cwd/ran" ] && echo 0 || echo 1)"
mkout; rm -f "$tmp/cwd/ran"
rc=0; out=$(cd "$tmp/cwd" && VEZHA_VERIFY_CMD=verifier bash "$F" --from "$rel" --out "$o" --lock "$good" 2>&1) || rc=$?
fixed "N3: a bare verifier name that exists only in the current directory (not on PATH) is refused and never run (rc $rc)" "$([ "$rc" = 1 ] && [ ! -f "$tmp/cwd/ran" ] && empty "$o" && echo 0 || echo 1)"
mkout; rm -f "$tmp/cwd/ran"
rc=0; out=$(cd "$tmp/cwd" && PATH=".:$PATH" VEZHA_VERIFY_CMD=verifier bash "$F" --from "$rel" --out "$o" --lock "$good" 2>&1) || rc=$?
fixed "N3: a bare verifier name found through a '.' entry of PATH (the current directory) is refused and never run (rc $rc)" "$([ "$rc" = 1 ] && [ ! -f "$tmp/cwd/ran" ] && empty "$o" && echo 0 || echo 1)"
mkout; rm -f "$tmp/cwd/ran"
rc=0; out=$(cd "$tmp/cwd" && VEZHA_VERIFY_CMD=./verifier bash "$F" --from "$rel" --out "$o" --lock "$good" 2>&1) || rc=$?
fixed "N3: a relative path with a slash is made absolute and run as written (./verifier of the current directory runs and rejects here, rc $rc)" "$([ "$rc" = 1 ] && [ -f "$tmp/cwd/ran" ] && empty "$o" && echo 0 || echo 1)"
mkout; V="$tmp/tamper.sh" run --from "$rel" --out "$o" --lock "$good"
fixed "N4: a verifier that writes to its staged artefact is a failure and nothing lands in --out (the sha256 is checked again after it returns, rc $rc)" "$([ "$rc" = 1 ] && grep -q "modified the staged" <<<"$out" && empty "$o" && echo 0 || echo 1)"
mkv sidetamper.sh 'printf TAMPER >> "$2"; exit 0'
mkout; V="$tmp/sidetamper.sh" run --from "$rel" --out "$o" --lock "$good"
fixed "N4: a verifier that writes to the staged SIDECAR is a failure too (rc $rc)" "$([ "$rc" = 1 ] && grep -q "modified the staged" <<<"$out" && empty "$o" && echo 0 || echo 1)"
mkv deltamper.sh 'rm -f "$1"; exit 0'
mkout; V="$tmp/deltamper.sh" run --from "$rel" --out "$o" --lock "$good"
fixed "N4: a verifier that deletes the staged artefact is a failure (rc $rc)" "$([ "$rc" = 1 ] && empty "$o" && echo 0 || echo 1)"
mkout; if command -v timeout >/dev/null 2>&1; then
  tbin="$tmp/tbin"; mkdir -p "$tbin"
  printf '#!/bin/sh\necho "$1" >"%s/timeout.arg"\nshift\nexec "$@"\n' "$tmp" >"$tbin/timeout"; chmod +x "$tbin/timeout"
  rc=0; out=$(PATH="$tbin:$PATH" VEZHA_VERIFY_CMD="$tmp/accept.sh" bash "$F" --from "$rel" --out "$o" --lock "$good" 2>&1) || rc=$?
  want "the timeout wrapper is used with 120 seconds" '[ "$rc" = 0 ] && [ "$(cat "$tmp/timeout.arg" 2>/dev/null)" = 120 ]'
else echo "  SKIP  no timeout command"; fi
mkout; printf '#!/bin/sh\nexit 124\n' >"$tmp/t124.sh"; chmod +x "$tmp/t124.sh"; runv "$tmp/t124.sh" --from "$rel" --out "$o" --lock "$good"; want "a verifier status of 124 (what timeout returns) is a rejection" '[ "$rc" = 1 ] && empty "$o"'

printf '[3] --out and --from: what is written, what is cleaned\n'
mkout; mkdir -p "$o"; echo OLD >"$o/$A1"; V="$tmp/accept.sh" run --from "$rel" --out "$o" --lock "$good"; want "an existing plain file in --out is replaced by the verified one" '[ "$rc" = 0 ] && cmp -s "$o/$A1" "$rel/$A1"'
mkout; mkdir -p "$o"; echo OLD >"$o/$A1"; printf 'tamper' >>"$rel/$A2"; V="$tmp/accept.sh" run --from "$rel" --out "$o" --lock "$good"; printf 'windows agent bytes\n' >"$rel/$A2"
want "a failure on the SECOND asset leaves an old file in --out untouched and stages nothing (all or nothing)" '[ "$rc" = 1 ] && [ "$(cat "$o/$A1")" = OLD ] && [ -z "$(find "$o" -name ".fetch.*" | head -n 1)" ]'
mkout; mkdir -p "$o"; echo OLDSIG >"$o/$A1.sig"; run --from "$rel" --out "$o" --lock "$nosig"
want "signature_required=no: the new binary is staged, the warning is printed" '[ "$rc" = 0 ] && grep -q "NOT verified" <<<"$out"'
want "NOTE (documented behaviour, not cleaned): an old sidecar of an earlier release stays next to the new unsigned binary" '[ "$(cat "$o/$A1.sig")" = OLDSIG ]'
mkout; mkdir -p "$o"; V="$tmp/slow.sh"; ( VEZHA_VERIFY_CMD="$tmp/slow.sh" bash "$F" --from "$rel" --out "$o" --lock "$good" >/dev/null 2>&1 & p=$!; sleep 2; kill -TERM "$p" 2>/dev/null; wait "$p" 2>/dev/null; true ); V=""; sleep 1
want "SIGTERM during the verifier leaves no staging directory behind and nothing staged" '[ -z "$(find "$o" -mindepth 1 | head -n 1)" ]'
mkout; run --from "$rel" --out "$o" --lock "$nosig" --asset "$A1" --asset "$A2"; want "two different --asset options stage both" '[ "$rc" = 0 ] && [ -f "$o/$A1" ] && [ -f "$o/$A2" ]'
mkout; run --from "$rel" --out "$o" --lock "$nosig" --asset "$A1" --asset "$A1"
fixed "N5: the same --asset twice is refused (exit 1) before anything is staged, and --out is untouched (exit $rc)" "$([ "$rc" = 1 ] && grep -q "selected twice" <<<"$out" && empty "$o" && echo 0 || echo 1)"
mkout; sed "s#$A1.sig#$A2#" "$good" >"$tmp/l"; V="$tmp/accept.sh" run --from "$rel" --out "$o" --lock "$tmp/l"
fixed "N5: a lock whose sidecar name is another asset's name is refused up front (exit 1), --out untouched (exit $rc)" "$([ "$rc" = 1 ] && grep -q "already used" <<<"$out" && empty "$o" && echo 0 || echo 1)"
mkout; sed "s#$A1.sig#$A1#" "$good" >"$tmp/l"; V="$tmp/accept.sh" run --from "$rel" --out "$o" --lock "$tmp/l"
fixed "N5: a lock whose sidecar is the asset itself is refused up front (exit 1), --out untouched (exit $rc)" "$([ "$rc" = 1 ] && grep -q "already used" <<<"$out" && empty "$o" && echo 0 || echo 1)"
mkout; mkdir -p "$o"; echo OLD >"$o/$A1"; mkv linkafter.sh "if [ \"\$VEZHA_VERIFY_ASSET\" = \"$A2\" ]; then ln -s \"$tmp/target\" \"$o/$A2\"; fi; exit 0"; V="$tmp/linkafter.sh" run --from "$rel" --out "$o" --lock "$good"
if [ -L "$o/$A2" ]; then
  fixed "N5: a failure DURING the final moves (the destination of the second asset became a symlink while verifying) puts back what was moved: the old first file is restored, no new file or sidecar is left (rc $rc)" "$([ "$rc" = 1 ] && [ "$(cat "$o/$A1")" = OLD ] && [ ! -e "$o/$A1.sig" ] && [ -z "$(find "$o" -name '.fetch.*' | head -n 1)" ] && echo 0 || echo 1)"
else echo "  SKIP  symlinks cannot be created here (rollback case)"; fi
mkout; mkdir -p "$tmp/rel2"; cp "$rel/"* "$tmp/rel2/"; rm "$tmp/rel2/$A1"; mkdir "$tmp/rel2/$A1"; V="$tmp/accept.sh" run --from "$tmp/rel2" --out "$o" --lock "$good"; want "an asset that is a directory is 'missing' (exit 1, nothing staged)" '[ "$rc" = 1 ] && empty "$o"'
mkout; : >"$rel/$A1.sig"; V="$tmp/accept.sh" run --from "$rel" --out "$o" --lock "$good"; rc1=$rc; head -c 65537 /dev/zero >"$rel/$A1.sig"; V="$tmp/accept.sh" run --from "$rel" --out "$o" --lock "$good"; rc2=$rc; head -c 65536 /dev/zero >"$rel/$A1.sig"; mkout; V="$tmp/accept.sh" run --from "$rel" --out "$o" --lock "$good"; rc3=$rc; printf 'sig1' >"$rel/$A1.sig"
want "a sidecar of 0 bytes and of 65537 bytes is refused, 65536 bytes is the largest accepted" '[ "$rc1" = 1 ] && [ "$rc2" = 1 ] && [ "$rc3" = 0 ]'
mkout; run --from "$rel" --out "$rel" --lock "$nosig"; want "--from equal to --out is refused" '[ "$rc" = 1 ] && grep -q "same directory" <<<"$out"'
mkout; red "--from that does not exist is refused" "is not a directory" --from "$tmp/nonexistent" --out "$o" --lock "$nosig"
if ln -s "$tmp" "$tmp/lnk" 2>/dev/null; then
  mkout; ln -s "$tmp" "$o"; run --from "$rel" --out "$o" --lock "$nosig"; want "--out that is a symlink is refused" '[ "$rc" = 1 ] && grep -q "symlink" <<<"$out"'
  mkout; run --from "$rel" --out "$tmp/lnk/sub" --lock "$nosig"
  want "NOTE (accepted): a symlink in the PARENT of --out is followed (only the last component is checked)" '[ "$rc" = 0 ] && [ -f "$tmp/sub/$A1" ]'
  mkout; ln -s "$tmp" "$tmp/linkrel"; run --from "$tmp/linkrel" --out "$o" --lock "$nosig"; want "--from that is a symlink is refused" '[ "$rc" = 1 ]'
else echo "  SKIP  symlinks cannot be created here"; fi

printf '[4] the committed client.lock\n'
mkout; rc=0; out=$(bash "$F" --from "$rel" --out "$o" 2>&1) || rc=$?; want "the committed client.lock refuses to run (unarmed) with exit 1" '[ "$rc" = 1 ] && grep -q "not armed" <<<"$out"'
want "the committed client.lock says signature_required=yes (the safe default)" 'grep -qx "signature_required=yes" "$root/client.lock"'
want "the committed client.lock lists the four release asset names" '[ "$(grep -c "^asset vezha-agent-" "$root/client.lock")" = 4 ]'
want "no environment variable or option turns signature checking off: the only switch is the lock line (no mention of a skip flag in the script)" '! grep -qiE "skip.?sig|no.?verify|insecure|--unsigned|VEZHA_ALLOW" "$F"'

printf '\n%s ok, %s failed, %s open gaps (QA_STRICT=1 turns gaps into failures)\n' "$pass" "$fail" "$gaps"
[ "$fail" = 0 ]
