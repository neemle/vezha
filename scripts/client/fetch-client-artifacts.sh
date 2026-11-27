#!/usr/bin/env bash
# Verifies and stages the agent binaries of a public release (VEZHA-59 M7). NOT WIRED into any workflow or
# Dockerfile yet (see "Arming the client fetch" in ci/README.md); today it is exercised only against local files.
#
#   fetch-client-artifacts.sh --from DIR --out DIR [--lock FILE] [--expect-tag TAG] [--asset NAME]...
#
#   --from DIR        a directory that holds the downloaded release assets (and their signature sidecars). The
#                     script makes no network call: the download is a separate, visible step, for example
#                       gh release download "$tag" --repo "$source_repo" --dir "$dl"
#                     (the repository and the tag are the ones pinned in client.lock; a download is untrusted
#                     until THIS script has verified it).
#   --out DIR         where the verified files are put (for example .docker-assembly/downloads, which
#                     Dockerfile.assemble copies to /app/downloads). Nothing is written there unless EVERY selected
#                     asset passed every check; a symlinked DIR, or a symlink at a destination, is refused.
#   --lock FILE       the pin file (default: client.lock of this repository), see its header: release_tag,
#                     source_repo, signature_required, key_id and one `asset NAME SHA256 SIDECAR` line per asset.
#   --expect-tag TAG  the release the caller believes it is installing; it must equal release_tag of the lock.
#   --asset NAME      only this asset (repeatable); a name that the lock does not list is refused. Default: all.
#
# FAILS CLOSED (exit 1, nothing written to --out) on: a missing or malformed lock; a lock that is not armed
# (release_tag or a sha256 still UNSET); a wrong --expect-tag; an unknown asset; an asset file that is missing, is a
# symlink or does not hash to the pinned sha256; an asset or sidecar name that is not a plain file name (path traversal:
# a slash, `..`, a leading dot or dash); a missing or oversized signature sidecar when a signature is required or a
# verifier is configured; a signature that the verifier rejects; signature_required=yes without a verifier; a
# VEZHA_VERIFY_CMD that is not an executable file; a symlinked --out or destination. Exit 2 = usage error.
#
# SIGNATURE VERIFIER CONTRACT (VEZHA_VERIFY_CMD; the signer tool of VEZHA-61 slice E plugs in here, no change of this script):
#   VEZHA_VERIFY_CMD is the path of ONE executable file (no arguments, never run through a shell). For every selected
#   asset, after its sha256 matched, it is called as
#       "$VEZHA_VERIFY_CMD" ARTEFACT SIDECAR
#   with ARTEFACT and SIDECAR the paths of the private staged copies (already hashed: the bytes cannot change any
#   more) and these environment variables:
#       VEZHA_VERIFY_ASSET   the asset name (scope os and arch derive from it)
#       VEZHA_VERIFY_TAG     the pinned release tag (scope version is the tag without the leading v)
#       VEZHA_VERIFY_SHA256  the pinned and verified sha256 of the artefact as served (the message of the signature)
#       VEZHA_VERIFY_KEY_ID  the pinned key id (kid) the signature must carry
#   Exit status 0 = the signature is valid for exactly that scope, any other status, a timeout (120 s when `timeout`
#   exists) or a failure to start = rejected. It must not modify its arguments, and it decides expiry itself.
# When a verifier is configured it is required for every selected asset (a sidecar is then mandatory). Without one
# and with signature_required=no the script verifies the sha256 only and says so on stderr; the sidecar is not staged.
#
# Needs bash >= 4, sha256sum or shasum, cp, mv, mktemp. Self-test: test-fetch-client-artifacts.sh.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail
export LC_ALL=C

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
from=""
out=""
lock="$root/client.lock"
expect_tag=""
declare -a want=()
SIG_MAX=65536

usage() { sed -n '2,/^# Needs bash/p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
fail() { echo "fetch FAIL: $*" >&2; exit 1; }
while [ $# -gt 0 ]; do
  case "$1" in
    --from) shift; [ $# -gt 0 ] || { echo "fetch: --from needs a directory" >&2; exit 2; }; from=$1 ;;
    --out) shift; [ $# -gt 0 ] || { echo "fetch: --out needs a directory" >&2; exit 2; }; out=$1 ;;
    --lock) shift; [ $# -gt 0 ] || { echo "fetch: --lock needs a file" >&2; exit 2; }; lock=$1 ;;
    --expect-tag) shift; [ $# -gt 0 ] || { echo "fetch: --expect-tag needs a tag" >&2; exit 2; }; expect_tag=$1 ;;
    --asset) shift; [ $# -gt 0 ] || { echo "fetch: --asset needs a name" >&2; exit 2; }; want+=("$1") ;;
    -h | --help) usage ;;
    *) echo "fetch: unknown argument: $1" >&2; usage ;;
  esac
  shift
done
[ -n "$from" ] && [ -n "$out" ] || usage

if command -v sha256sum >/dev/null 2>&1; then sha() { sha256sum "$1" | cut -c1-64; }; else sha() { shasum -a 256 "$1" | cut -c1-64; }; fi
plain_name() { [[ "$1" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ ]] && [[ "$1" != *..* ]]; }

# ---- the lock, strictly --------------------------------------------------------------------------------------
[ -f "$lock" ] && [ ! -L "$lock" ] || fail "the lock $lock is missing (or not a plain file)"
tag=""
source_repo=""
sigreq=""
key_id=""
declare -a names=()
declare -A pin=()
declare -A sidecar=()
n=0
while IFS= read -r line || [ -n "$line" ]; do
  n=$((n + 1))
  line=${line%$'\r'}
  case "$line" in
    '' | '#'*) continue ;;
    release_tag=*) [ -z "$tag" ] || fail "client.lock line $n: release_tag given twice"; tag=${line#release_tag=} ;;
    source_repo=*) [ -z "$source_repo" ] || fail "client.lock line $n: source_repo given twice"; source_repo=${line#source_repo=} ;;
    signature_required=*) [ -z "$sigreq" ] || fail "client.lock line $n: signature_required given twice"; sigreq=${line#signature_required=} ;;
    key_id=*) [ -z "$key_id" ] || fail "client.lock line $n: key_id given twice"; key_id=${line#key_id=} ;;
    'asset '*)
      read -r _ a h s extra <<<"$line"
      [ -z "${extra:-}" ] && [ -n "${s:-}" ] || fail "client.lock line $n: an asset line is 'asset NAME SHA256 SIDECAR' (SIDECAR may be -)"
      plain_name "$a" || fail "client.lock line $n: asset name '$a' is not a plain file name (path traversal?)"
      [ "$s" = - ] || plain_name "$s" || fail "client.lock line $n: sidecar name '$s' is not a plain file name (path traversal?)"
      [ -z "${pin[$a]+x}" ] || fail "client.lock line $n: asset $a listed twice"
      [[ "$h" == UNSET || "$h" =~ ^[0-9a-f]{64}$ ]] || fail "client.lock line $n: the sha256 of $a is neither UNSET nor 64 lower-case hex digits"
      names+=("$a")
      pin[$a]=$h
      sidecar[$a]=$s
      ;;
    *) fail "client.lock line $n: not a comment, key=value or asset line" ;;
  esac
done <"$lock"
[ "${#names[@]}" -gt 0 ] || fail "client.lock lists no asset"
case "$sigreq" in yes | no) ;; *) fail "client.lock: signature_required must be yes or no (got '${sigreq:-<missing>}')" ;; esac
[ "$tag" != UNSET ] && [ -n "$tag" ] || fail "client.lock is not armed: release_tag is UNSET (pin the release first)"
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "client.lock: release_tag '$tag' is not vMAJOR.MINOR.PATCH"
[[ "$source_repo" == UNSET || "$source_repo" =~ ^https://[A-Za-z0-9._/-]+$ ]] || fail "client.lock: source_repo must be UNSET or a plain https URL without credentials"
[[ "$key_id" == UNSET || "$key_id" =~ ^[A-Za-z0-9._-]{1,64}$ ]] || fail "client.lock: key_id '${key_id:-<missing>}' is malformed"
if [ -n "$expect_tag" ] && [ "$expect_tag" != "$tag" ]; then fail "wrong tag: the caller expects $expect_tag, client.lock pins $tag"; fi

# ---- what to fetch -------------------------------------------------------------------------------------------
declare -a sel=()
if [ "${#want[@]}" -eq 0 ]; then
  sel=("${names[@]}")
else
  for a in "${want[@]}"; do
    [ -n "${pin[$a]+x}" ] || fail "unknown asset '$a': client.lock does not list it"
    sel+=("$a")
  done
fi
for a in "${sel[@]}"; do
  [ "${pin[$a]}" != UNSET ] || fail "client.lock is not armed: the sha256 of $a is UNSET"
done

# ---- the verifier --------------------------------------------------------------------------------------------
verifier=${VEZHA_VERIFY_CMD:-}
if [ -n "$verifier" ]; then
  [ -f "$verifier" ] && [ -x "$verifier" ] || fail "VEZHA_VERIFY_CMD ('$verifier') is not an executable file: a configured verifier that cannot run is a failure, not a skip"
fi
if [ "$sigreq" = yes ] && [ -z "$verifier" ]; then
  fail "client.lock requires a signature (signature_required=yes) but no verifier is configured (VEZHA_VERIFY_CMD)"
fi
need_sig=0
if [ -n "$verifier" ] || [ "$sigreq" = yes ]; then
  need_sig=1
  [ "$key_id" != UNSET ] && [ -n "$key_id" ] || fail "client.lock: a signature check needs a key_id, and it is UNSET"
fi

# ---- the directories -----------------------------------------------------------------------------------------
[ -d "$from" ] && [ ! -L "$from" ] || fail "--from $from is not a directory (or is a symlink)"
if [ -L "$out" ]; then fail "--out $out is a symlink: refusing to write through it"; fi
if [ -e "$out" ] && [ ! -d "$out" ]; then fail "--out $out exists and is not a directory"; fi
mkdir -p "$out"
[ ! -L "$out" ] || fail "--out $out is a symlink"
[ "$(cd "$from" && pwd -P)" != "$(cd "$out" && pwd -P)" ] || fail "--from and --out are the same directory"
for a in "${sel[@]}"; do
  for d in "$a" "${sidecar[$a]}"; do
    [ "$d" = - ] && continue
    if [ -L "$out/$d" ]; then fail "$out/$d is a symlink: refusing to write through it"; fi
    if [ -e "$out/$d" ] && [ ! -f "$out/$d" ]; then fail "$out/$d exists and is not a plain file"; fi
  done
done

stage=$(mktemp -d "$out/.fetch.XXXXXX")
trap 'rm -rf "$stage"' EXIT

declare -a staged=()
declare -a sigstate=()
for a in "${sel[@]}"; do
  src="$from/$a"
  if [ -L "$src" ]; then fail "$a is a symlink in $from: refusing to follow it"; fi
  [ -f "$src" ] || fail "asset $a is missing in $from"
  cp -- "$src" "$stage/$a"
  got=$(sha "$stage/$a")
  [ "$got" = "${pin[$a]}" ] || fail "sha256 mismatch for $a: pinned ${pin[$a]}, got $got"
  staged+=("$a")
  state="sha256-only"
  if [ "$need_sig" = 1 ]; then
    s=${sidecar[$a]}
    [ "$s" != - ] || fail "client.lock names no signature sidecar for $a but a signature is required"
    ssrc="$from/$s"
    if [ -L "$ssrc" ]; then fail "signature sidecar $s is a symlink in $from: refusing to follow it"; fi
    [ -f "$ssrc" ] || fail "signature sidecar $s of $a is missing in $from (a signature is required)"
    size=$(wc -c <"$ssrc")
    [ "$size" -gt 0 ] && [ "$size" -le "$SIG_MAX" ] || fail "signature sidecar $s has $size bytes (must be 1..$SIG_MAX)"
    cp -- "$ssrc" "$stage/$s"
    staged+=("$s")
    runner=()
    if command -v timeout >/dev/null 2>&1; then runner=(timeout 120); fi
    vrc=0
    VEZHA_VERIFY_ASSET=$a VEZHA_VERIFY_TAG=$tag VEZHA_VERIFY_SHA256=${pin[$a]} VEZHA_VERIFY_KEY_ID=$key_id \
      "${runner[@]}" "$verifier" "$stage/$a" "$stage/$s" >&2 || vrc=$?
    [ "$vrc" = 0 ] || fail "the signature of $a was rejected by the verifier (exit $vrc)"
    state="signature-verified"
  fi
  sigstate+=("$a $got $state")
done

# every selected asset passed: only now is --out written
for f in "${staged[@]}"; do
  if [ -L "$out/$f" ]; then fail "$out/$f became a symlink while verifying: refusing to write through it"; fi
  mv -f -- "$stage/$f" "$out/$f"
done
trap - EXIT
rm -rf "$stage"
for e in "${sigstate[@]}"; do
  read -r a h st <<<"$e"
  echo "fetch ok: $a sha256=$h $st (release $tag)"
done
if [ "$need_sig" = 0 ]; then
  echo "fetch WARNING: signatures were NOT verified (signature_required=no and no VEZHA_VERIFY_CMD): the files are checked against the pinned sha256 only" >&2
fi
