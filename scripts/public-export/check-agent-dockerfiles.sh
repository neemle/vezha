#!/usr/bin/env bash
# Contract of the three agent Dockerfiles that ship in the public export (VEZHA-58, wave B1).
#
#   check-agent-dockerfiles.sh [ROOT]     ROOT = a repository or export tree (default: this repository)
#
# The Dockerfiles docker/Dockerfile.agent-{linux,macos,windows} must carry no internal CA specifics (the
# scan rule I04 hunts the names) AND must keep the safe defaults the scan cannot see:
#   1. `FROM scratch AS certs` and `COPY --from=certs /`: the extra CA bundle is an OPTIONAL named build
#      context (`--build-context certs=<dir>`); without it the stage is empty and nothing is added.
#   2. `ARG CARGO_HTTP_CHECK_REVOKE=true` with its default, and the only other mention of the variable is
#      `ENV CARGO_HTTP_CHECK_REVOKE=${CARGO_HTTP_CHECK_REVOKE}`: revocation checking is ON unless a build
#      argument says otherwise.
#   3. no switch that turns TLS verification off (curl -k / --insecure, wget --no-check-certificate,
#      GIT_SSL_NO_VERIFY, NODE_TLS_REJECT_UNAUTHORIZED=0, http.sslVerify false, CARGO_HTTP_* verify off).
#   4. the three build scripts pass the context only from the optional EXTRA_CA_DIR variable.
# Prints one line per failed check ("FAIL  file  what"); exit 0 = contract holds, 1 = it does not, 2 = usage.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=${1:-$(cd "$here/../.." && pwd)}
[ -d "$root" ] || { echo "check-agent-dockerfiles.sh: not a directory: $root" >&2; exit 2; }

fails=0
bad() { fails=$((fails + 1)); printf 'FAIL  %s  %s\n' "$1" "$2"; }

# tls_off NAME PATH : flags any LOGICAL line (backslash continuations joined, whole-line comments dropped; QA
# hardening, VEZHA-58 B1) that switches TLS verification or revocation checking off, wherever it sits: ENV, ARG,
# RUN, `export`, a continuation line, a shell -c string. Words, not positions: no "ENV at the line start" and no
# "curl before the flag" requirement (those let `curl -sSLk`, `export GIT_SSL_NO_VERIFY=1`, multi-variable ENV
# continuations and `sh -c "curl -k ..."` through).
tls_off() {
  local f=$1 p=$2 lines
  lines=$(awk '{ if (sub(/\\[ \t]*$/, "")) { buf = buf $0 " "; next } print buf $0; buf = "" } END { if (buf != "") print buf }' "$p" | grep -vE '^[[:space:]]*#' || true)
  # long switches and variables that mean "do not verify"
  if printf '%s\n' "$lines" | grep -qiE -e '--insecure|--no-check-certificate|--no-verify-ssl|SSL_NO_(VERIFY|REVOKE)|NODE_TLS_REJECT_UNAUTHORIZED[[:space:]=]+["'"'"']?0|PYTHONHTTPSVERIFY[[:space:]=]+["'"'"']?0|CARGO_HTTP_SSL_VERSION[[:space:]=]+["'"'"']?none|ssl-?verify[[:space:]=]+["'"'"']?(false|0|no|off)|check-revoke[[:space:]=]+["'"'"']?(false|0|no|off)|check-certificate[[:space:]]*=[[:space:]]*off|echo[[:space:]]+["'"'"']?insecure'; then bad "$f" "a line turns TLS verification or the revocation check off"; fi
  # a trust-store variable pointed at nothing (/dev/null) or emptied
  if printf '%s\n' "$lines" | grep -qE '(SSL_CERT_FILE|SSL_CERT_DIR|CURL_CA_BUNDLE|REQUESTS_CA_BUNDLE|CARGO_HTTP_CAINFO|GIT_SSL_CAINFO)[[:space:]=]+["'"'"']?(/dev/null|["'"'"']?([[:space:]]|$))'; then bad "$f" "a line empties or nulls the trust store (SSL_CERT_FILE, CURL_CA_BUNDLE, CARGO_HTTP_CAINFO, ...)"; fi
  # curl's short -k, alone or inside a flag cluster (-sSLk), on a line that runs curl
  if printf '%s\n' "$lines" | grep -E '(^|[^[:alnum:]_./-])curl([^[:alnum:]_-]|$)' | grep -qE '[[:space:]]-[A-Za-z]*k[A-Za-z]*([[:space:]"'"'"';&|)]|$)'; then bad "$f" "curl -k (flag cluster included) turns TLS verification off"; fi
}

# ca_step NAME PATH OS : shape of the optional CA install RUN (VEZHA-58 integration, B1 QA notes 1 and 2).
# Every logical RUN that loops over /tmp/certs/*.crt must
#   a. start with `set -e...` (or `set -eu`): without it the RUN's exit status is that of its LAST command
#      (`...; done; rm -r /tmp/certs` and `...; fi; rm -r /tmp/certs` mask a failed cat, cp or
#      update-ca-certificates, and the build goes on without the CA the owner asked for);
#   b. not discard a failure (no `|| true` and no `|| :` anywhere in the step);
#   c. end the chain with the removal of /tmp/certs, as the LAST command (so the layer carries no CA files);
#   d. write a newline after every file it appends or installs (`echo >> TARGET` after the cat on Alpine, after
#      the cp on Debian): a .crt without a trailing newline would otherwise fuse its last line with the
#      BEGIN line of the next certificate in the bundle.
# One step per Dockerfile, two in the macOS file (the osxcross stage and the build stage).
ca_step() {
  local f=$1 p=$2 os=$3 want=1 steps n i step
  [ "$os" = macos ] && want=2
  steps=$(awk '{ if (sub(/\\[ \t]*$/, "")) { buf = buf $0 " "; next } print buf $0; buf = "" } END { if (buf != "") print buf }' "$p" | grep -E '^RUN .*/tmp/certs/\*\.crt' || true)
  n=$(printf '%s' "$steps" | grep -c . || true)
  [ "$n" = "$want" ] || bad "$f" "$n CA install step(s) over /tmp/certs/*.crt, want $want"
  i=0
  while IFS= read -r step; do
    [ -n "$step" ] || continue
    i=$((i + 1))
    printf '%s\n' "$step" | grep -qE '^RUN +set +-[a-z]*e[a-z]* *;' || bad "$f" "CA install step $i does not start with 'set -e' (a failed cat, cp or update-ca-certificates would be masked by the exit status of the final rm)"
    if printf '%s\n' "$step" | grep -qE '\|\| *(true|:)([^A-Za-z0-9]|$)'; then bad "$f" "CA install step $i discards a failure with '|| true' or '|| :'"; fi
    printf '%s\n' "$step" | grep -qE '; *rm +-r +/tmp/certs *$' || bad "$f" "CA install step $i does not end with 'rm -r /tmp/certs' as its last command"
    if [ "$os" = linux ]; then
      printf '%s\n' "$step" | grep -qE 'cat +"\$f" +>> +/etc/ssl/certs/ca-certificates\.crt *; *echo +>> +/etc/ssl/certs/ca-certificates\.crt *;' || bad "$f" "CA install step $i does not write a newline after each appended file (a .crt without a trailing newline fuses with the next certificate)"
    else
      printf '%s\n' "$step" | grep -qE 'cp +"\$f" +"([^"]*)extra-\$n\.crt" *; *echo +>> +"\1extra-\$n\.crt" *;' || bad "$f" "CA install step $i does not write a newline after each installed file (a .crt without a trailing newline fuses with the next certificate)"
    fi
  done <<EOF
$steps
EOF
}

for os in linux macos windows; do
  f="docker/Dockerfile.agent-$os"
  p="$root/$f"
  if [ ! -f "$p" ]; then bad "$f" "missing"; continue; fi
  grep -qxF 'FROM scratch AS certs' "$p" || bad "$f" "no 'FROM scratch AS certs' stage (the extra CA bundle must be optional and empty by default)"
  grep -qE '^COPY --from=certs / ' "$p" || bad "$f" "no 'COPY --from=certs /' (the optional CA context is not used)"
  [ "$(grep -cxF 'ARG CARGO_HTTP_CHECK_REVOKE=true' "$p")" = 1 ] || bad "$f" "'ARG CARGO_HTTP_CHECK_REVOKE=true' is missing or not exactly once (the default must be the safe one)"
  # every other mention of the variable must be the pass-through ENV
  stray=$(grep -n 'CARGO_HTTP_CHECK_REVOKE' "$p" | grep -vE '^[0-9]+:(ARG CARGO_HTTP_CHECK_REVOKE=true|ENV CARGO_HTTP_CHECK_REVOKE=\$\{CARGO_HTTP_CHECK_REVOKE\}|#.*)$' | cut -d: -f1 | tr '\n' ' ' || true)
  [ -z "$stray" ] || bad "$f" "CARGO_HTTP_CHECK_REVOKE is set in a way other than the safe ARG default and its pass-through (line $stray)"
  tls_off "$f" "$p"
  ca_step "$f" "$p" "$os"
done

for os in linux macos windows; do
  s="scripts/build-agent-$os.sh"
  if [ ! -f "$root/$s" ]; then bad "$s" "missing"; continue; fi
  grep -qF -- '--build-context "certs=$EXTRA_CA_DIR"' "$root/$s" || bad "$s" "does not pass --build-context certs=\$EXTRA_CA_DIR"
  grep -qF 'extra_ca[@]' "$root/$s" || bad "$s" "does not expand the optional extra_ca argument on the buildx command"
  tls_off "$s" "$root/$s"
done

if [ "$fails" = 0 ]; then printf 'agent Dockerfile contract: ok (3 Dockerfiles, 3 build scripts)\n'; exit 0; fi
printf 'agent Dockerfile contract: %d failed check(s)\n' "$fails"
exit 1
