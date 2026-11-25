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
  if grep -qE '^[[:space:]]*(ENV|ARG)[[:space:]].*(CARGO_HTTP_SSL_VERSION=none|SSL_NO_VERIFY|NODE_TLS_REJECT_UNAUTHORIZED=0|sslVerify[ =]false)' "$p"; then bad "$f" "an ENV/ARG turns TLS verification off"; fi
  if grep -qE '(^|[[:space:]])(curl|wget|git|cargo)[^#]*(--insecure|--no-check-certificate|[[:space:]]-k[[:space:]]|sslVerify=false|GIT_SSL_NO_VERIFY)' "$p"; then bad "$f" "a command turns TLS verification off"; fi
done

for os in linux macos windows; do
  s="scripts/build-agent-$os.sh"
  if [ ! -f "$root/$s" ]; then bad "$s" "missing"; continue; fi
  grep -qF -- '--build-context "certs=$EXTRA_CA_DIR"' "$root/$s" || bad "$s" "does not pass --build-context certs=\$EXTRA_CA_DIR"
  grep -qF 'extra_ca[@]' "$root/$s" || bad "$s" "does not expand the optional extra_ca argument on the buildx command"
done

if [ "$fails" = 0 ]; then printf 'agent Dockerfile contract: ok (3 Dockerfiles, 3 build scripts)\n'; exit 0; fi
printf 'agent Dockerfile contract: %d failed check(s)\n' "$fails"
exit 1
