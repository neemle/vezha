#!/usr/bin/env bash
# Wait until HOST:PORT accepts TCP connections (VEZHA-50).
#
#   wait-for-tcp.sh HOST PORT [TIMEOUT_SECONDS] [--postgres]
#
# The disposable Postgres image (neemle/pg.lite) has no shell and no pg_isready, so
# readiness is checked from the outside, with bash's /dev/tcp only (no nc, no psql).
# With --postgres the script also performs the protocol handshake: it sends a
# StartupMessage for user `postgres` and requires AuthenticationOk, because the port can
# be open while the server still answers "starting up".
#
# Never hangs: every connect and every read is bounded (timeout 2), the loop is bounded
# by TIMEOUT_SECONDS (default 60). Exit 0 = ready, 1 = timed out, 2 = usage.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

host=${1:-}
port=${2:-}
timeout_s=${3:-60}
mode=${4:-}
if [ -z "$host" ] || [ -z "$port" ]; then
  echo "usage: $0 HOST PORT [TIMEOUT_SECONDS] [--postgres]" >&2
  exit 2
fi
case "$timeout_s" in '' | *[!0-9]*) echo "TIMEOUT_SECONDS must be a whole number, got '$timeout_s'" >&2; exit 2 ;; esac
if [ -n "$mode" ] && [ "$mode" != "--postgres" ]; then
  echo "unknown option '$mode'" >&2
  exit 2
fi

tcp_open() {
  # shellcheck disable=SC2016 # $1/$2 are meant to expand in the child bash, not here
  timeout 2 bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "$host" "$port" 2>/dev/null
}

# StartupMessage (length 41 = 4 + 4 + "user\0postgres\0database\0postgres\0\0"); the reply must
# be 'R' + length 8 + code 0 (AuthenticationOk) = 52 00000008 00000000.
pg_ready() {
  local reply
  # shellcheck disable=SC2016 # $1/$2 are meant to expand in the child bash, not here
  reply=$(
    timeout 4 bash -c '
      exec 3<>"/dev/tcp/$1/$2" || exit 1
      printf "\x00\x00\x00\x29\x00\x03\x00\x00user\x00postgres\x00database\x00postgres\x00\x00" >&3
      timeout 2 head -c 9 <&3 | od -An -v -tx1 | tr -d " \n"
      printf "\x58\x00\x00\x00\x04" >&3
    ' _ "$host" "$port" 2>/dev/null
  ) || return 1
  [ "$reply" = '520000000800000000' ]
}

start=$SECONDS
attempt=0
while :; do
  attempt=$((attempt + 1))
  if tcp_open && { [ -z "$mode" ] || pg_ready; }; then
    echo "wait-for-tcp: ${host}:${port} is ready after $((SECONDS - start)) s (attempt ${attempt}${mode:+, postgres handshake ok})."
    exit 0
  fi
  if [ $((SECONDS - start)) -ge "$timeout_s" ]; then
    echo "wait-for-tcp: TIMEOUT: ${host}:${port} not ready after ${timeout_s} s (${attempt} attempts)." >&2
    exit 1
  fi
  sleep 1
done
