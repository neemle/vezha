#!/usr/bin/env bash
# Mint ONE join code for the stack's cluster and print it (only the code, nothing else).
# A cluster holds one outstanding code: minting replaces the previous one, and a code lives 10 minutes.
# `mint-otp.sh --file <path>` writes it to the file instead (mode 0600), for windows-agent.ps1 (win-otp).
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
cid="$(cat "$E2E_STATE_DIR/cluster-id")"
body="$(bash "$E2E_DIR/api.sh" POST "/api/clusters/$cid/servers/generate-otp" '{}')"
otp="$(echo "$body" | sed -n 's/.*"otp":"\([^"]*\)".*/\1/p')"
[ -n "$otp" ] || die "no code in the answer: $(echo "$body" | tail -2)"
if [ "${1:-}" = "--file" ]; then ( umask 077; echo "$otp" > "${2:?path}" ); else echo "$otp"; fi
