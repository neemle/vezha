#!/usr/bin/env bash
# `docker compose` of the e2e project with the generated env files:  ci/e2e-local/stack.sh ps | logs -f business-api | ...
# Add `--profile agents` before the command to address the agent hosts. (Never `up` an enrolled agent: see up.sh.)
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
c "$@"
