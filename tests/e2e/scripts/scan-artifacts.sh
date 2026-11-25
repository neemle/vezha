#!/bin/sh
# Post-run scan of the Playwright artifacts (test-results/, playwright-report/) for the run's
# secrets: the test users' passwords, the session cookies, the join OTPs and the Keycloak admin
# password. Fails (exit 1) when one is found. See scan-artifacts.mjs for what it looks into
# (raw files, zip archives such as traces, base64 blocks of the HTML report) and its options:
#   scripts/scan-artifacts.sh [--purge] [--cleanup] [dir ...]
# Run it from tests/e2e (or pass directories) after `playwright test`, whatever its exit code, and
# do not upload artifacts when it fails (--purge deletes the files that hold a secret).
set -eu
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
exec node "$here/scan-artifacts.mjs" "$@"
