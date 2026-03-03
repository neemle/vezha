#!/bin/sh
# run-all.sh - Main test runner for curl-based API tests.
# Runs all test scripts in order and reports pass/fail counts.
set -e

BASE_URL="${BASE_URL:-http://localhost:5100}"
export BASE_URL

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

# Source helper functions
. "${SCRIPT_DIR}/helpers.sh"

echo "========================================"
echo "  Vezha Curl Tests"
echo "  Target: ${BASE_URL}"
echo "========================================"

# Run test scripts in order
. "${SCRIPT_DIR}/test-auth.sh"
. "${SCRIPT_DIR}/test-clusters.sh"
. "${SCRIPT_DIR}/test-servers.sh"
. "${SCRIPT_DIR}/test-alertrules.sh"
. "${SCRIPT_DIR}/test-incidents.sh"
. "${SCRIPT_DIR}/test-notifications.sh"
. "${SCRIPT_DIR}/test-audit.sh"
. "${SCRIPT_DIR}/test-platform-admin.sh"
. "${SCRIPT_DIR}/test-prometheus.sh"

# Print summary
print_summary

# Exit with non-zero if any test failed
if [ "${FAIL_COUNT}" -gt 0 ]; then
    exit 1
fi
