#!/bin/bash
# run-all.sh - Main test runner for curl-based API tests.
# Runs all test scripts in order and reports pass/fail counts.
set -e

BASE_URL="${BASE_URL:-http://localhost:5100}"
export BASE_URL

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Source helper functions
source "${SCRIPT_DIR}/helpers.sh"

echo "========================================"
echo "  Vezha Curl Tests"
echo "  Target: ${BASE_URL}"
echo "========================================"

# Run test scripts in order
source "${SCRIPT_DIR}/test-auth.sh"
source "${SCRIPT_DIR}/test-clusters.sh"
source "${SCRIPT_DIR}/test-servers.sh"
source "${SCRIPT_DIR}/test-alertrules.sh"
source "${SCRIPT_DIR}/test-incidents.sh"
source "${SCRIPT_DIR}/test-notifications.sh"
source "${SCRIPT_DIR}/test-audit.sh"
source "${SCRIPT_DIR}/test-platform-admin.sh"
source "${SCRIPT_DIR}/test-prometheus.sh"

# Print summary
print_summary

# Exit with non-zero if any test failed
if [ "${FAIL_COUNT}" -gt 0 ]; then
    exit 1
fi
