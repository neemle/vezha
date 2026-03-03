#!/bin/bash
# helpers.sh - Shared test helper functions for curl-based API tests.

# Color codes for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Counters
PASS_COUNT=0
FAIL_COUNT=0

# pass(test_name)
# Records and prints a passing test.
pass() {
    local test_name="$1"
    PASS_COUNT=$((PASS_COUNT + 1))
    echo -e "  ${GREEN}PASS${NC}: ${test_name}"
}

# fail(test_name)
# Records and prints a failing test.
fail() {
    local test_name="$1"
    FAIL_COUNT=$((FAIL_COUNT + 1))
    echo -e "  ${RED}FAIL${NC}: ${test_name}"
}

# assert_status(expected, actual, test_name)
# Checks that the HTTP status code matches the expected value.
assert_status() {
    local expected="$1"
    local actual="$2"
    local test_name="$3"

    if [ "$actual" = "$expected" ]; then
        pass "${test_name} (status ${expected})"
    else
        fail "${test_name} (expected status ${expected}, got ${actual})"
    fi
}

# assert_json_field(json, field, test_name)
# Checks that a top-level field exists and is not null in the JSON response.
assert_json_field() {
    local json="$1"
    local field="$2"
    local test_name="$3"

    local value
    value=$(echo "${json}" | jq -r ".${field} // empty" 2>/dev/null)

    if [ -n "${value}" ]; then
        pass "${test_name} (field '${field}' present)"
    else
        fail "${test_name} (field '${field}' missing or null)"
    fi
}

# print_summary()
# Prints the total pass/fail counts.
print_summary() {
    echo ""
    echo "========================================"
    echo -e "  ${GREEN}Passed${NC}: ${PASS_COUNT}"
    echo -e "  ${RED}Failed${NC}: ${FAIL_COUNT}"
    echo "  Total:  $((PASS_COUNT + FAIL_COUNT))"
    echo "========================================"
}

# decode_base64url(input)
# Decodes a base64url string into plain text.
decode_base64url() {
    local input="$1"
    local padded
    local mod

    padded="$(printf '%s' "${input}" | tr '_-' '/+')"
    mod=$(( ${#padded} % 4 ))
    if [ "${mod}" -eq 2 ]; then
        padded="${padded}=="
    elif [ "${mod}" -eq 3 ]; then
        padded="${padded}="
    elif [ "${mod}" -eq 1 ]; then
        padded="${padded}==="
    fi

    printf '%s' "${padded}" | base64 -d 2>/dev/null \
        || printf '%s' "${padded}" | base64 --decode 2>/dev/null \
        || printf '%s' "${padded}" | base64 -D 2>/dev/null
}

# jwt_claim(token, claim_path)
# Extracts a claim from a JWT payload using jq path, e.g. "sub".
jwt_claim() {
    local token="$1"
    local claim_path="$2"
    local payload

    payload="$(printf '%s' "${token}" | cut -d'.' -f2)"
    if [ -z "${payload}" ]; then
        return 1
    fi

    decode_base64url "${payload}" | jq -r ".${claim_path} // empty" 2>/dev/null
}
