#!/bin/bash
# test-audit.sh - Tests for /api/audit endpoints.

echo ""
echo "=== Audit Endpoint Tests ==="

# -------------------------------------------------------
# Get audit by cluster
# -------------------------------------------------------
echo ""
echo "-- Get audit by cluster --"
GET_AUDIT_RESPONSE=$(curl -s -w "\n%{http_code}" -X GET "${BASE_URL}/api/audit/cluster/${CLUSTER_ID}" \
    -H "Authorization: Bearer ${TOKEN}")

GET_AUDIT_BODY=$(echo "${GET_AUDIT_RESPONSE}" | sed '$d')
GET_AUDIT_STATUS=$(echo "${GET_AUDIT_RESPONSE}" | tail -1)

assert_status "200" "${GET_AUDIT_STATUS}" "Get audit by cluster"
assert_json_field "${GET_AUDIT_BODY}" "total" "Get audit by cluster"

# -------------------------------------------------------
# Get audit with date filter
# -------------------------------------------------------
echo ""
echo "-- Get audit with date filter --"
GET_AUDIT_FILTER_RESPONSE=$(curl -s -w "\n%{http_code}" -X GET "${BASE_URL}/api/audit/cluster/${CLUSTER_ID}?from=2020-01-01T00:00:00Z" \
    -H "Authorization: Bearer ${TOKEN}")

GET_AUDIT_FILTER_STATUS=$(echo "${GET_AUDIT_FILTER_RESPONSE}" | tail -1)

assert_status "200" "${GET_AUDIT_FILTER_STATUS}" "Get audit with date filter"

# -------------------------------------------------------
# Verify audit response body structure
# -------------------------------------------------------
echo ""
echo "-- Verify audit response body structure --"
AUDIT_CHECK_RESPONSE=$(curl -s -w "\n%{http_code}" -X GET "${BASE_URL}/api/audit/cluster/${CLUSTER_ID}" \
    -H "Authorization: Bearer ${TOKEN}")

AUDIT_CHECK_BODY=$(echo "${AUDIT_CHECK_RESPONSE}" | sed '$d')

assert_json_field "${AUDIT_CHECK_BODY}" "total" "Audit response body"
assert_json_field "${AUDIT_CHECK_BODY}" "page" "Audit response body"
assert_json_field "${AUDIT_CHECK_BODY}" "pageSize" "Audit response body"

# Verify items field exists and is an array
AUDIT_ITEMS_TYPE=$(echo "${AUDIT_CHECK_BODY}" | jq '.items | type' 2>/dev/null)
if [ "${AUDIT_ITEMS_TYPE}" = '"array"' ]; then
    pass "Audit response body (items is JSON array)"
else
    fail "Audit response body (expected items to be JSON array, got '${AUDIT_ITEMS_TYPE}')"
fi

# -------------------------------------------------------
# Get audit with pagination parameters
# -------------------------------------------------------
echo ""
echo "-- Get audit with pagination --"
GET_AUDIT_PAGE_RESPONSE=$(curl -s -w "\n%{http_code}" -X GET "${BASE_URL}/api/audit/cluster/${CLUSTER_ID}?page=1&pageSize=10" \
    -H "Authorization: Bearer ${TOKEN}")

GET_AUDIT_PAGE_BODY=$(echo "${GET_AUDIT_PAGE_RESPONSE}" | sed '$d')
GET_AUDIT_PAGE_STATUS=$(echo "${GET_AUDIT_PAGE_RESPONSE}" | tail -1)

assert_status "200" "${GET_AUDIT_PAGE_STATUS}" "Get audit with pagination"

# Verify pageSize is respected
AUDIT_PAGE_SIZE=$(echo "${GET_AUDIT_PAGE_BODY}" | jq -r '.pageSize' 2>/dev/null)
if [ "${AUDIT_PAGE_SIZE}" = "10" ]; then
    pass "Get audit with pagination (pageSize is 10)"
else
    fail "Get audit with pagination (expected pageSize 10, got '${AUDIT_PAGE_SIZE}')"
fi

# -------------------------------------------------------
# Get audit with date range filter
# -------------------------------------------------------
echo ""
echo "-- Get audit with date range filter --"
GET_AUDIT_RANGE_RESPONSE=$(curl -s -w "\n%{http_code}" -X GET "${BASE_URL}/api/audit/cluster/${CLUSTER_ID}?from=2020-01-01T00:00:00Z&to=2030-12-31T23:59:59Z" \
    -H "Authorization: Bearer ${TOKEN}")

GET_AUDIT_RANGE_STATUS=$(echo "${GET_AUDIT_RANGE_RESPONSE}" | tail -1)

assert_status "200" "${GET_AUDIT_RANGE_STATUS}" "Get audit with date range filter"

# -------------------------------------------------------
# Unauthenticated access to audit (expect 401)
# -------------------------------------------------------
echo ""
echo "-- Unauthenticated access to audit --"
UNAUTH_AUDIT_RESPONSE=$(curl -s -w "\n%{http_code}" -X GET "${BASE_URL}/api/audit/cluster/${CLUSTER_ID}")

UNAUTH_AUDIT_STATUS=$(echo "${UNAUTH_AUDIT_RESPONSE}" | tail -1)

assert_status "401" "${UNAUTH_AUDIT_STATUS}" "Unauthenticated access to audit"
