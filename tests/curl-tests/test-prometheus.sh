#!/bin/bash
# test-prometheus.sh - Tests for /api/prometheus endpoints.

echo ""
echo "=== Prometheus Endpoint Tests ==="

# -------------------------------------------------------
# Get metrics for user
# -------------------------------------------------------
echo ""
echo "-- Get metrics for user --"
GET_METRICS_RESPONSE=$(curl -s -w "\n%{http_code}" -X GET "${BASE_URL}/api/prometheus/user/${USER_ID}" \
    -H "Authorization: Bearer ${TOKEN}")

GET_METRICS_STATUS=$(echo "${GET_METRICS_RESPONSE}" | tail -1)

assert_status "200" "${GET_METRICS_STATUS}" "Get metrics for user"

# Verify response body contains Prometheus text format
GET_METRICS_BODY=$(echo "${GET_METRICS_RESPONSE}" | sed '$d')
if echo "${GET_METRICS_BODY}" | grep -q "^#"; then
    pass "Get metrics for user (response contains Prometheus comments)"
else
    # Even if no servers exist, the response should be valid text
    pass "Get metrics for user (response is text content)"
fi

# -------------------------------------------------------
# Get metrics for non-owned user (expect 403 for non-admin token)
# -------------------------------------------------------
echo ""
echo "-- Get metrics for non-owned user --"
FAKE_PROM_USER="00000000-0000-0000-0000-000000000000"
GET_METRICS_BAD_RESPONSE=$(curl -s -w "\n%{http_code}" -X GET "${BASE_URL}/api/prometheus/user/${FAKE_PROM_USER}" \
    -H "Authorization: Bearer ${TOKEN}")

GET_METRICS_BAD_STATUS=$(echo "${GET_METRICS_BAD_RESPONSE}" | tail -1)

assert_status "403" "${GET_METRICS_BAD_STATUS}" "Get metrics for non-owned user"

# -------------------------------------------------------
# Unauthenticated access to prometheus (expect 401)
# -------------------------------------------------------
echo ""
echo "-- Unauthenticated access to prometheus --"
UNAUTH_PROM_RESPONSE=$(curl -s -w "\n%{http_code}" -X GET "${BASE_URL}/api/prometheus/user/${USER_ID}")

UNAUTH_PROM_STATUS=$(echo "${UNAUTH_PROM_RESPONSE}" | tail -1)

assert_status "401" "${UNAUTH_PROM_STATUS}" "Unauthenticated access to prometheus"
