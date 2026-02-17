#!/bin/bash
# test-servers.sh - Tests for /api/servers endpoints.

echo ""
echo "=== Server Endpoint Tests ==="

# -------------------------------------------------------
# List servers by cluster
# -------------------------------------------------------
echo ""
echo "-- List servers by cluster --"
LIST_SERVERS_RESPONSE=$(curl -s -w "\n%{http_code}" -X GET "${BASE_URL}/api/servers/cluster/${CLUSTER_ID}" \
    -H "Authorization: Bearer ${TOKEN}")

LIST_SERVERS_BODY=$(echo "${LIST_SERVERS_RESPONSE}" | sed '$d')
LIST_SERVERS_STATUS=$(echo "${LIST_SERVERS_RESPONSE}" | tail -1)

assert_status "200" "${LIST_SERVERS_STATUS}" "List servers by cluster"

# -------------------------------------------------------
# Get non-existent server
# -------------------------------------------------------
echo ""
echo "-- Get non-existent server --"
FAKE_SERVER_ID="00000000-0000-0000-0000-000000000000"
GET_SERVER_RESPONSE=$(curl -s -w "\n%{http_code}" -X GET "${BASE_URL}/api/servers/${FAKE_SERVER_ID}" \
    -H "Authorization: Bearer ${TOKEN}")

GET_SERVER_STATUS=$(echo "${GET_SERVER_RESPONSE}" | tail -1)

assert_status "404" "${GET_SERVER_STATUS}" "Get non-existent server"

# -------------------------------------------------------
# Generate reconnect OTP for non-existent server
# -------------------------------------------------------
echo ""
echo "-- Generate reconnect OTP for non-existent server --"
RECONNECT_OTP_RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "${BASE_URL}/api/servers/${FAKE_SERVER_ID}/reconnect-otp" \
    -H "Authorization: Bearer ${TOKEN}")

RECONNECT_OTP_STATUS=$(echo "${RECONNECT_OTP_RESPONSE}" | tail -1)

assert_status "404" "${RECONNECT_OTP_STATUS}" "Generate reconnect OTP for non-existent server"

# -------------------------------------------------------
# Verify list servers response is an array
# -------------------------------------------------------
echo ""
echo "-- Verify list servers response body --"
LIST_SERVERS_CHECK_RESPONSE=$(curl -s -w "\n%{http_code}" -X GET "${BASE_URL}/api/servers/cluster/${CLUSTER_ID}" \
    -H "Authorization: Bearer ${TOKEN}")

LIST_SERVERS_CHECK_BODY=$(echo "${LIST_SERVERS_CHECK_RESPONSE}" | sed '$d')

# Verify it is a JSON array (even if empty)
LIST_SERVERS_IS_ARRAY=$(echo "${LIST_SERVERS_CHECK_BODY}" | jq 'type' 2>/dev/null)
if [ "${LIST_SERVERS_IS_ARRAY}" = '"array"' ]; then
    pass "List servers response body (is JSON array)"
else
    fail "List servers response body (expected JSON array, got '${LIST_SERVERS_IS_ARRAY}')"
fi

# -------------------------------------------------------
# Verify generate OTP response body fields
# -------------------------------------------------------
echo ""
echo "-- Verify generate OTP response body fields --"
OTP_CHECK_RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "${BASE_URL}/api/servers/${CLUSTER_ID}/generate-otp" \
    -H "Authorization: Bearer ${TOKEN}")

OTP_CHECK_BODY=$(echo "${OTP_CHECK_RESPONSE}" | sed '$d')
OTP_CHECK_STATUS=$(echo "${OTP_CHECK_RESPONSE}" | tail -1)

assert_status "200" "${OTP_CHECK_STATUS}" "Generate OTP for body check"
assert_json_field "${OTP_CHECK_BODY}" "otp" "Generate OTP response body"
assert_json_field "${OTP_CHECK_BODY}" "expiresAt" "Generate OTP response body"

# Verify OTP is a 6-digit number
OTP_VALUE=$(echo "${OTP_CHECK_BODY}" | jq -r '.otp' 2>/dev/null)
if echo "${OTP_VALUE}" | grep -qE '^[0-9]{6}$'; then
    pass "Generate OTP (OTP is 6 digits: ${OTP_VALUE})"
else
    fail "Generate OTP (expected 6-digit OTP, got '${OTP_VALUE}')"
fi

# -------------------------------------------------------
# Generate OTP for non-existent cluster (expect 404)
# -------------------------------------------------------
echo ""
echo "-- Generate OTP for non-existent cluster --"
FAKE_CLUSTER_FOR_OTP="00000000-0000-0000-0000-000000000000"
OTP_BAD_CLUSTER_RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "${BASE_URL}/api/servers/${FAKE_CLUSTER_FOR_OTP}/generate-otp" \
    -H "Authorization: Bearer ${TOKEN}")

OTP_BAD_CLUSTER_STATUS=$(echo "${OTP_BAD_CLUSTER_RESPONSE}" | tail -1)

assert_status "404" "${OTP_BAD_CLUSTER_STATUS}" "Generate OTP for non-existent cluster"

# -------------------------------------------------------
# Unauthenticated access to servers (expect 401)
# -------------------------------------------------------
echo ""
echo "-- Unauthenticated access to servers --"
UNAUTH_SERVERS_RESPONSE=$(curl -s -w "\n%{http_code}" -X GET "${BASE_URL}/api/servers/cluster/${CLUSTER_ID}")

UNAUTH_SERVERS_STATUS=$(echo "${UNAUTH_SERVERS_RESPONSE}" | tail -1)

assert_status "401" "${UNAUTH_SERVERS_STATUS}" "Unauthenticated access to servers list"

echo ""
echo "-- Unauthenticated access to server by ID --"
UNAUTH_SERVER_BY_ID_RESPONSE=$(curl -s -w "\n%{http_code}" -X GET "${BASE_URL}/api/servers/${FAKE_SERVER_ID}")

UNAUTH_SERVER_BY_ID_STATUS=$(echo "${UNAUTH_SERVER_BY_ID_RESPONSE}" | tail -1)

assert_status "401" "${UNAUTH_SERVER_BY_ID_STATUS}" "Unauthenticated access to server by ID"

echo ""
echo "-- Unauthenticated generate OTP --"
UNAUTH_OTP_RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "${BASE_URL}/api/servers/${CLUSTER_ID}/generate-otp")

UNAUTH_OTP_STATUS=$(echo "${UNAUTH_OTP_RESPONSE}" | tail -1)

assert_status "401" "${UNAUTH_OTP_STATUS}" "Unauthenticated generate OTP"

echo ""
echo "-- Unauthenticated reconnect OTP --"
UNAUTH_RECONNECT_RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "${BASE_URL}/api/servers/${FAKE_SERVER_ID}/reconnect-otp")

UNAUTH_RECONNECT_STATUS=$(echo "${UNAUTH_RECONNECT_RESPONSE}" | tail -1)

assert_status "401" "${UNAUTH_RECONNECT_STATUS}" "Unauthenticated reconnect OTP"
