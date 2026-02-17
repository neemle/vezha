#!/bin/bash
# test-platform-admin.sh - Tests for /api/platform-admin endpoints.

echo ""
echo "=== Platform Admin Endpoint Tests ==="

# -------------------------------------------------------
# Get all geo blocks
# -------------------------------------------------------
echo ""
echo "-- Get all geo blocks --"
GET_GEO_RESPONSE=$(curl -s -w "\n%{http_code}" -X GET "${BASE_URL}/api/platform-admin/geo-blocks/${USER_ID}" \
    -H "Authorization: Bearer ${TOKEN}")

GET_GEO_STATUS=$(echo "${GET_GEO_RESPONSE}" | tail -1)

assert_status "200" "${GET_GEO_STATUS}" "Get all geo blocks"

# -------------------------------------------------------
# Create geo block
# -------------------------------------------------------
echo ""
echo "-- Create geo block --"
CREATE_GEO_RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "${BASE_URL}/api/platform-admin/geo-blocks" \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer ${TOKEN}" \
    -d "{\"userId\":\"${USER_ID}\",\"level\":\"Country\",\"code\":\"XX\"}")

CREATE_GEO_BODY=$(echo "${CREATE_GEO_RESPONSE}" | sed '$d')
CREATE_GEO_STATUS=$(echo "${CREATE_GEO_RESPONSE}" | tail -1)

# Accept either 201 or 200 as valid
if [ "${CREATE_GEO_STATUS}" = "201" ] || [ "${CREATE_GEO_STATUS}" = "200" ]; then
    pass "Create geo block (status ${CREATE_GEO_STATUS})"
else
    fail "Create geo block (expected status 201 or 200, got ${CREATE_GEO_STATUS})"
fi

# -------------------------------------------------------
# Update user license
# -------------------------------------------------------
echo ""
echo "-- Update user license --"
UPDATE_LICENSE_RESPONSE=$(curl -s -w "\n%{http_code}" -X PUT "${BASE_URL}/api/platform-admin/users/${USER_ID}/license" \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer ${TOKEN}" \
    -d '{"licenseLevel":"Total","licenseExpiresAt":"2027-01-01T00:00:00Z"}')

UPDATE_LICENSE_STATUS=$(echo "${UPDATE_LICENSE_RESPONSE}" | tail -1)

assert_status "200" "${UPDATE_LICENSE_STATUS}" "Update user license"

# -------------------------------------------------------
# Toggle platform pause
# -------------------------------------------------------
echo ""
echo "-- Toggle platform pause --"
PAUSE_RESPONSE=$(curl -s -w "\n%{http_code}" -X PUT "${BASE_URL}/api/platform-admin/users/${USER_ID}/pause" \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer ${TOKEN}" \
    -d '{"paused":true}')

PAUSE_STATUS=$(echo "${PAUSE_RESPONSE}" | tail -1)

assert_status "200" "${PAUSE_STATUS}" "Toggle platform pause"

# -------------------------------------------------------
# Verify pause response body
# -------------------------------------------------------
echo ""
echo "-- Verify pause response body --"
PAUSE_BODY=$(echo "${PAUSE_RESPONSE}" | sed '$d')

assert_json_field "${PAUSE_BODY}" "id" "Pause response body"
assert_json_field "${PAUSE_BODY}" "name" "Pause response body"

PAUSED_VALUE=$(echo "${PAUSE_BODY}" | jq -r '.platformPaused' 2>/dev/null)
if [ "${PAUSED_VALUE}" = "true" ]; then
    pass "Pause response body (platformPaused is true)"
else
    fail "Pause response body (expected platformPaused true, got '${PAUSED_VALUE}')"
fi

# -------------------------------------------------------
# Unpause the user
# -------------------------------------------------------
echo ""
echo "-- Unpause user --"
UNPAUSE_RESPONSE=$(curl -s -w "\n%{http_code}" -X PUT "${BASE_URL}/api/platform-admin/users/${USER_ID}/pause" \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer ${TOKEN}" \
    -d '{"paused":false}')

UNPAUSE_BODY=$(echo "${UNPAUSE_RESPONSE}" | sed '$d')
UNPAUSE_STATUS=$(echo "${UNPAUSE_RESPONSE}" | tail -1)

assert_status "200" "${UNPAUSE_STATUS}" "Unpause user"

UNPAUSED_VALUE=$(echo "${UNPAUSE_BODY}" | jq -r '.platformPaused' 2>/dev/null)
if [ "${UNPAUSED_VALUE}" = "false" ]; then
    pass "Unpause response body (platformPaused is false)"
else
    fail "Unpause response body (expected platformPaused false, got '${UNPAUSED_VALUE}')"
fi

# -------------------------------------------------------
# Update IP mismatch policy
# -------------------------------------------------------
echo ""
echo "-- Update IP mismatch policy --"
IP_POLICY_RESPONSE=$(curl -s -w "\n%{http_code}" -X PUT "${BASE_URL}/api/platform-admin/users/${USER_ID}/ip-policy" \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer ${TOKEN}" \
    -d '{"ipMismatchPolicy":"Allow"}')

IP_POLICY_BODY=$(echo "${IP_POLICY_RESPONSE}" | sed '$d')
IP_POLICY_STATUS=$(echo "${IP_POLICY_RESPONSE}" | tail -1)

assert_status "200" "${IP_POLICY_STATUS}" "Update IP mismatch policy"
assert_json_field "${IP_POLICY_BODY}" "id" "IP policy response body"

IP_POLICY_VALUE=$(echo "${IP_POLICY_BODY}" | jq -r '.ipMismatchPolicy' 2>/dev/null)
if [ "${IP_POLICY_VALUE}" = "Allow" ]; then
    pass "IP policy response body (ipMismatchPolicy is 'Allow')"
else
    fail "IP policy response body (expected 'Allow', got '${IP_POLICY_VALUE}')"
fi

# -------------------------------------------------------
# Update IP mismatch policy with invalid value (expect 400)
# -------------------------------------------------------
echo ""
echo "-- Update IP mismatch policy with invalid value --"
BAD_IP_POLICY_RESPONSE=$(curl -s -w "\n%{http_code}" -X PUT "${BASE_URL}/api/platform-admin/users/${USER_ID}/ip-policy" \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer ${TOKEN}" \
    -d '{"ipMismatchPolicy":"InvalidPolicy"}')

BAD_IP_POLICY_STATUS=$(echo "${BAD_IP_POLICY_RESPONSE}" | tail -1)

assert_status "400" "${BAD_IP_POLICY_STATUS}" "Update IP policy with invalid value"

# -------------------------------------------------------
# Update license for non-existent user (expect 404)
# -------------------------------------------------------
echo ""
echo "-- Update license for non-existent user --"
FAKE_USER_ID="00000000-0000-0000-0000-000000000000"
UPDATE_LICENSE_BAD_RESPONSE=$(curl -s -w "\n%{http_code}" -X PUT "${BASE_URL}/api/platform-admin/users/${FAKE_USER_ID}/license" \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer ${TOKEN}" \
    -d '{"licenseLevel":"Total","licenseExpiresAt":"2027-01-01T00:00:00Z"}')

UPDATE_LICENSE_BAD_STATUS=$(echo "${UPDATE_LICENSE_BAD_RESPONSE}" | tail -1)

assert_status "404" "${UPDATE_LICENSE_BAD_STATUS}" "Update license for non-existent user"

# -------------------------------------------------------
# Update license with invalid level (expect 400)
# -------------------------------------------------------
echo ""
echo "-- Update license with invalid level --"
BAD_LICENSE_RESPONSE=$(curl -s -w "\n%{http_code}" -X PUT "${BASE_URL}/api/platform-admin/users/${USER_ID}/license" \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer ${TOKEN}" \
    -d '{"licenseLevel":"InvalidLevel"}')

BAD_LICENSE_STATUS=$(echo "${BAD_LICENSE_RESPONSE}" | tail -1)

assert_status "400" "${BAD_LICENSE_STATUS}" "Update license with invalid level"

# -------------------------------------------------------
# Verify license response body fields
# -------------------------------------------------------
echo ""
echo "-- Verify license response body --"
LICENSE_CHECK_RESPONSE=$(curl -s -w "\n%{http_code}" -X PUT "${BASE_URL}/api/platform-admin/users/${USER_ID}/license" \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer ${TOKEN}" \
    -d '{"licenseLevel":"Level360","licenseExpiresAt":"2028-06-15T00:00:00Z"}')

LICENSE_CHECK_BODY=$(echo "${LICENSE_CHECK_RESPONSE}" | sed '$d')
LICENSE_CHECK_STATUS=$(echo "${LICENSE_CHECK_RESPONSE}" | tail -1)

assert_status "200" "${LICENSE_CHECK_STATUS}" "Verify license response body"
assert_json_field "${LICENSE_CHECK_BODY}" "id" "License response body"
assert_json_field "${LICENSE_CHECK_BODY}" "name" "License response body"
assert_json_field "${LICENSE_CHECK_BODY}" "licenseLevel" "License response body"
assert_json_field "${LICENSE_CHECK_BODY}" "createdAt" "License response body"

# -------------------------------------------------------
# Verify geo blocks response body
# -------------------------------------------------------
echo ""
echo "-- Verify geo blocks response body --"
GEO_CHECK_RESPONSE=$(curl -s -w "\n%{http_code}" -X GET "${BASE_URL}/api/platform-admin/geo-blocks/${USER_ID}" \
    -H "Authorization: Bearer ${TOKEN}")

GEO_CHECK_BODY=$(echo "${GEO_CHECK_RESPONSE}" | sed '$d')

GEO_IS_ARRAY=$(echo "${GEO_CHECK_BODY}" | jq 'type' 2>/dev/null)
if [ "${GEO_IS_ARRAY}" = '"array"' ]; then
    pass "Geo blocks response body (is JSON array)"
else
    fail "Geo blocks response body (expected JSON array, got '${GEO_IS_ARRAY}')"
fi

# Extract a geo block ID for deletion test (from the one created earlier)
GEO_BLOCK_ID=$(echo "${GEO_CHECK_BODY}" | jq -r '.[0].id // empty' 2>/dev/null)

# -------------------------------------------------------
# Delete geo block
# -------------------------------------------------------
if [ -n "${GEO_BLOCK_ID}" ] && [ "${GEO_BLOCK_ID}" != "null" ]; then
    echo ""
    echo "-- Delete geo block --"
    DELETE_GEO_RESPONSE=$(curl -s -w "\n%{http_code}" -X DELETE "${BASE_URL}/api/platform-admin/geo-blocks/${GEO_BLOCK_ID}" \
        -H "Authorization: Bearer ${TOKEN}")

    DELETE_GEO_STATUS=$(echo "${DELETE_GEO_RESPONSE}" | tail -1)

    assert_status "204" "${DELETE_GEO_STATUS}" "Delete geo block"

    # -------------------------------------------------------
    # Delete same geo block again (expect 404)
    # -------------------------------------------------------
    echo ""
    echo "-- Delete already-deleted geo block --"
    DELETE_GEO_AGAIN_RESPONSE=$(curl -s -w "\n%{http_code}" -X DELETE "${BASE_URL}/api/platform-admin/geo-blocks/${GEO_BLOCK_ID}" \
        -H "Authorization: Bearer ${TOKEN}")

    DELETE_GEO_AGAIN_STATUS=$(echo "${DELETE_GEO_AGAIN_RESPONSE}" | tail -1)

    assert_status "404" "${DELETE_GEO_AGAIN_STATUS}" "Delete already-deleted geo block"
else
    # If no geo block was created, test deletion with a fake ID
    echo ""
    echo "-- Delete non-existent geo block --"
    FAKE_GEO_ID="00000000-0000-0000-0000-000000000000"
    DELETE_GEO_FAKE_RESPONSE=$(curl -s -w "\n%{http_code}" -X DELETE "${BASE_URL}/api/platform-admin/geo-blocks/${FAKE_GEO_ID}" \
        -H "Authorization: Bearer ${TOKEN}")

    DELETE_GEO_FAKE_STATUS=$(echo "${DELETE_GEO_FAKE_RESPONSE}" | tail -1)

    assert_status "404" "${DELETE_GEO_FAKE_STATUS}" "Delete non-existent geo block"
    fail "Delete geo block (no geo block ID available to test deletion)"
fi

# -------------------------------------------------------
# Create geo block with invalid level (expect 400)
# -------------------------------------------------------
echo ""
echo "-- Create geo block with invalid level --"
BAD_GEO_RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "${BASE_URL}/api/platform-admin/geo-blocks" \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer ${TOKEN}" \
    -d "{\"userId\":\"${USER_ID}\",\"level\":\"InvalidLevel\",\"code\":\"YY\"}")

BAD_GEO_STATUS=$(echo "${BAD_GEO_RESPONSE}" | tail -1)

assert_status "400" "${BAD_GEO_STATUS}" "Create geo block with invalid level"

# -------------------------------------------------------
# Create geo block with non-existent user (expect 400)
# -------------------------------------------------------
echo ""
echo "-- Create geo block with non-existent user --"
BAD_GEO_USER_RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "${BASE_URL}/api/platform-admin/geo-blocks" \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer ${TOKEN}" \
    -d "{\"userId\":\"${FAKE_USER_ID}\",\"level\":\"Country\",\"code\":\"ZZ\"}")

BAD_GEO_USER_STATUS=$(echo "${BAD_GEO_USER_RESPONSE}" | tail -1)

assert_status "400" "${BAD_GEO_USER_STATUS}" "Create geo block with non-existent user"

# -------------------------------------------------------
# Verify geo block create response body
# -------------------------------------------------------
echo ""
echo "-- Create geo block with body validation --"
CREATE_GEO2_RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "${BASE_URL}/api/platform-admin/geo-blocks" \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer ${TOKEN}" \
    -d "{\"userId\":\"${USER_ID}\",\"level\":\"Country\",\"code\":\"AB\"}")

CREATE_GEO2_BODY=$(echo "${CREATE_GEO2_RESPONSE}" | sed '$d')
CREATE_GEO2_STATUS=$(echo "${CREATE_GEO2_RESPONSE}" | tail -1)

# Accept either 201 or 200
if [ "${CREATE_GEO2_STATUS}" = "201" ] || [ "${CREATE_GEO2_STATUS}" = "200" ]; then
    pass "Create geo block for body validation (status ${CREATE_GEO2_STATUS})"
else
    fail "Create geo block for body validation (expected 201 or 200, got ${CREATE_GEO2_STATUS})"
fi

assert_json_field "${CREATE_GEO2_BODY}" "id" "Geo block response body"
assert_json_field "${CREATE_GEO2_BODY}" "userId" "Geo block response body"
assert_json_field "${CREATE_GEO2_BODY}" "level" "Geo block response body"
assert_json_field "${CREATE_GEO2_BODY}" "code" "Geo block response body"
assert_json_field "${CREATE_GEO2_BODY}" "createdAt" "Geo block response body"

GEO_CODE_VALUE=$(echo "${CREATE_GEO2_BODY}" | jq -r '.code' 2>/dev/null)
if [ "${GEO_CODE_VALUE}" = "AB" ]; then
    pass "Geo block response body (code is 'AB')"
else
    fail "Geo block response body (expected code 'AB', got '${GEO_CODE_VALUE}')"
fi

# Clean up geo block
GEO2_ID=$(echo "${CREATE_GEO2_BODY}" | jq -r '.id')
if [ -n "${GEO2_ID}" ] && [ "${GEO2_ID}" != "null" ]; then
    curl -s -X DELETE "${BASE_URL}/api/platform-admin/geo-blocks/${GEO2_ID}" \
        -H "Authorization: Bearer ${TOKEN}" > /dev/null 2>&1
fi

# -------------------------------------------------------
# Unauthenticated access to platform admin (expect 401)
# -------------------------------------------------------
echo ""
echo "-- Unauthenticated access to geo blocks --"
UNAUTH_GEO_RESPONSE=$(curl -s -w "\n%{http_code}" -X GET "${BASE_URL}/api/platform-admin/geo-blocks/${USER_ID}")

UNAUTH_GEO_STATUS=$(echo "${UNAUTH_GEO_RESPONSE}" | tail -1)

assert_status "401" "${UNAUTH_GEO_STATUS}" "Unauthenticated access to geo blocks"

echo ""
echo "-- Unauthenticated update license --"
UNAUTH_LICENSE_RESPONSE=$(curl -s -w "\n%{http_code}" -X PUT "${BASE_URL}/api/platform-admin/users/${USER_ID}/license" \
    -H "Content-Type: application/json" \
    -d '{"licenseLevel":"Total"}')

UNAUTH_LICENSE_STATUS=$(echo "${UNAUTH_LICENSE_RESPONSE}" | tail -1)

assert_status "401" "${UNAUTH_LICENSE_STATUS}" "Unauthenticated update license"

echo ""
echo "-- Unauthenticated toggle pause --"
UNAUTH_PAUSE_RESPONSE=$(curl -s -w "\n%{http_code}" -X PUT "${BASE_URL}/api/platform-admin/users/${USER_ID}/pause" \
    -H "Content-Type: application/json" \
    -d '{"paused":true}')

UNAUTH_PAUSE_STATUS=$(echo "${UNAUTH_PAUSE_RESPONSE}" | tail -1)

assert_status "401" "${UNAUTH_PAUSE_STATUS}" "Unauthenticated toggle pause"

echo ""
echo "-- Unauthenticated update IP policy --"
UNAUTH_IP_RESPONSE=$(curl -s -w "\n%{http_code}" -X PUT "${BASE_URL}/api/platform-admin/users/${USER_ID}/ip-policy" \
    -H "Content-Type: application/json" \
    -d '{"ipMismatchPolicy":"Allow"}')

UNAUTH_IP_STATUS=$(echo "${UNAUTH_IP_RESPONSE}" | tail -1)

assert_status "401" "${UNAUTH_IP_STATUS}" "Unauthenticated update IP policy"
