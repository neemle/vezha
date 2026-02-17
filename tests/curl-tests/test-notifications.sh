#!/bin/bash
# test-notifications.sh - Tests for /api/notifications endpoints.

echo ""
echo "=== Notification Endpoint Tests ==="

# -------------------------------------------------------
# Create email channel
# -------------------------------------------------------
echo ""
echo "-- Create email channel --"
CREATE_CHANNEL_RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "${BASE_URL}/api/notifications/channels" \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer ${TOKEN}" \
    -d '{"type":"Email","configJson":"{\"email\":\"test@example.com\"}"}')

CREATE_CHANNEL_BODY=$(echo "${CREATE_CHANNEL_RESPONSE}" | sed '$d')
CREATE_CHANNEL_STATUS=$(echo "${CREATE_CHANNEL_RESPONSE}" | tail -1)

assert_status "200" "${CREATE_CHANNEL_STATUS}" "Create email channel"
assert_json_field "${CREATE_CHANNEL_BODY}" "id" "Create email channel"

CHANNEL_ID=$(echo "${CREATE_CHANNEL_BODY}" | jq -r '.id')

# -------------------------------------------------------
# Get channels
# -------------------------------------------------------
echo ""
echo "-- Get notification channels --"
GET_CHANNELS_RESPONSE=$(curl -s -w "\n%{http_code}" -X GET "${BASE_URL}/api/notifications/channels" \
    -H "Authorization: Bearer ${TOKEN}")

GET_CHANNELS_STATUS=$(echo "${GET_CHANNELS_RESPONSE}" | tail -1)

assert_status "200" "${GET_CHANNELS_STATUS}" "Get notification channels"

# -------------------------------------------------------
# Generate telegram link
# -------------------------------------------------------
echo ""
echo "-- Generate telegram link --"
TELEGRAM_LINK_RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "${BASE_URL}/api/notifications/telegram/link" \
    -H "Authorization: Bearer ${TOKEN}")

TELEGRAM_LINK_BODY=$(echo "${TELEGRAM_LINK_RESPONSE}" | sed '$d')
TELEGRAM_LINK_STATUS=$(echo "${TELEGRAM_LINK_RESPONSE}" | tail -1)

assert_status "200" "${TELEGRAM_LINK_STATUS}" "Generate telegram link"
assert_json_field "${TELEGRAM_LINK_BODY}" "token" "Generate telegram link"

# -------------------------------------------------------
# Delete channel
# -------------------------------------------------------
echo ""
echo "-- Delete notification channel --"
DELETE_CHANNEL_RESPONSE=$(curl -s -w "\n%{http_code}" -X DELETE "${BASE_URL}/api/notifications/channels/${CHANNEL_ID}" \
    -H "Authorization: Bearer ${TOKEN}")

DELETE_CHANNEL_STATUS=$(echo "${DELETE_CHANNEL_RESPONSE}" | tail -1)

assert_status "204" "${DELETE_CHANNEL_STATUS}" "Delete notification channel"

# -------------------------------------------------------
# Create channel with body validation
# -------------------------------------------------------
echo ""
echo "-- Create channel with body validation --"
CREATE_CHANNEL2_RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "${BASE_URL}/api/notifications/channels" \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer ${TOKEN}" \
    -d '{"type":"Email","configJson":"{\"email\":\"validation@example.com\"}"}')

CREATE_CHANNEL2_BODY=$(echo "${CREATE_CHANNEL2_RESPONSE}" | sed '$d')
CREATE_CHANNEL2_STATUS=$(echo "${CREATE_CHANNEL2_RESPONSE}" | tail -1)

assert_status "200" "${CREATE_CHANNEL2_STATUS}" "Create channel for body validation"
assert_json_field "${CREATE_CHANNEL2_BODY}" "id" "Channel response body"
assert_json_field "${CREATE_CHANNEL2_BODY}" "userId" "Channel response body"
assert_json_field "${CREATE_CHANNEL2_BODY}" "type" "Channel response body"
assert_json_field "${CREATE_CHANNEL2_BODY}" "configJson" "Channel response body"

# Verify channel type is Email
CHANNEL2_TYPE=$(echo "${CREATE_CHANNEL2_BODY}" | jq -r '.type' 2>/dev/null)
if [ "${CHANNEL2_TYPE}" = "Email" ]; then
    pass "Channel response body (type is 'Email')"
else
    fail "Channel response body (expected type 'Email', got '${CHANNEL2_TYPE}')"
fi

CHANNEL2_ID=$(echo "${CREATE_CHANNEL2_BODY}" | jq -r '.id')

# -------------------------------------------------------
# Get channels with body validation
# -------------------------------------------------------
echo ""
echo "-- Get channels with body validation --"
GET_CHANNELS2_RESPONSE=$(curl -s -w "\n%{http_code}" -X GET "${BASE_URL}/api/notifications/channels" \
    -H "Authorization: Bearer ${TOKEN}")

GET_CHANNELS2_BODY=$(echo "${GET_CHANNELS2_RESPONSE}" | sed '$d')
GET_CHANNELS2_STATUS=$(echo "${GET_CHANNELS2_RESPONSE}" | tail -1)

assert_status "200" "${GET_CHANNELS2_STATUS}" "Get channels with body validation"

# Verify response is a non-empty array
CHANNELS_IS_ARRAY=$(echo "${GET_CHANNELS2_BODY}" | jq 'type' 2>/dev/null)
if [ "${CHANNELS_IS_ARRAY}" = '"array"' ]; then
    pass "Get channels (response is JSON array)"
else
    fail "Get channels (expected JSON array, got '${CHANNELS_IS_ARRAY}')"
fi

CHANNELS_LENGTH=$(echo "${GET_CHANNELS2_BODY}" | jq 'length' 2>/dev/null)
if [ -n "${CHANNELS_LENGTH}" ] && [ "${CHANNELS_LENGTH}" -gt 0 ]; then
    pass "Get channels (array is non-empty)"
else
    fail "Get channels (expected non-empty array, got length '${CHANNELS_LENGTH}')"
fi

# Clean up channel2
curl -s -X DELETE "${BASE_URL}/api/notifications/channels/${CHANNEL2_ID}" \
    -H "Authorization: Bearer ${TOKEN}" > /dev/null 2>&1

# -------------------------------------------------------
# Create channel with invalid type (expect 400)
# -------------------------------------------------------
echo ""
echo "-- Create channel with invalid type --"
BAD_CHANNEL_RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "${BASE_URL}/api/notifications/channels" \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer ${TOKEN}" \
    -d '{"type":"InvalidType","configJson":"{}"}')

BAD_CHANNEL_STATUS=$(echo "${BAD_CHANNEL_RESPONSE}" | tail -1)

assert_status "400" "${BAD_CHANNEL_STATUS}" "Create channel with invalid type"

# -------------------------------------------------------
# Delete non-existent channel (expect 404)
# -------------------------------------------------------
echo ""
echo "-- Delete non-existent channel --"
FAKE_CHANNEL_ID="00000000-0000-0000-0000-000000000000"
DELETE_BAD_CHANNEL_RESPONSE=$(curl -s -w "\n%{http_code}" -X DELETE "${BASE_URL}/api/notifications/channels/${FAKE_CHANNEL_ID}" \
    -H "Authorization: Bearer ${TOKEN}")

DELETE_BAD_CHANNEL_STATUS=$(echo "${DELETE_BAD_CHANNEL_RESPONSE}" | tail -1)

assert_status "404" "${DELETE_BAD_CHANNEL_STATUS}" "Delete non-existent channel"

# -------------------------------------------------------
# Verify telegram link response body
# -------------------------------------------------------
echo ""
echo "-- Verify telegram link response body --"
TELEGRAM_LINK2_RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "${BASE_URL}/api/notifications/telegram/link" \
    -H "Authorization: Bearer ${TOKEN}")

TELEGRAM_LINK2_BODY=$(echo "${TELEGRAM_LINK2_RESPONSE}" | sed '$d')
TELEGRAM_LINK2_STATUS=$(echo "${TELEGRAM_LINK2_RESPONSE}" | tail -1)

assert_status "200" "${TELEGRAM_LINK2_STATUS}" "Telegram link for body validation"
assert_json_field "${TELEGRAM_LINK2_BODY}" "token" "Telegram link response body"
assert_json_field "${TELEGRAM_LINK2_BODY}" "expiresAt" "Telegram link response body"

# Verify token is a hex string (32 hex chars = 16 bytes)
TG_TOKEN=$(echo "${TELEGRAM_LINK2_BODY}" | jq -r '.token' 2>/dev/null)
if echo "${TG_TOKEN}" | grep -qE '^[0-9a-f]{32}$'; then
    pass "Telegram link (token is 32 hex chars)"
else
    fail "Telegram link (expected 32 hex char token, got '${TG_TOKEN}')"
fi

# -------------------------------------------------------
# Unauthenticated access to notifications (expect 401)
# -------------------------------------------------------
echo ""
echo "-- Unauthenticated access to notification channels --"
UNAUTH_CHANNELS_RESPONSE=$(curl -s -w "\n%{http_code}" -X GET "${BASE_URL}/api/notifications/channels")

UNAUTH_CHANNELS_STATUS=$(echo "${UNAUTH_CHANNELS_RESPONSE}" | tail -1)

assert_status "401" "${UNAUTH_CHANNELS_STATUS}" "Unauthenticated access to notification channels"

echo ""
echo "-- Unauthenticated create notification channel --"
UNAUTH_CREATE_CHANNEL_RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "${BASE_URL}/api/notifications/channels" \
    -H "Content-Type: application/json" \
    -d '{"type":"Email","configJson":"{}"}')

UNAUTH_CREATE_CHANNEL_STATUS=$(echo "${UNAUTH_CREATE_CHANNEL_RESPONSE}" | tail -1)

assert_status "401" "${UNAUTH_CREATE_CHANNEL_STATUS}" "Unauthenticated create notification channel"

echo ""
echo "-- Unauthenticated telegram link --"
UNAUTH_TG_RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "${BASE_URL}/api/notifications/telegram/link")

UNAUTH_TG_STATUS=$(echo "${UNAUTH_TG_RESPONSE}" | tail -1)

assert_status "401" "${UNAUTH_TG_STATUS}" "Unauthenticated telegram link"
