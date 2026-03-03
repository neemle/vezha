#!/bin/bash
# test-auth.sh - Tests for /api/auth endpoints (register, login, refresh).

echo ""
echo "=== Auth Endpoint Tests ==="

TEST_EMAIL="${TEST_EMAIL:-user@user.user}"
TEST_PASSWORD="${TEST_PASSWORD:-user@user.user}"
export TEST_EMAIL

# -------------------------------------------------------
# Register is disabled in Keycloak-only mode
# -------------------------------------------------------
echo ""
echo "-- Register is provider-managed --"
REGISTER_RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "${BASE_URL}/api/auth/register" \
    -H "Content-Type: application/json" \
    -d "{\"email\":\"${TEST_EMAIL}\",\"password\":\"${TEST_PASSWORD}\",\"name\":\"Test User\"}")

REGISTER_BODY=$(echo "${REGISTER_RESPONSE}" | sed '$d')
REGISTER_STATUS=$(echo "${REGISTER_RESPONSE}" | tail -1)

assert_status "400" "${REGISTER_STATUS}" "Register disabled in Keycloak-only mode"
assert_json_field "${REGISTER_BODY}" "error" "Register disabled response body"

# Login as seeded platform admin for platform-admin suites.
# -------------------------------------------------------
echo ""
echo "-- Login platform admin --"
ADMIN_EMAIL_VALUE="${ADMIN_EMAIL:-admin@vezha.io}"
ADMIN_PASSWORD_VALUE="${ADMIN_PASSWORD:-Admin12345}"
ADMIN_LOGIN_RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "${BASE_URL}/api/auth/login" \
    -H "Content-Type: application/json" \
    -d "{\"email\":\"${ADMIN_EMAIL_VALUE}\",\"password\":\"${ADMIN_PASSWORD_VALUE}\"}")
ADMIN_LOGIN_BODY=$(echo "${ADMIN_LOGIN_RESPONSE}" | sed '$d')
ADMIN_LOGIN_STATUS=$(echo "${ADMIN_LOGIN_RESPONSE}" | tail -1)
assert_status "200" "${ADMIN_LOGIN_STATUS}" "Login platform admin"
ADMIN_TOKEN=$(echo "${ADMIN_LOGIN_BODY}" | jq -r '.accessToken // empty')
export ADMIN_TOKEN

# -------------------------------------------------------
# Login with correct credentials
# -------------------------------------------------------
echo ""
echo "-- Login with correct credentials --"
LOGIN_RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "${BASE_URL}/api/auth/login" \
    -H "Content-Type: application/json" \
    -d "{\"email\":\"${TEST_EMAIL}\",\"password\":\"${TEST_PASSWORD}\"}")
LOGIN_BODY=$(echo "${LOGIN_RESPONSE}" | sed '$d')
LOGIN_STATUS=$(echo "${LOGIN_RESPONSE}" | tail -1)

assert_status "200" "${LOGIN_STATUS}" "Login with correct credentials"
assert_json_field "${LOGIN_BODY}" "accessToken" "Login with correct credentials"

# Save access token for use in subsequent test scripts
TOKEN=$(echo "${LOGIN_BODY}" | jq -r '.accessToken')
export TOKEN
REFRESH_TOKEN=$(echo "${LOGIN_BODY}" | jq -r '.refreshToken')
export REFRESH_TOKEN

ADMIN_USERS_RESPONSE=$(curl -s -w "\n%{http_code}" -X GET "${BASE_URL}/api/platform-admin/users" \
    -H "Authorization: Bearer ${ADMIN_TOKEN}")
ADMIN_USERS_BODY=$(echo "${ADMIN_USERS_RESPONSE}" | sed '$d')
ADMIN_USERS_STATUS=$(echo "${ADMIN_USERS_RESPONSE}" | tail -1)
assert_status "200" "${ADMIN_USERS_STATUS}" "List admin users for USER_ID resolution"

USER_ID=$(echo "${ADMIN_USERS_BODY}" | jq -r --arg email "${TEST_EMAIL}" '.[] | select(.email == $email) | .id' | head -n 1)
if [ -n "${USER_ID}" ] && [ "${USER_ID}" != "null" ]; then
    pass "Resolve USER_ID from admin users list"
else
    fail "Resolve USER_ID from admin users list"
fi
export USER_ID

# -------------------------------------------------------
# Login with wrong password
# -------------------------------------------------------
echo ""
echo "-- Login with wrong password --"
BAD_LOGIN_RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "${BASE_URL}/api/auth/login" \
    -H "Content-Type: application/json" \
    -d '{"email":"test@example.com","password":"wrong"}')

BAD_LOGIN_STATUS=$(echo "${BAD_LOGIN_RESPONSE}" | tail -1)

assert_status "401" "${BAD_LOGIN_STATUS}" "Login with wrong password"

# -------------------------------------------------------
# Refresh token
# -------------------------------------------------------
echo ""
echo "-- Refresh token --"
REFRESH_RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "${BASE_URL}/api/auth/refresh" \
    -H "Content-Type: application/json" \
    -d "{\"refreshToken\":\"${REFRESH_TOKEN}\"}")

REFRESH_BODY=$(echo "${REFRESH_RESPONSE}" | sed '$d')
REFRESH_STATUS=$(echo "${REFRESH_RESPONSE}" | tail -1)

assert_status "200" "${REFRESH_STATUS}" "Refresh token"
assert_json_field "${REFRESH_BODY}" "accessToken" "Refresh token"
assert_json_field "${REFRESH_BODY}" "refreshToken" "Refresh token"
assert_json_field "${REFRESH_BODY}" "expiresAt" "Refresh token"

# -------------------------------------------------------
# Verify register response body fields
# -------------------------------------------------------
echo ""
echo "-- Verify register denial response body fields --"
assert_json_field "${REGISTER_BODY}" "error" "Register denial response body"

# -------------------------------------------------------
# Verify login response body fields
# -------------------------------------------------------
echo ""
echo "-- Verify login response body fields --"
assert_json_field "${LOGIN_BODY}" "refreshToken" "Login response body"
assert_json_field "${LOGIN_BODY}" "expiresAt" "Login response body"

# -------------------------------------------------------
# Refresh with invalid token (expect 401)
# -------------------------------------------------------
echo ""
echo "-- Refresh with invalid token --"
BAD_REFRESH_RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "${BASE_URL}/api/auth/refresh" \
    -H "Content-Type: application/json" \
    -d '{"refreshToken":"invalid.token.value"}')

BAD_REFRESH_STATUS=$(echo "${BAD_REFRESH_RESPONSE}" | tail -1)

assert_status "401" "${BAD_REFRESH_STATUS}" "Refresh with invalid token"

# -------------------------------------------------------
# Login with non-existent email (expect 401)
# -------------------------------------------------------
echo ""
echo "-- Login with non-existent email --"
NO_USER_RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "${BASE_URL}/api/auth/login" \
    -H "Content-Type: application/json" \
    -d '{"email":"nonexistent@example.com","password":"invalid-password"}')

NO_USER_STATUS=$(echo "${NO_USER_RESPONSE}" | tail -1)

assert_status "401" "${NO_USER_STATUS}" "Login with non-existent email"

# -------------------------------------------------------
# Refresh with access token instead of refresh token (expect 401)
# -------------------------------------------------------
echo ""
echo "-- Refresh with access token instead of refresh token --"
WRONG_TOKEN_REFRESH_RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "${BASE_URL}/api/auth/refresh" \
    -H "Content-Type: application/json" \
    -d "{\"refreshToken\":\"${TOKEN}\"}")

WRONG_TOKEN_REFRESH_STATUS=$(echo "${WRONG_TOKEN_REFRESH_RESPONSE}" | tail -1)

assert_status "401" "${WRONG_TOKEN_REFRESH_STATUS}" "Refresh with access token instead of refresh token"
