#!/bin/bash
# test-auth.sh - Tests for /api/auth endpoints (register, login, refresh).

echo ""
echo "=== Auth Endpoint Tests ==="

# -------------------------------------------------------
# Register a new user
# -------------------------------------------------------
echo ""
echo "-- Register a new user --"
REGISTER_RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "${BASE_URL}/api/auth/register" \
    -H "Content-Type: application/json" \
    -d '{"email":"test@example.com","password":"TestPass123!","name":"Test User"}')

REGISTER_BODY=$(echo "${REGISTER_RESPONSE}" | sed '$d')
REGISTER_STATUS=$(echo "${REGISTER_RESPONSE}" | tail -1)

assert_status "200" "${REGISTER_STATUS}" "Register new user"
assert_json_field "${REGISTER_BODY}" "accessToken" "Register new user"
assert_json_field "${REGISTER_BODY}" "refreshToken" "Register new user"

# Save refresh token for later use
REFRESH_TOKEN=$(echo "${REGISTER_BODY}" | jq -r '.refreshToken')
export REFRESH_TOKEN

# -------------------------------------------------------
# Register duplicate email
# -------------------------------------------------------
echo ""
echo "-- Register duplicate email --"
DUP_RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "${BASE_URL}/api/auth/register" \
    -H "Content-Type: application/json" \
    -d '{"email":"test@example.com","password":"TestPass123!","name":"Test User"}')

DUP_STATUS=$(echo "${DUP_RESPONSE}" | tail -1)

assert_status "409" "${DUP_STATUS}" "Register duplicate email"

# -------------------------------------------------------
# Login with correct credentials
# -------------------------------------------------------
echo ""
echo "-- Login with correct credentials --"
LOGIN_RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "${BASE_URL}/api/auth/login" \
    -H "Content-Type: application/json" \
    -d '{"email":"test@example.com","password":"TestPass123!"}')

LOGIN_BODY=$(echo "${LOGIN_RESPONSE}" | sed '$d')
LOGIN_STATUS=$(echo "${LOGIN_RESPONSE}" | tail -1)

assert_status "200" "${LOGIN_STATUS}" "Login with correct credentials"
assert_json_field "${LOGIN_BODY}" "accessToken" "Login with correct credentials"

# Save access token for use in subsequent test scripts
TOKEN=$(echo "${LOGIN_BODY}" | jq -r '.accessToken')
export TOKEN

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
echo "-- Verify register response body fields --"
assert_json_field "${REGISTER_BODY}" "expiresAt" "Register response body"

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
    -d '{"email":"nonexistent@example.com","password":"TestPass123!"}')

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
