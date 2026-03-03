#!/bin/bash
# test-clusters.sh - Tests for /api/clusters and /api/servers OTP endpoints.

echo ""
echo "=== Cluster Endpoint Tests ==="

# -------------------------------------------------------
# Create cluster (auto-assigned to the authenticated user)
# -------------------------------------------------------
echo ""
echo "-- Create cluster --"
CREATE_CLUSTER_RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "${BASE_URL}/api/clusters" \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer ${TOKEN}" \
    -d '{"name":"Production","offlineThresholdSeconds":120}')

CREATE_CLUSTER_BODY=$(echo "${CREATE_CLUSTER_RESPONSE}" | sed '$d')
CREATE_CLUSTER_STATUS=$(echo "${CREATE_CLUSTER_RESPONSE}" | tail -1)

assert_status "201" "${CREATE_CLUSTER_STATUS}" "Create cluster"
assert_json_field "${CREATE_CLUSTER_BODY}" "id" "Create cluster"
assert_json_field "${CREATE_CLUSTER_BODY}" "name" "Create cluster"

CLUSTER_ID=$(echo "${CREATE_CLUSTER_BODY}" | jq -r '.id')
export CLUSTER_ID

# -------------------------------------------------------
# Get cluster by ID
# -------------------------------------------------------
echo ""
echo "-- Get cluster by ID --"
GET_CLUSTER_RESPONSE=$(curl -s -w "\n%{http_code}" -X GET "${BASE_URL}/api/clusters/${CLUSTER_ID}" \
    -H "Authorization: Bearer ${TOKEN}")

GET_CLUSTER_BODY=$(echo "${GET_CLUSTER_RESPONSE}" | sed '$d')
GET_CLUSTER_STATUS=$(echo "${GET_CLUSTER_RESPONSE}" | tail -1)

assert_status "200" "${GET_CLUSTER_STATUS}" "Get cluster by ID"
assert_json_field "${GET_CLUSTER_BODY}" "id" "Get cluster by ID"

# -------------------------------------------------------
# Update cluster
# -------------------------------------------------------
echo ""
echo "-- Update cluster --"
UPDATE_CLUSTER_RESPONSE=$(curl -s -w "\n%{http_code}" -X PUT "${BASE_URL}/api/clusters/${CLUSTER_ID}" \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer ${TOKEN}" \
    -d '{"name":"Production Updated"}')

UPDATE_CLUSTER_BODY=$(echo "${UPDATE_CLUSTER_RESPONSE}" | sed '$d')
UPDATE_CLUSTER_STATUS=$(echo "${UPDATE_CLUSTER_RESPONSE}" | tail -1)

assert_status "200" "${UPDATE_CLUSTER_STATUS}" "Update cluster"

UPDATED_CLUSTER_NAME=$(echo "${UPDATE_CLUSTER_BODY}" | jq -r '.name')
if [ "${UPDATED_CLUSTER_NAME}" = "Production Updated" ]; then
    pass "Update cluster (name changed to 'Production Updated')"
else
    fail "Update cluster (expected name 'Production Updated', got '${UPDATED_CLUSTER_NAME}')"
fi

# -------------------------------------------------------
# Generate join OTP
# -------------------------------------------------------
echo ""
echo "-- Generate join OTP --"
OTP_RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "${BASE_URL}/api/servers/${CLUSTER_ID}/generate-otp" \
    -H "Authorization: Bearer ${TOKEN}")

OTP_BODY=$(echo "${OTP_RESPONSE}" | sed '$d')
OTP_STATUS=$(echo "${OTP_RESPONSE}" | tail -1)

assert_status "200" "${OTP_STATUS}" "Generate join OTP"
assert_json_field "${OTP_BODY}" "otp" "Generate join OTP"

# -------------------------------------------------------
# List all clusters (GET /api/clusters)
# -------------------------------------------------------
echo ""
echo "-- List all clusters --"
LIST_CLUSTERS_RESPONSE=$(curl -s -w "\n%{http_code}" -X GET "${BASE_URL}/api/clusters" \
    -H "Authorization: Bearer ${TOKEN}")

LIST_CLUSTERS_BODY=$(echo "${LIST_CLUSTERS_RESPONSE}" | sed '$d')
LIST_CLUSTERS_STATUS=$(echo "${LIST_CLUSTERS_RESPONSE}" | tail -1)

assert_status "200" "${LIST_CLUSTERS_STATUS}" "List all clusters"

# Verify response is an array and contains our cluster
LIST_CLUSTERS_LENGTH=$(echo "${LIST_CLUSTERS_BODY}" | jq 'length' 2>/dev/null)
if [ -n "${LIST_CLUSTERS_LENGTH}" ] && [ "${LIST_CLUSTERS_LENGTH}" -gt 0 ]; then
    pass "List all clusters (response is non-empty array)"
else
    fail "List all clusters (expected non-empty array, got length '${LIST_CLUSTERS_LENGTH}')"
fi

# Verify our cluster is in the list
FOUND_CLUSTER=$(echo "${LIST_CLUSTERS_BODY}" | jq -r ".[0].id" 2>/dev/null)
if [ -n "${FOUND_CLUSTER}" ] && [ "${FOUND_CLUSTER}" != "null" ]; then
    pass "List all clusters (first cluster has id)"
else
    fail "List all clusters (first cluster missing id)"
fi

# -------------------------------------------------------
# Add member to cluster (POST /api/clusters/{id}/members)
# -------------------------------------------------------
echo ""
echo "-- Login seeded member user for member test --"
MEMBER_EMAIL="${MEMBER_EMAIL:-member@user.user}"
MEMBER_PASSWORD="${MEMBER_PASSWORD:-Member12345!}"
MEMBER_LOGIN_RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "${BASE_URL}/api/auth/login" \
    -H "Content-Type: application/json" \
    -d "{\"email\":\"${MEMBER_EMAIL}\",\"password\":\"${MEMBER_PASSWORD}\"}")

MEMBER_LOGIN_BODY=$(echo "${MEMBER_LOGIN_RESPONSE}" | sed '$d')
MEMBER_LOGIN_STATUS=$(echo "${MEMBER_LOGIN_RESPONSE}" | tail -1)
assert_status "200" "${MEMBER_LOGIN_STATUS}" "Login seeded member user"
assert_json_field "${MEMBER_LOGIN_BODY}" "accessToken" "Member login response"

MEMBER_USER_LOOKUP_RESPONSE=$(curl -s -w "\n%{http_code}" -X GET "${BASE_URL}/api/platform-admin/users" \
    -H "Authorization: Bearer ${ADMIN_TOKEN}")
MEMBER_USER_LOOKUP_BODY=$(echo "${MEMBER_USER_LOOKUP_RESPONSE}" | sed '$d')
MEMBER_USER_LOOKUP_STATUS=$(echo "${MEMBER_USER_LOOKUP_RESPONSE}" | tail -1)
assert_status "200" "${MEMBER_USER_LOOKUP_STATUS}" "Lookup member in admin users list"

MEMBER_USER_ID=$(echo "${MEMBER_USER_LOOKUP_BODY}" | jq -r --arg email "${MEMBER_EMAIL}" '.[] | select(.email == $email) | .id' | head -n 1)

if [ -n "${MEMBER_USER_ID}" ] && [ "${MEMBER_USER_ID}" != "null" ]; then
    echo ""
    echo "-- Add member to cluster --"
    ADD_MEMBER_RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "${BASE_URL}/api/clusters/${CLUSTER_ID}/members" \
        -H "Content-Type: application/json" \
        -H "Authorization: Bearer ${TOKEN}" \
        -d "{\"email\":\"${MEMBER_EMAIL}\",\"role\":\"Viewer\"}")

    ADD_MEMBER_STATUS=$(echo "${ADD_MEMBER_RESPONSE}" | tail -1)

    assert_status "200" "${ADD_MEMBER_STATUS}" "Add member to cluster"

    # -------------------------------------------------------
    # Add duplicate member (expect 409 Conflict)
    # -------------------------------------------------------
    echo ""
    echo "-- Add duplicate member to cluster --"
    DUP_MEMBER_RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "${BASE_URL}/api/clusters/${CLUSTER_ID}/members" \
        -H "Content-Type: application/json" \
        -H "Authorization: Bearer ${TOKEN}" \
        -d "{\"email\":\"${MEMBER_EMAIL}\",\"role\":\"Viewer\"}")

    DUP_MEMBER_STATUS=$(echo "${DUP_MEMBER_RESPONSE}" | tail -1)

    assert_status "409" "${DUP_MEMBER_STATUS}" "Add duplicate member to cluster"

    # -------------------------------------------------------
    # Remove member from cluster (DELETE /api/clusters/{id}/members/{userId})
    # -------------------------------------------------------
    echo ""
    echo "-- Remove member from cluster --"
    REMOVE_MEMBER_RESPONSE=$(curl -s -w "\n%{http_code}" -X DELETE "${BASE_URL}/api/clusters/${CLUSTER_ID}/members/${MEMBER_USER_ID}" \
        -H "Authorization: Bearer ${TOKEN}")

    REMOVE_MEMBER_STATUS=$(echo "${REMOVE_MEMBER_RESPONSE}" | tail -1)

    assert_status "204" "${REMOVE_MEMBER_STATUS}" "Remove member from cluster"

    # -------------------------------------------------------
    # Remove non-existent member (expect 404)
    # -------------------------------------------------------
    echo ""
    echo "-- Remove non-existent member from cluster --"
    REMOVE_NONEXIST_RESPONSE=$(curl -s -w "\n%{http_code}" -X DELETE "${BASE_URL}/api/clusters/${CLUSTER_ID}/members/${MEMBER_USER_ID}" \
        -H "Authorization: Bearer ${TOKEN}")

    REMOVE_NONEXIST_STATUS=$(echo "${REMOVE_NONEXIST_RESPONSE}" | tail -1)

    assert_status "404" "${REMOVE_NONEXIST_STATUS}" "Remove non-existent member from cluster"
else
    fail "Add member to cluster (could not extract second user ID from JWT)"
    fail "Add duplicate member to cluster (skipped - no user ID)"
    fail "Remove member from cluster (skipped - no user ID)"
    fail "Remove non-existent member from cluster (skipped - no user ID)"
fi

# -------------------------------------------------------
# Add member to non-existent cluster (expect 404)
# -------------------------------------------------------
echo ""
echo "-- Add member to non-existent cluster --"
FAKE_CLUSTER_ID="00000000-0000-0000-0000-000000000000"
ADD_MEMBER_BAD_RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "${BASE_URL}/api/clusters/${FAKE_CLUSTER_ID}/members" \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer ${TOKEN}" \
    -d '{"email":"nobody@example.com","role":"Viewer"}')

ADD_MEMBER_BAD_STATUS=$(echo "${ADD_MEMBER_BAD_RESPONSE}" | tail -1)

assert_status "404" "${ADD_MEMBER_BAD_STATUS}" "Add member to non-existent cluster"

# -------------------------------------------------------
# Add member with invalid role (expect 400)
# -------------------------------------------------------
echo ""
echo "-- Add member with invalid role --"
ADD_MEMBER_BADROLE_RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "${BASE_URL}/api/clusters/${CLUSTER_ID}/members" \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer ${TOKEN}" \
    -d '{"email":"nobody@example.com","role":"InvalidRole"}')

ADD_MEMBER_BADROLE_STATUS=$(echo "${ADD_MEMBER_BADROLE_RESPONSE}" | tail -1)

assert_status "400" "${ADD_MEMBER_BADROLE_STATUS}" "Add member with invalid role"

# -------------------------------------------------------
# Get non-existent cluster (expect 404)
# -------------------------------------------------------
echo ""
echo "-- Get non-existent cluster --"
GET_NONEXIST_CLUSTER_RESPONSE=$(curl -s -w "\n%{http_code}" -X GET "${BASE_URL}/api/clusters/${FAKE_CLUSTER_ID}" \
    -H "Authorization: Bearer ${TOKEN}")

GET_NONEXIST_CLUSTER_STATUS=$(echo "${GET_NONEXIST_CLUSTER_RESPONSE}" | tail -1)

assert_status "403" "${GET_NONEXIST_CLUSTER_STATUS}" "Get non-existent cluster"

# -------------------------------------------------------
# Unauthenticated access to clusters (expect 401)
# -------------------------------------------------------
echo ""
echo "-- Unauthenticated access to clusters --"
UNAUTH_CLUSTERS_RESPONSE=$(curl -s -w "\n%{http_code}" -X GET "${BASE_URL}/api/clusters")

UNAUTH_CLUSTERS_STATUS=$(echo "${UNAUTH_CLUSTERS_RESPONSE}" | tail -1)

assert_status "401" "${UNAUTH_CLUSTERS_STATUS}" "Unauthenticated access to clusters"

# -------------------------------------------------------
# Verify cluster response body fields
# -------------------------------------------------------
echo ""
echo "-- Verify cluster response body fields --"
VERIFY_CLUSTER_RESPONSE=$(curl -s -w "\n%{http_code}" -X GET "${BASE_URL}/api/clusters/${CLUSTER_ID}" \
    -H "Authorization: Bearer ${TOKEN}")

VERIFY_CLUSTER_BODY=$(echo "${VERIFY_CLUSTER_RESPONSE}" | sed '$d')

assert_json_field "${VERIFY_CLUSTER_BODY}" "id" "Cluster response body"
assert_json_field "${VERIFY_CLUSTER_BODY}" "ownerId" "Cluster response body"
assert_json_field "${VERIFY_CLUSTER_BODY}" "name" "Cluster response body"
assert_json_field "${VERIFY_CLUSTER_BODY}" "offlineThresholdSeconds" "Cluster response body"
assert_json_field "${VERIFY_CLUSTER_BODY}" "createdAt" "Cluster response body"
