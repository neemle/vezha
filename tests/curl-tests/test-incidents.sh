#!/bin/bash
# test-incidents.sh - Tests for /api/incidents endpoints.

echo ""
echo "=== Incident Endpoint Tests ==="

# -------------------------------------------------------
# Get incidents by cluster (empty)
# -------------------------------------------------------
echo ""
echo "-- Get incidents by cluster (empty) --"
GET_INCIDENTS_RESPONSE=$(curl -s -w "\n%{http_code}" -X GET "${BASE_URL}/api/incidents/cluster/${CLUSTER_ID}" \
    -H "Authorization: Bearer ${TOKEN}")

GET_INCIDENTS_BODY=$(echo "${GET_INCIDENTS_RESPONSE}" | sed '$d')
GET_INCIDENTS_STATUS=$(echo "${GET_INCIDENTS_RESPONSE}" | tail -1)

assert_status "200" "${GET_INCIDENTS_STATUS}" "Get incidents by cluster (empty)"

# -------------------------------------------------------
# Get non-existent incident
# -------------------------------------------------------
echo ""
echo "-- Get non-existent incident --"
FAKE_INCIDENT_ID="00000000-0000-0000-0000-000000000000"
GET_INCIDENT_RESPONSE=$(curl -s -w "\n%{http_code}" -X GET "${BASE_URL}/api/incidents/${FAKE_INCIDENT_ID}" \
    -H "Authorization: Bearer ${TOKEN}")

GET_INCIDENT_STATUS=$(echo "${GET_INCIDENT_RESPONSE}" | tail -1)

assert_status "404" "${GET_INCIDENT_STATUS}" "Get non-existent incident"

# -------------------------------------------------------
# Verify incidents list response is a JSON array
# -------------------------------------------------------
echo ""
echo "-- Verify incidents list response body --"

# Verify response is a JSON array
INCIDENTS_IS_ARRAY=$(echo "${GET_INCIDENTS_BODY}" | jq 'type' 2>/dev/null)
if [ "${INCIDENTS_IS_ARRAY}" = '"array"' ]; then
    pass "Get incidents by cluster (response is JSON array)"
else
    fail "Get incidents by cluster (expected JSON array, got '${INCIDENTS_IS_ARRAY}')"
fi

# -------------------------------------------------------
# Get incident events for non-existent incident
# -------------------------------------------------------
echo ""
echo "-- Get incident events (non-existent incident) --"
GET_EVENTS_RESPONSE=$(curl -s -w "\n%{http_code}" -X GET "${BASE_URL}/api/incidents/${FAKE_INCIDENT_ID}/events" \
    -H "Authorization: Bearer ${TOKEN}")

GET_EVENTS_BODY=$(echo "${GET_EVENTS_RESPONSE}" | sed '$d')
GET_EVENTS_STATUS=$(echo "${GET_EVENTS_RESPONSE}" | tail -1)

assert_status "200" "${GET_EVENTS_STATUS}" "Get incident events (non-existent incident returns empty)"

# Verify response is an empty JSON array
EVENTS_IS_ARRAY=$(echo "${GET_EVENTS_BODY}" | jq 'type' 2>/dev/null)
if [ "${EVENTS_IS_ARRAY}" = '"array"' ]; then
    pass "Get incident events (response is JSON array)"
else
    fail "Get incident events (expected JSON array, got '${EVENTS_IS_ARRAY}')"
fi

EVENTS_LENGTH=$(echo "${GET_EVENTS_BODY}" | jq 'length' 2>/dev/null)
if [ "${EVENTS_LENGTH}" = "0" ]; then
    pass "Get incident events (empty array for non-existent incident)"
else
    fail "Get incident events (expected empty array, got length '${EVENTS_LENGTH}')"
fi

# -------------------------------------------------------
# Unauthenticated access to incidents (expect 401)
# -------------------------------------------------------
echo ""
echo "-- Unauthenticated access to incidents list --"
UNAUTH_INCIDENTS_RESPONSE=$(curl -s -w "\n%{http_code}" -X GET "${BASE_URL}/api/incidents/cluster/${CLUSTER_ID}")

UNAUTH_INCIDENTS_STATUS=$(echo "${UNAUTH_INCIDENTS_RESPONSE}" | tail -1)

assert_status "401" "${UNAUTH_INCIDENTS_STATUS}" "Unauthenticated access to incidents list"

echo ""
echo "-- Unauthenticated access to incident by ID --"
UNAUTH_INCIDENT_RESPONSE=$(curl -s -w "\n%{http_code}" -X GET "${BASE_URL}/api/incidents/${FAKE_INCIDENT_ID}")

UNAUTH_INCIDENT_STATUS=$(echo "${UNAUTH_INCIDENT_RESPONSE}" | tail -1)

assert_status "401" "${UNAUTH_INCIDENT_STATUS}" "Unauthenticated access to incident by ID"

echo ""
echo "-- Unauthenticated access to incident events --"
UNAUTH_EVENTS_RESPONSE=$(curl -s -w "\n%{http_code}" -X GET "${BASE_URL}/api/incidents/${FAKE_INCIDENT_ID}/events")

UNAUTH_EVENTS_STATUS=$(echo "${UNAUTH_EVENTS_RESPONSE}" | tail -1)

assert_status "401" "${UNAUTH_EVENTS_STATUS}" "Unauthenticated access to incident events"
