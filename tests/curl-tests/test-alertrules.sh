#!/bin/bash
# test-alertrules.sh - Tests for /api/alert-rules endpoints.

echo ""
echo "=== Alert Rules Endpoint Tests ==="

# -------------------------------------------------------
# Create alert rule
# -------------------------------------------------------
echo ""
echo "-- Create alert rule --"
CREATE_RULE_RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "${BASE_URL}/api/alert-rules" \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer ${TOKEN}" \
    -d "{\"clusterId\":\"${CLUSTER_ID}\",\"metricKey\":\"cpu.total_pct\",\"comparator\":\"GreaterThan\",\"warnEnabled\":true,\"warnThreshold\":80,\"critEnabled\":true,\"critThreshold\":95}")

CREATE_RULE_BODY=$(echo "${CREATE_RULE_RESPONSE}" | sed '$d')
CREATE_RULE_STATUS=$(echo "${CREATE_RULE_RESPONSE}" | tail -1)

assert_status "201" "${CREATE_RULE_STATUS}" "Create alert rule"
assert_json_field "${CREATE_RULE_BODY}" "id" "Create alert rule"

ALERT_RULE_ID=$(echo "${CREATE_RULE_BODY}" | jq -r '.id')

# -------------------------------------------------------
# Get my rules
# -------------------------------------------------------
echo ""
echo "-- Get my alert rules --"
GET_RULES_RESPONSE=$(curl -s -w "\n%{http_code}" -X GET "${BASE_URL}/api/alert-rules" \
    -H "Authorization: Bearer ${TOKEN}")

GET_RULES_STATUS=$(echo "${GET_RULES_RESPONSE}" | tail -1)

assert_status "200" "${GET_RULES_STATUS}" "Get my alert rules"

# -------------------------------------------------------
# Update alert rule
# -------------------------------------------------------
echo ""
echo "-- Update alert rule --"
UPDATE_RULE_RESPONSE=$(curl -s -w "\n%{http_code}" -X PUT "${BASE_URL}/api/alert-rules/${ALERT_RULE_ID}" \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer ${TOKEN}" \
    -d '{"warnThreshold":85}')

UPDATE_RULE_STATUS=$(echo "${UPDATE_RULE_RESPONSE}" | tail -1)

assert_status "200" "${UPDATE_RULE_STATUS}" "Update alert rule"

# -------------------------------------------------------
# Delete alert rule
# -------------------------------------------------------
echo ""
echo "-- Delete alert rule --"
DELETE_RULE_RESPONSE=$(curl -s -w "\n%{http_code}" -X DELETE "${BASE_URL}/api/alert-rules/${ALERT_RULE_ID}" \
    -H "Authorization: Bearer ${TOKEN}")

DELETE_RULE_STATUS=$(echo "${DELETE_RULE_RESPONSE}" | tail -1)

assert_status "204" "${DELETE_RULE_STATUS}" "Delete alert rule"

# -------------------------------------------------------
# Get alert rules by cluster
# -------------------------------------------------------
echo ""
echo "-- Get alert rules by cluster --"
GET_RULES_CLUSTER_RESPONSE=$(curl -s -w "\n%{http_code}" -X GET "${BASE_URL}/api/alert-rules/cluster/${CLUSTER_ID}" \
    -H "Authorization: Bearer ${TOKEN}")

GET_RULES_CLUSTER_BODY=$(echo "${GET_RULES_CLUSTER_RESPONSE}" | sed '$d')
GET_RULES_CLUSTER_STATUS=$(echo "${GET_RULES_CLUSTER_RESPONSE}" | tail -1)

assert_status "200" "${GET_RULES_CLUSTER_STATUS}" "Get alert rules by cluster"

# Verify response is a JSON array
RULES_IS_ARRAY=$(echo "${GET_RULES_CLUSTER_BODY}" | jq 'type' 2>/dev/null)
if [ "${RULES_IS_ARRAY}" = '"array"' ]; then
    pass "Get alert rules by cluster (response is JSON array)"
else
    fail "Get alert rules by cluster (expected JSON array, got '${RULES_IS_ARRAY}')"
fi

# -------------------------------------------------------
# Create and verify alert rule response body fields
# -------------------------------------------------------
echo ""
echo "-- Create alert rule with body validation --"
CREATE_RULE2_RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "${BASE_URL}/api/alert-rules" \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer ${TOKEN}" \
    -d "{\"clusterId\":\"${CLUSTER_ID}\",\"metricKey\":\"mem.ram_used_mib\",\"comparator\":\"GreaterThan\",\"warnEnabled\":true,\"warnThreshold\":70,\"critEnabled\":false,\"critThreshold\":90}")

CREATE_RULE2_BODY=$(echo "${CREATE_RULE2_RESPONSE}" | sed '$d')
CREATE_RULE2_STATUS=$(echo "${CREATE_RULE2_RESPONSE}" | tail -1)

assert_status "201" "${CREATE_RULE2_STATUS}" "Create alert rule for body validation"
assert_json_field "${CREATE_RULE2_BODY}" "id" "Alert rule response body"
assert_json_field "${CREATE_RULE2_BODY}" "userId" "Alert rule response body"
assert_json_field "${CREATE_RULE2_BODY}" "clusterId" "Alert rule response body"
assert_json_field "${CREATE_RULE2_BODY}" "metricKey" "Alert rule response body"
assert_json_field "${CREATE_RULE2_BODY}" "comparator" "Alert rule response body"
assert_json_field "${CREATE_RULE2_BODY}" "createdAt" "Alert rule response body"

# Verify specific field values
RULE2_METRIC=$(echo "${CREATE_RULE2_BODY}" | jq -r '.metricKey' 2>/dev/null)
if [ "${RULE2_METRIC}" = "mem.ram_used_mib" ]; then
    pass "Alert rule response body (metricKey is 'mem.ram_used_mib')"
else
    fail "Alert rule response body (expected metricKey 'mem.ram_used_mib', got '${RULE2_METRIC}')"
fi

RULE2_ID=$(echo "${CREATE_RULE2_BODY}" | jq -r '.id')

# -------------------------------------------------------
# Update alert rule with body validation
# -------------------------------------------------------
echo ""
echo "-- Update alert rule with body validation --"
UPDATE_RULE2_RESPONSE=$(curl -s -w "\n%{http_code}" -X PUT "${BASE_URL}/api/alert-rules/${RULE2_ID}" \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer ${TOKEN}" \
    -d '{"warnThreshold":75}')

UPDATE_RULE2_BODY=$(echo "${UPDATE_RULE2_RESPONSE}" | sed '$d')
UPDATE_RULE2_STATUS=$(echo "${UPDATE_RULE2_RESPONSE}" | tail -1)

assert_status "200" "${UPDATE_RULE2_STATUS}" "Update alert rule with body validation"

UPDATED_WARN=$(echo "${UPDATE_RULE2_BODY}" | jq -r '.warnThreshold' 2>/dev/null)
if [ "${UPDATED_WARN}" = "75" ]; then
    pass "Update alert rule (warnThreshold changed to 75)"
else
    fail "Update alert rule (expected warnThreshold 75, got '${UPDATED_WARN}')"
fi

# Clean up rule2
curl -s -X DELETE "${BASE_URL}/api/alert-rules/${RULE2_ID}" \
    -H "Authorization: Bearer ${TOKEN}" > /dev/null 2>&1

# -------------------------------------------------------
# Update non-existent alert rule (expect 404)
# -------------------------------------------------------
echo ""
echo "-- Update non-existent alert rule --"
FAKE_RULE_ID="00000000-0000-0000-0000-000000000000"
UPDATE_NONEXIST_RESPONSE=$(curl -s -w "\n%{http_code}" -X PUT "${BASE_URL}/api/alert-rules/${FAKE_RULE_ID}" \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer ${TOKEN}" \
    -d '{"warnThreshold":50}')

UPDATE_NONEXIST_STATUS=$(echo "${UPDATE_NONEXIST_RESPONSE}" | tail -1)

assert_status "404" "${UPDATE_NONEXIST_STATUS}" "Update non-existent alert rule"

# -------------------------------------------------------
# Delete non-existent alert rule (expect 404)
# -------------------------------------------------------
echo ""
echo "-- Delete non-existent alert rule --"
DELETE_NONEXIST_RESPONSE=$(curl -s -w "\n%{http_code}" -X DELETE "${BASE_URL}/api/alert-rules/${FAKE_RULE_ID}" \
    -H "Authorization: Bearer ${TOKEN}")

DELETE_NONEXIST_STATUS=$(echo "${DELETE_NONEXIST_RESPONSE}" | tail -1)

assert_status "404" "${DELETE_NONEXIST_STATUS}" "Delete non-existent alert rule"

# -------------------------------------------------------
# Unauthenticated access to alert rules (expect 401)
# -------------------------------------------------------
echo ""
echo "-- Unauthenticated access to alert rules --"
UNAUTH_RULES_RESPONSE=$(curl -s -w "\n%{http_code}" -X GET "${BASE_URL}/api/alert-rules")

UNAUTH_RULES_STATUS=$(echo "${UNAUTH_RULES_RESPONSE}" | tail -1)

assert_status "401" "${UNAUTH_RULES_STATUS}" "Unauthenticated access to alert rules"
