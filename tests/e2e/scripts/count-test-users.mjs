#!/usr/bin/env node
// Independent check that a run left no test user behind (VEZHA-26 R3 QA-fix): counts the `r3-*`
// users in the realm through the Keycloak admin API and exits 1 when there are any. The admin
// pair comes from the environment only (VEZHA_E2E_KC_ADMIN / VEZHA_E2E_KC_ADMIN_PASSWORD, no
// default); VEZHA_E2E_KC_URL and VEZHA_E2E_KC_REALM as in fixtures/stack.ts. `--delete` removes
// the users it finds (the manual version of the sweeper). Run it after `playwright test`: global
// teardown has already run by then. Plain JavaScript on purpose: it runs without a TypeScript
// loader.

const KC_URL = process.env.VEZHA_E2E_KC_URL || 'http://localhost:8180';
const REALM = process.env.VEZHA_E2E_KC_REALM || 'vezha';
const PREFIX = 'r3-';
const user = process.env.VEZHA_E2E_KC_ADMIN;
const password = process.env.VEZHA_E2E_KC_ADMIN_PASSWORD;
if (!user || !password) {
  console.error('count-test-users: VEZHA_E2E_KC_ADMIN and VEZHA_E2E_KC_ADMIN_PASSWORD must be set (no default).');
  process.exit(2);
}

const tokenRes = await fetch(`${KC_URL}/realms/master/protocol/openid-connect/token`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
  body: new URLSearchParams({ grant_type: 'password', client_id: 'admin-cli', username: user, password }),
});
if (!tokenRes.ok) {
  console.error(`count-test-users: admin token: HTTP ${tokenRes.status}`);
  process.exit(2);
}
const auth = { Authorization: `Bearer ${(await tokenRes.json()).access_token}` };

const users = [];
for (let first = 0; ; first += 100) {
  const res = await fetch(
    `${KC_URL}/admin/realms/${REALM}/users?search=${encodeURIComponent(PREFIX)}&first=${first}&max=100`,
    { headers: auth },
  );
  if (!res.ok) {
    console.error(`count-test-users: list users: HTTP ${res.status}`);
    process.exit(2);
  }
  const page = await res.json();
  users.push(...page.filter((u) => u.username.startsWith(PREFIX)));
  if (page.length < 100) break;
}

console.log(`count-test-users: ${users.length} ${PREFIX}* user(s) in realm ${REALM}`);
for (const u of users) console.log(`  ${u.username}`);
if (process.argv.includes('--delete')) {
  for (const u of users) {
    const res = await fetch(`${KC_URL}/admin/realms/${REALM}/users/${u.id}`, { method: 'DELETE', headers: auth });
    if (res.status !== 204 && res.status !== 404) console.error(`delete ${u.username}: HTTP ${res.status}`);
  }
  console.log(`deleted ${users.length}`);
  process.exit(0);
}
process.exit(users.length > 0 ? 1 : 0);
