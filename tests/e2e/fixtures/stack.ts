import { randomBytes } from 'node:crypto';
import { APIRequestContext, BrowserContext, Page, expect } from '@playwright/test';

/**
 * Seeding and sign-in for specs that need a real user, cluster, server and licence
 * (VEZHA-26 R3; before it no spec logged in). Everything goes through the product's own
 * interfaces, nothing touches a database:
 *
 *  1. a user is created in Keycloak through its admin REST API, with the realm role
 *     `platform-admin` (what `issue-license` requires; the realm file
 *     `docker/keycloak/vezha-realm.json` ships no user and is not edited: the user
 *     is made at run time and is unique per run);
 *  2. the browser signs in through Keycloak's real login form (Authorization Code +
 *     PKCE, the SPA's own flow), which sets the HttpOnly cookies;
 *  3. with those cookies (plus the `X-CSRF-Token` header the CSRF guard wants) the
 *     cluster is created, a join OTP is generated, the mock agent enrols with it, and
 *     the server gets a licence (remote control needs one, the Free level has none).
 *
 * The Keycloak admin credentials are the bootstrap pair of README step 5
 * (`KC_BOOTSTRAP_ADMIN_USERNAME`/`PASSWORD`); the defaults are the README's throwaway
 * test values, override them with VEZHA_E2E_KC_ADMIN / VEZHA_E2E_KC_ADMIN_PASSWORD.
 * Keycloak must be reachable from the test runner at VEZHA_E2E_KC_URL (default
 * http://localhost:8180, the same address the browser uses).
 */

export const BASE_URL = process.env.VEZHA_E2E_BASE_URL || 'http://localhost:8080';
const KC_URL = process.env.VEZHA_E2E_KC_URL || 'http://localhost:8180';
const KC_REALM = process.env.VEZHA_E2E_KC_REALM || 'vezha';
const KC_ADMIN = process.env.VEZHA_E2E_KC_ADMIN || 'e2e';
const KC_ADMIN_PASSWORD = process.env.VEZHA_E2E_KC_ADMIN_PASSWORD || 'e2e-test-only';

export interface TestUser {
  username: string;
  email: string;
  password: string;
}

/** A user unique to this run (a rerun against the same Keycloak never collides). */
export function newTestUser(tag: string): TestUser {
  const id = randomBytes(4).toString('hex');
  return {
    username: `r3-${tag}-${id}`,
    email: `r3-${tag}-${id}@example.test`,
    password: `Pw-${randomBytes(6).toString('hex')}!`,
  };
}

async function kcAdminToken(): Promise<string> {
  const res = await fetch(`${KC_URL}/realms/master/protocol/openid-connect/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'password',
      client_id: 'admin-cli',
      username: KC_ADMIN,
      password: KC_ADMIN_PASSWORD,
    }),
  });
  if (!res.ok) {
    throw new Error(`Keycloak admin token: ${res.status} ${await res.text()}`);
  }
  return ((await res.json()) as { access_token: string }).access_token;
}

/** Create the user in the `vezha` realm and give it the platform-admin realm role. */
export async function createPlatformAdmin(user: TestUser): Promise<void> {
  const token = await kcAdminToken();
  const auth = { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' };
  const create = await fetch(`${KC_URL}/admin/realms/${KC_REALM}/users`, {
    method: 'POST',
    headers: auth,
    body: JSON.stringify({
      username: user.username,
      email: user.email,
      firstName: 'R3',
      lastName: 'Test',
      enabled: true,
      emailVerified: true,
      requiredActions: [],
      credentials: [{ type: 'password', value: user.password, temporary: false }],
    }),
  });
  if (create.status !== 201) {
    throw new Error(`Keycloak create user: ${create.status} ${await create.text()}`);
  }
  const location = create.headers.get('location') ?? '';
  const userId = location.substring(location.lastIndexOf('/') + 1);
  const roleRes = await fetch(
    `${KC_URL}/admin/realms/${KC_REALM}/roles/platform-admin`,
    { headers: auth },
  );
  if (!roleRes.ok) {
    throw new Error(`Keycloak role lookup: ${roleRes.status} ${await roleRes.text()}`);
  }
  const role = (await roleRes.json()) as { id: string; name: string };
  const map = await fetch(
    `${KC_URL}/admin/realms/${KC_REALM}/users/${userId}/role-mappings/realm`,
    {
      method: 'POST',
      headers: auth,
      body: JSON.stringify([{ id: role.id, name: role.name }]),
    },
  );
  if (map.status !== 204) {
    throw new Error(`Keycloak role mapping: ${map.status} ${await map.text()}`);
  }
}

/**
 * Sign in through Keycloak's login form, the SPA's real flow. Ends on an SPA page past the
 * callback with the auth cookies set.
 */
export async function loginViaKeycloak(page: Page, user: TestUser): Promise<void> {
  await page.goto('/auth/login');
  await page.locator('input[name="username"]').fill(user.username);
  await page.locator('input[name="password"]').fill(user.password);
  await page.locator('#kc-login').click();
  // back on the SPA origin, past /auth/callback
  await page.waitForURL(
    (url) => url.origin === new URL(BASE_URL).origin && !url.pathname.startsWith('/auth/'),
    { timeout: 30_000 },
  );
  const me = await page.request.get('/api/auth/me');
  expect(me.status(), 'signed in: /api/auth/me').toBe(200);
}

async function csrfHeader(context: BrowserContext): Promise<Record<string, string>> {
  const cookies = await context.cookies(BASE_URL);
  const csrf = cookies.find((c) => c.name === 'csrf_token');
  if (!csrf) throw new Error('no csrf_token cookie: not signed in');
  return { 'X-CSRF-Token': csrf.value };
}

export async function apiPost<T = unknown>(
  context: BrowserContext,
  path: string,
  data: unknown,
): Promise<T> {
  const res = await context.request.post(path, {
    data,
    headers: await csrfHeader(context),
  });
  if (!res.ok()) {
    throw new Error(`POST ${path}: ${res.status()} ${await res.text()}`);
  }
  const text = await res.text();
  return (text ? JSON.parse(text) : undefined) as T;
}

export async function apiGet<T = unknown>(request: APIRequestContext, path: string): Promise<T> {
  const res = await request.get(path);
  if (!res.ok()) {
    throw new Error(`GET ${path}: ${res.status()} ${await res.text()}`);
  }
  return (await res.json()) as T;
}

export interface ServerRow {
  id: string;
  os?: string | null;
  hostname?: string | null;
  hasGui?: boolean;
}

/** A cluster owned by the signed-in user. */
export async function createCluster(context: BrowserContext, name: string): Promise<string> {
  const cluster = await apiPost<{ id: string }>(context, '/api/clusters', { name });
  return cluster.id;
}

/** A one-time join code for the cluster (every agent that joins needs its own). */
export async function generateOtp(context: BrowserContext, clusterId: string): Promise<string> {
  const otp = await apiPost<{ otp: string }>(
    context,
    `/api/clusters/${clusterId}/servers/generate-otp`,
    {},
  );
  return otp.otp;
}

/** Wait until the server with this id is listed (the agent's Hello registered it). */
export async function waitForServer(
  context: BrowserContext,
  clusterId: string,
  serverId: string,
): Promise<ServerRow> {
  let found: ServerRow | undefined;
  await expect
    .poll(
      async () => {
        const rows = await apiGet<ServerRow[]>(context.request, `/api/clusters/${clusterId}/servers`);
        found = rows.find((r) => r.id === serverId);
        return found?.os ?? '';
      },
      { message: `server ${serverId} listed with its OS`, timeout: 30_000 },
    )
    .not.toBe('');
  return found as ServerRow;
}

/** Give the server a licence of the first paid level, valid now (remote control needs one). */
export async function issueLicense(context: BrowserContext, serverId: string): Promise<void> {
  const year = new Date().getUTCFullYear();
  await apiPost(context, `/api/platform-admin/servers/${serverId}/issue-license`, {
    level: 'Level360',
    startDate: `${year - 1}-01-01`,
    endDate: `${year + 5}-12-31`,
  });
}
