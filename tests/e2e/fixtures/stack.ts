import { randomBytes } from 'node:crypto';
import { chromium, expect } from '@playwright/test';
import {
  RUN_ATTRIBUTE,
  USER_EMAIL_DOMAIN,
  USER_PREFIX,
  cleanUpRun as cleanUpRunWith,
  runIdOf,
  sweepGraceMs,
  sweepStale,
  withRunAttribute,
} from './lifecycle';
import type { AdminApi, KcUserRecord } from './lifecycle';
import { createdUserIds, mask, readRunId, registerSecret, recordCreatedUser } from './secrets';

/**
 * Seeding and sign-in for specs that need a real user, cluster, server and licence
 * (VEZHA-26 R3; before it no spec logged in). Everything goes through the product's own
 * interfaces, nothing touches a database:
 *
 *  1. a user is created in Keycloak through its admin REST API, with the realm role
 *     `platform-admin` (what `issue-license` requires; the realm file
 *     `docker/keycloak/vezha-realm.json` ships no user and is not edited: the user
 *     is made at run time, its password is random per user, and global teardown deletes it);
 *  2. a browser that Playwright Test does NOT instrument (`chromium.launch()` here, so no trace,
 *     video or screenshot can hold the password or the cookies) signs in through Keycloak's real
 *     login form (Authorization Code + PKCE, the SPA's own flow) and hands back the storage state;
 *  3. the specs' browser contexts start from that storage state (no form, no password in any
 *     trace), and the seeding calls (cluster, join OTP, licence: remote control needs one, the
 *     Free level has none) go through Node's `fetch` with the same cookies and the
 *     `X-CSRF-Token` header, which Playwright never records either.
 *
 * Credentials: the Keycloak admin pair comes from the environment ONLY, there is no default in
 * source: `VEZHA_E2E_KC_ADMIN` and `VEZHA_E2E_KC_ADMIN_PASSWORD`. They are the pair the stack was
 * started with (README step 0 generates one; the docker-compose file reads the same two values from
 * `KEYCLOAK_ADMIN` / `KEYCLOAK_ADMIN_PASSWORD`, so for a compose stack export
 * `VEZHA_E2E_KC_ADMIN="$KEYCLOAK_ADMIN" VEZHA_E2E_KC_ADMIN_PASSWORD="$KEYCLOAK_ADMIN_PASSWORD"`).
 * Keycloak must be reachable from the test runner at VEZHA_E2E_KC_URL (default
 * http://localhost:8180, the same address the browser uses).
 */

export const BASE_URL = process.env.VEZHA_E2E_BASE_URL || 'http://localhost:8080';
const KC_URL = process.env.VEZHA_E2E_KC_URL || 'http://localhost:8180';
const KC_REALM = process.env.VEZHA_E2E_KC_REALM || 'vezha';
export { USER_PREFIX };

/** The Keycloak admin pair from the environment; a clear failure when it is not there. */
export function kcAdminCredentials(): { user: string; password: string } {
  const user = process.env.VEZHA_E2E_KC_ADMIN;
  const password = process.env.VEZHA_E2E_KC_ADMIN_PASSWORD;
  if (!user || !password) {
    throw new Error(
      'VEZHA_E2E_KC_ADMIN and VEZHA_E2E_KC_ADMIN_PASSWORD must be set to the Keycloak admin pair the ' +
        'stack was started with (tests/e2e/README.md, step 0: the pair is generated per stack, ' +
        'there is no default in the source).',
    );
  }
  // masked in this process, never written to the secrets file: the scan reads it from the environment
  registerSecret(password, false);
  return { user, password };
}

export interface TestUser {
  username: string;
  email: string;
  password: string;
  /** The id of the run, stored as the user's `vezha_e2e_run` attribute (the marker teardown and the sweeper go by). */
  runId: string;
}

/** A user unique to this run (a rerun against the same Keycloak never collides), random password. */
export function newTestUser(tag: string): TestUser {
  const runId = readRunId();
  if (!runId) {
    throw new Error('no run id in the state directory: global setup did not run (or VEZHA_E2E_STATE_DIR differs)');
  }
  const id = randomBytes(4).toString('hex');
  const password = `Pw-${randomBytes(18).toString('hex')}!`;
  registerSecret(password);
  return {
    username: `${USER_PREFIX}${tag}-${id}`,
    email: `${USER_PREFIX}${tag}-${id}${USER_EMAIL_DOMAIN}`,
    password,
    runId,
  };
}

async function kcAdminToken(): Promise<string> {
  const { user, password } = kcAdminCredentials();
  const res = await fetch(`${KC_URL}/realms/master/protocol/openid-connect/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'password',
      client_id: 'admin-cli',
      username: user,
      password,
    }),
  });
  if (!res.ok) {
    throw new Error(mask(`Keycloak admin token: ${res.status} ${await res.text()}`));
  }
  const token = ((await res.json()) as { access_token: string }).access_token;
  registerSecret(token);
  return token;
}

async function kcAuth(): Promise<Record<string, string>> {
  return { Authorization: `Bearer ${await kcAdminToken()}`, 'Content-Type': 'application/json' };
}

/**
 * Declare the `vezha_e2e_run` attribute in the realm's user profile when it is not declared (and
 * the realm does not keep unmanaged attributes): Keycloak 24+ drops undeclared attributes. Global
 * setup calls it once; it is idempotent and touches nothing else in the profile. A Keycloak
 * without the declarative user profile (no such endpoint) needs nothing.
 */
export async function ensureRunAttribute(): Promise<void> {
  const auth = await kcAuth();
  const url = `${KC_URL}/admin/realms/${KC_REALM}/users/profile`;
  const res = await fetch(url, { headers: auth });
  if (res.status === 404) return;
  if (!res.ok) throw new Error(mask(`Keycloak user profile: ${res.status} ${await res.text()}`));
  const { changed, profile } = withRunAttribute((await res.json()) as Parameters<typeof withRunAttribute>[0]);
  if (!changed) return;
  const put = await fetch(url, { method: 'PUT', headers: auth, body: JSON.stringify(profile) });
  if (!put.ok) throw new Error(mask(`Keycloak user profile update: ${put.status} ${await put.text()}`));
}

/**
 * Create the user in the `vezha` realm with the platform-admin realm role and the run's marker
 * attribute `vezha_e2e_run` (teardown deletes the users of the current run by it, the sweeper only
 * the users of other, older runs). The id is recorded the moment Keycloak returns it, so global
 * teardown deletes the user even when a later step of this function, or any test, fails.
 */
export async function createPlatformAdmin(user: TestUser): Promise<string> {
  const auth = await kcAuth();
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
      attributes: { [RUN_ATTRIBUTE]: [user.runId] },
      credentials: [{ type: 'password', value: user.password, temporary: false }],
    }),
  });
  if (create.status !== 201) {
    throw new Error(mask(`Keycloak create user: ${create.status} ${await create.text()}`));
  }
  const location = create.headers.get('location') ?? '';
  const userId = location.substring(location.lastIndexOf('/') + 1);
  recordCreatedUser(userId);
  // the marker is what teardown and the sweeper rely on: a Keycloak that silently dropped it is a
  // failure now (the user is recorded, so it is deleted), not a user nobody can recognise later
  const check = await fetch(`${KC_URL}/admin/realms/${KC_REALM}/users/${userId}`, { headers: auth });
  if (!check.ok) throw new Error(mask(`Keycloak read user: ${check.status} ${await check.text()}`));
  if (runIdOf((await check.json()) as KcUserRecord) !== user.runId) {
    throw new Error(
      `Keycloak did not keep the ${RUN_ATTRIBUTE} attribute of the new user: declare it in the realm's user ` +
        'profile (global setup does this for a realm that allows it) or enable unmanaged attributes.',
    );
  }
  const roleRes = await fetch(`${KC_URL}/admin/realms/${KC_REALM}/roles/platform-admin`, {
    headers: auth,
  });
  if (!roleRes.ok) {
    throw new Error(mask(`Keycloak role lookup: ${roleRes.status} ${await roleRes.text()}`));
  }
  const role = (await roleRes.json()) as { id: string; name: string };
  const map = await fetch(`${KC_URL}/admin/realms/${KC_REALM}/users/${userId}/role-mappings/realm`, {
    method: 'POST',
    headers: auth,
    body: JSON.stringify([{ id: role.id, name: role.name }]),
  });
  if (map.status !== 204) {
    throw new Error(mask(`Keycloak role mapping: ${map.status} ${await map.text()}`));
  }
  return userId;
}

/** Delete a user by id (404 is fine: already gone). */
export async function deleteUser(id: string): Promise<void> {
  const res = await fetch(`${KC_URL}/admin/realms/${KC_REALM}/users/${id}`, {
    method: 'DELETE',
    headers: await kcAuth(),
  });
  if (res.status !== 204 && res.status !== 404) {
    throw new Error(mask(`Keycloak delete user ${id}: ${res.status} ${await res.text()}`));
  }
}

/** Every user whose name starts with `r3-`, with its attributes (the lifecycle filters further). */
export async function listTestUsers(): Promise<KcUserRecord[]> {
  const auth = await kcAuth();
  const found: KcUserRecord[] = [];
  for (let first = 0; ; first += 100) {
    const res = await fetch(
      `${KC_URL}/admin/realms/${KC_REALM}/users?search=${encodeURIComponent(USER_PREFIX)}&briefRepresentation=false&first=${first}&max=100`,
      { headers: auth },
    );
    if (!res.ok) throw new Error(mask(`Keycloak list users: ${res.status} ${await res.text()}`));
    const page = (await res.json()) as KcUserRecord[];
    found.push(...page.filter((u) => u.username.startsWith(USER_PREFIX)));
    if (page.length < 100) return found;
  }
}

/** The lifecycle's view of the real Keycloak admin API. */
export const adminApi: AdminApi = { deleteUser, listTestUsers };

/**
 * Global setup's sweep: delete the suite's users of OTHER runs that are older than the grace
 * period (`VEZHA_E2E_SWEEP_GRACE_MIN`, default 30 minutes, never 0) and carry the run attribute.
 * The errors of single deletions are returned, not thrown: a leftover must not stop a new run.
 */
export async function sweepStaleUsers(runId: string, now: number): Promise<{ deleted: number; errors: string[] }> {
  return sweepStale(adminApi, { runId, now, graceMs: sweepGraceMs() });
}

/** The ids of the users this run recorded, plus its marker: what global teardown deletes. */
export async function cleanUpRun(runId: string | undefined): Promise<{ deleted: number }> {
  return cleanUpRunWith(adminApi, { runId, recordedIds: createdUserIds() });
}

export interface StorageState {
  cookies: { name: string; value: string; domain: string; path: string }[];
  origins: unknown[];
}

/**
 * Sign in through Keycloak's login form, the SPA's real flow, in a browser Playwright Test does
 * not instrument: no trace, video or screenshot of this step can exist, so neither the password
 * nor the session cookies it sets reach an artifact. Returns the storage state to start
 * contexts from.
 */
export async function signIn(user: TestUser): Promise<StorageState> {
  const browser = await chromium.launch();
  try {
    const context = await browser.newContext({ baseURL: BASE_URL, ignoreHTTPSErrors: true });
    const page = await context.newPage();
    await page.goto('/auth/login');
    await page.locator('input[name="username"]').fill(user.username);
    // NOT `.fill(password)`: the HTML report lists every Playwright action as a step whose title
    // carries the value (`Fill "<password>"`), whatever browser ran it, and the report is uploaded.
    // An `evaluate` step is titled without its arguments.
    await page.locator('input[name="password"]').evaluate((el, value) => {
      const input = el as HTMLInputElement;
      input.value = value;
      input.dispatchEvent(new Event('input', { bubbles: true }));
      input.dispatchEvent(new Event('change', { bubbles: true }));
    }, user.password);
    await page.locator('#kc-login').click();
    // back on the SPA origin, past /auth/callback
    await page.waitForURL(
      (url) => url.origin === new URL(BASE_URL).origin && !url.pathname.startsWith('/auth/'),
      { timeout: 30_000 },
    );
    const me = await page.request.get('/api/auth/me');
    expect(me.status(), 'signed in: /api/auth/me').toBe(200);
    const state = (await context.storageState()) as StorageState;
    for (const c of state.cookies) registerSecret(c.value);
    return state;
  } finally {
    await browser.close();
  }
}

/** Seeding calls with the signed-in cookies, through Node's fetch (never recorded by Playwright). */
export class ApiClient {
  private readonly cookie: string;
  private readonly csrf: string;

  constructor(state: StorageState) {
    this.cookie = state.cookies.map((c) => `${c.name}=${c.value}`).join('; ');
    const csrf = state.cookies.find((c) => c.name === 'csrf_token');
    if (!csrf) throw new Error('no csrf_token cookie: not signed in');
    this.csrf = csrf.value;
  }

  private async call<T>(method: string, path: string, data?: unknown): Promise<T> {
    const res = await fetch(`${BASE_URL}${path}`, {
      method,
      headers: {
        Cookie: this.cookie,
        'X-CSRF-Token': this.csrf,
        ...(data !== undefined ? { 'Content-Type': 'application/json' } : {}),
      },
      body: data !== undefined ? JSON.stringify(data) : undefined,
    });
    const text = await res.text();
    if (!res.ok) throw new Error(mask(`${method} ${path}: ${res.status} ${text}`));
    return (text ? JSON.parse(text) : undefined) as T;
  }

  post<T = unknown>(path: string, data: unknown): Promise<T> {
    return this.call<T>('POST', path, data);
  }

  get<T = unknown>(path: string): Promise<T> {
    return this.call<T>('GET', path);
  }
}

export interface ServerRow {
  id: string;
  os?: string | null;
  hostname?: string | null;
  hasGui?: boolean;
}

/** A cluster owned by the signed-in user. */
export async function createCluster(api: ApiClient, name: string): Promise<string> {
  const cluster = await api.post<{ id: string }>('/api/clusters', { name });
  return cluster.id;
}

/** A one-time join code for the cluster (every agent that joins needs its own). */
export async function generateOtp(api: ApiClient, clusterId: string): Promise<string> {
  const otp = await api.post<{ otp: string }>(`/api/clusters/${clusterId}/servers/generate-otp`, {});
  registerSecret(otp.otp);
  return otp.otp;
}

/** Wait until the server with this id is listed (the agent's Hello registered it). */
export async function waitForServer(
  api: ApiClient,
  clusterId: string,
  serverId: string,
): Promise<ServerRow> {
  let found: ServerRow | undefined;
  await expect
    .poll(
      async () => {
        const rows = await api.get<ServerRow[]>(`/api/clusters/${clusterId}/servers`);
        found = rows.find((r) => r.id === serverId);
        return found?.os ?? '';
      },
      { message: `server ${serverId} listed with its OS`, timeout: 30_000 },
    )
    .not.toBe('');
  return found as ServerRow;
}

/** Give the server a licence of the first paid level, valid now (remote control needs one). */
export async function issueLicense(api: ApiClient, serverId: string): Promise<void> {
  const year = new Date().getUTCFullYear();
  await api.post(`/api/platform-admin/servers/${serverId}/issue-license`, {
    level: 'Level360',
    startDate: `${year - 1}-01-01`,
    endDate: `${year + 5}-12-31`,
  });
}
