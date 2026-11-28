// Keycloak (users and access tokens), the product's REST API and a plain HTTP client of `/mcp`.
// Everything is Node's own `fetch`; nothing here is a test of its own.
import { randomBytes } from 'node:crypto';

export const NAMES = {
  kc: process.env.E2E_KC_URL || 'http://localhost:8180',
  api: process.env.E2E_API_URL || 'http://localhost:8080',
  apiOff: process.env.E2E_API_OFF_URL || 'http://localhost:8081',
};

const form = (data) => new URLSearchParams(data);
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };

async function body(res) {
  const text = await res.text();
  let parsed;
  try {
    parsed = text === '' ? undefined : JSON.parse(text);
  } catch {
    parsed = undefined;
  }
  return { status: res.status, headers: res.headers, text, json: parsed };
}

// ---- Keycloak ----------------------------------------------------------------------------------

export class Keycloak {
  constructor({ url = NAMES.kc, realm = 'vezha', clientId = 'vezha-api', adminUser, adminPassword }) {
    Object.assign(this, { url, realm, clientId, adminUser, adminPassword });
    this.tokens = new Map();
  }

  async adminHeaders() {
    const res = await fetch(`${this.url}/realms/master/protocol/openid-connect/token`, {
      method: 'POST',
      headers: FORM,
      body: form({ grant_type: 'password', client_id: 'admin-cli', username: this.adminUser, password: this.adminPassword }),
    });
    if (!res.ok) throw new Error(`Keycloak admin token: ${res.status}`);
    return { authorization: `Bearer ${(await res.json()).access_token}`, 'content-type': 'application/json' };
  }

  /** A user with a random password, e-mail verified, with the realm roles named (none by default). */
  async createUser(tag, { realmRoles = [] } = {}) {
    const id = randomBytes(4).toString('hex');
    const user = {
      username: `a7-${tag}-${id}`,
      email: `a7-${tag}-${id}@example.test`,
      password: `Pw-${randomBytes(16).toString('hex')}!`,
    };
    const headers = await this.adminHeaders();
    const res = await fetch(`${this.url}/admin/realms/${this.realm}/users`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        username: user.username,
        email: user.email,
        firstName: 'A7',
        lastName: tag,
        enabled: true,
        emailVerified: true,
        credentials: [{ type: 'password', value: user.password, temporary: false }],
      }),
    });
    if (res.status !== 201) throw new Error(`Keycloak create user: ${res.status} ${await res.text()}`);
    const kcId = res.headers.get('location').split('/').pop();
    for (const name of realmRoles) {
      const role = await (await fetch(`${this.url}/admin/realms/${this.realm}/roles/${name}`, { headers })).json();
      const map = await fetch(`${this.url}/admin/realms/${this.realm}/users/${kcId}/role-mappings/realm`, {
        method: 'POST',
        headers,
        body: JSON.stringify([{ id: role.id, name: role.name }]),
      });
      if (map.status !== 204) throw new Error(`Keycloak role mapping ${name}: ${map.status}`);
    }
    return user;
  }

  /** A fresh access token (cached for a minute: they live for five). */
  async bearer(user) {
    const cached = this.tokens.get(user.username);
    if (cached && cached.at > Date.now() - 60_000) return cached.token;
    const res = await fetch(`${this.url}/realms/${this.realm}/protocol/openid-connect/token`, {
      method: 'POST',
      headers: FORM,
      body: form({
        grant_type: 'password',
        client_id: this.clientId,
        username: user.username,
        password: user.password,
        scope: 'openid email profile',
      }),
    });
    if (!res.ok) throw new Error(`Keycloak token for ${user.username}: ${res.status}`);
    const token = (await res.json()).access_token;
    this.tokens.set(user.username, { token, at: Date.now() });
    return token;
  }
}

// ---- the product's REST API --------------------------------------------------------------------

export class Rest {
  constructor(base, keycloak) {
    this.base = base;
    this.keycloak = keycloak;
  }

  async as(user, method, path, data) {
    const res = await fetch(`${this.base}${path}`, {
      method,
      headers: {
        authorization: `Bearer ${await this.keycloak.bearer(user)}`,
        ...(data !== undefined ? { 'content-type': 'application/json' } : {}),
      },
      body: data !== undefined ? JSON.stringify(data) : undefined,
    });
    return body(res);
  }

  /** `as`, and a failure for any status the caller did not expect (default: a 2xx). */
  async ok(user, method, path, data, expected) {
    const res = await this.as(user, method, path, data);
    const fine = expected ? expected.includes(res.status) : res.status >= 200 && res.status < 300;
    if (!fine) throw new Error(`${method} ${path}: ${res.status} ${res.text.slice(0, 300)}`);
    return res;
  }
}

// ---- /mcp ---------------------------------------------------------------------------------------

export const LEGACY_VERSION = '2025-06-18';
export const MODERN_VERSION = '2026-07-28';

/**
 * A plain HTTP client of the endpoint. `era` picks the protocol: `legacy` does the `initialize` of
 * 2025-06-18 and then sends the version header; `modern` is the stateless 2026-07-28 (no handshake,
 * the version in the header and in `_meta`, `Mcp-Method` and `Mcp-Name`).
 *
 * Every response text is recorded in `seen` (a list shared by the suite) so the planted-secret check
 * can say exactly which answers carried the secret.
 */
export class McpHttp {
  constructor({ base = NAMES.api, token, era = 'modern', seen = [], label = '' }) {
    Object.assign(this, { base, token, era, seen, label });
    this.counter = 0;
  }

  headers(method, name) {
    const headers = {
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
    };
    if (this.token !== undefined) headers.authorization = `Bearer ${this.token}`;
    if (this.era === 'modern') {
      headers['mcp-protocol-version'] = MODERN_VERSION;
      headers['mcp-method'] = method;
      if (name) headers['mcp-name'] = name;
    } else if (this.initialized) {
      headers['mcp-protocol-version'] = LEGACY_VERSION;
    }
    return headers;
  }

  payload(method, params) {
    const withMeta =
      this.era === 'modern'
        ? { ...params, _meta: { 'io.modelcontextprotocol/protocolVersion': MODERN_VERSION, 'io.modelcontextprotocol/clientInfo': { name: 'vezha-e2e', version: '1' }, 'io.modelcontextprotocol/clientCapabilities': {} } }
        : params;
    return { jsonrpc: '2.0', id: ++this.counter, method, params: withMeta };
  }

  /** One JSON-RPC request. `signal` lets a test hang up. */
  async rpc(method, params = {}, { name, signal, headers: extra } = {}) {
    const res = await fetch(`${this.base}/mcp`, {
      method: 'POST',
      headers: { ...this.headers(method, name), ...extra },
      body: JSON.stringify(this.payload(method, params)),
      signal,
    });
    const answer = await body(res);
    this.seen.push({ label: this.label, method, params, status: answer.status, text: answer.text });
    return answer;
  }

  async initialize() {
    const answer = await this.rpc('initialize', {
      protocolVersion: LEGACY_VERSION,
      capabilities: {},
      clientInfo: { name: 'vezha-e2e', version: '1' },
    });
    this.initialized = answer.status === 200;
    return answer;
  }

  /** tools/call, with the fields a test reads pulled out of the result. */
  async tool(name, args = {}, options = {}) {
    // the AGENT paces itself (40 commands burst, 20 a second): a burst of the suite's own can meet its
    // `mcp_fs_busy`, which is retryable by design; try again a few times before judging
    let answer;
    for (let attempt = 0; ; attempt++) {
      answer = await this.rpc('tools/call', { name, arguments: args }, { name, ...options });
      if (options.noRetry || answer.json?.result?.structuredContent?.error?.code !== 'mcp_fs_busy' || attempt >= 30) break;
      await new Promise((r) => setTimeout(r, 150));
    }
    const result = answer.json?.result;
    return {
      ...answer,
      isError: result?.isError,
      data: result?.structuredContent,
      code: result?.structuredContent?.error?.code,
      content: result?.content,
    };
  }
}
