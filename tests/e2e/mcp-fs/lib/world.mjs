// The world the groups run in: the users, the cluster, the five enrolled agents, the settings of their
// servers, and a few helpers every group uses. Built once, at the start of the run, through the
// product's own interfaces only: Keycloak's admin API for the users, the REST API for everything
// else, the agent's own `join` command for the enrolment. No SQL writes anywhere.
import { randomBytes, createHash } from 'node:crypto';
import { Keycloak, Rest, McpHttp, NAMES } from './http.mjs';
import { NatsTap } from './nats.mjs';
import { exec, sh, restart, PREFIX as P } from './docker.mjs';

export const SECRETS = {
  content: process.env.E2E_SECRET_CONTENT,
  name: process.env.E2E_SECRET_NAME,
};
export const OUT_DIR = process.env.E2E_OUT_DIR || '/work/out';

/** The agents of the stack: where each one's gRPC stream goes and what its host policy says. */
export const AGENTS = {
  main: { ingress: `http://${P}-api:5002`, roots: ['/srv/mcp'] },
  narrow: { ingress: `http://${P}-api:5002`, roots: ['/srv/mcp/pub'] },
  nocap: { ingress: `http://${P}-api:5002`, roots: null }, // no [mcp_fs] table at all
  live: { ingress: `http://${P}-api:5002`, roots: ['/srv/mcp'] },
  relay: { ingress: `http://${P}-ingress:5003`, roots: ['/srv/mcp'] }, // another node: reached over NATS
};

export const sha256 = (data) => createHash('sha256').update(data).digest('hex');
export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** Polls `fn` until it returns something truthy; throws with `what` after `ms`. */
export async function until(what, fn, { ms = 30_000, every = 300 } = {}) {
  const end = Date.now() + ms;
  let last;
  for (;;) {
    try {
      last = await fn();
      if (last) return last;
    } catch (err) {
      last = err;
    }
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}${last instanceof Error ? `: ${last.message}` : ''}`);
    await sleep(every);
  }
}

async function enrol(world, key) {
  const agent = AGENTS[key];
  const container = `${P}-agent-${key}`;
  const otp = (await world.rest.ok(world.owner, 'POST', `/api/clusters/${world.cluster}/servers/generate-otp`, {})).json.otp;
  const join = await exec(
    container,
    ['vezha-agent', 'join', '--cluster-id', world.cluster, '--endpoint', `http://${P}-enroll:5001`, '--ingress-endpoint', agent.ingress, '--allow-insecure-transport'],
    { env: [`VEZHA_OTP=${otp}`] },
  );
  if (join.code !== 0) throw new Error(`join of ${key} failed (${join.code})`);
  const serverId = (await sh(container, "sed -n 's/^server_id = \"\\(.*\\)\"$/\\1/p' /etc/vezha/agent.toml")).trim();
  if (!/^[0-9a-f-]{36}$/.test(serverId)) throw new Error(`no server id for ${key}`);
  if (agent.roots) {
    const roots = agent.roots.map((r) => `"${r}"`).join(', ');
    await sh(container, `printf '\\n[mcp_fs]\\nenabled = true\\nroots = [${roots}]\\n' >> /etc/vezha/agent.toml`);
  }
  // the container waits for this file before it starts the agent; one that already ran (a second run
  // of the suite against the same stack, a development loop) is restarted so it runs the new identity
  const ran = (await exec(container, ['test', '-e', '/run/e2e-ready'])).code === 0;
  await sh(container, 'touch /run/e2e-ready');
  if (ran) await restart(container);
  return { key, container, id: serverId };
}

export async function buildWorld() {
  const kc = new Keycloak({ adminUser: process.env.E2E_KC_ADMIN, adminPassword: process.env.E2E_KC_ADMIN_PASSWORD });
  const rest = new Rest(NAMES.api, kc);
  const world = install({ kc, rest, seen: [], minted: [], servers: {}, secrets: SECRETS, started: Date.now() });

  world.tap = new NatsTap({
    host: process.env.E2E_NATS_HOST,
    needles: [
      { name: 'content', value: SECRETS.content },
      { name: 'name', value: SECRETS.name },
    ],
    dumpPath: `${OUT_DIR}/nats-payloads.bin`,
  });
  await world.tap.start();

  // three people: the owner, and two who are made Admin members (their tokens die when they are demoted / removed)
  world.owner = await kc.createUser('owner');
  world.adminB = await kc.createUser('adminb');
  world.adminC = await kc.createUser('adminc');
  // MCP needs a licence of 720 or Total on the server (the first server of an account has one; the others are
  // licensed through the platform-admin route), so a platform admin exists to issue them
  world.padmin = await kc.createUser('padmin', { realmRoles: ['platform-admin'] });
  for (const user of [world.owner, world.adminB, world.adminC, world.padmin]) {
    user.id = (await rest.ok(user, 'GET', '/api/auth/me')).json.id; // the first sign-in creates the account
  }
  world.cluster = (await rest.ok(world.owner, 'POST', '/api/clusters', { name: `a7-${randomBytes(3).toString('hex')}` })).json.id;
  for (const user of [world.adminB, world.adminC]) {
    await rest.ok(world.owner, 'POST', `/api/clusters/${world.cluster}/members`, { email: user.email, role: 'Admin' });
  }

  for (const key of Object.keys(AGENTS)) world.servers[key] = await enrol(world, key);

  // every server is read-only for MCP with the cloud root /srv/mcp (the narrow one's host policy narrows it further)
  for (const server of Object.values(world.servers)) {
    // connected = its Hello registered the host (os is set); a capable one also has the capability on record
    await until(`the agent ${server.key} to connect`, async () => {
      const list = await rest.as(world.owner, 'GET', `/api/clusters/${world.cluster}/servers`);
      const row = list.json?.find?.((s) => s.id === server.id);
      if (!row?.os) return false;
      const settings = await rest.as(world.owner, 'GET', `/api/clusters/${world.cluster}/servers/${server.id}/mcp`);
      return settings.json?.agentCapable === (AGENTS[server.key].roots !== null);
    }, { ms: 60_000, every: 500 });
    const list = (await rest.ok(world.owner, 'GET', `/api/clusters/${world.cluster}/servers`)).json;
    if (list.find((s) => s.id === server.id).effectiveLicenseLevel !== 'Total') {
      const year = new Date().getUTCFullYear();
      await rest.ok(world.padmin, 'POST', `/api/platform-admin/servers/${server.id}/issue-license`, {
        level: 'Total',
        startDate: `${year - 1}-01-01`,
        endDate: `${year + 5}-12-31`,
      });
    }
    await world.setSettings(server.key, { mode: 'read', roots: ['/srv/mcp'] });
  }
  return world;
}

/** Shared helpers, installed on the world object by `buildWorld`'s caller (they use its fields). */
export function install(world) {
  const { rest } = world;
  const mcpPath = (key) => `/api/clusters/${world.cluster}/servers/${world.servers[key].id}/mcp`;

  world.id = (key) => world.servers[key].id;
  world.setSettings = async (key, body) => (await rest.ok(world.owner, 'PUT', mcpPath(key), body)).json;
  world.getSettings = async (key) => (await rest.ok(world.owner, 'GET', mcpPath(key))).json;
  world.probe = async (key) => (await rest.as(world.owner, 'GET', `${mcpPath(key)}/probe`)).json;

  /** Mints a token as `user` (the owner by default). `serverKeys` default to every server. */
  world.mint = async ({ name, serverKeys = Object.keys(world.servers), ttl = 3600, user = world.owner } = {}) => {
    const body = { name, serverIds: serverKeys.map((k) => world.servers[k].id), expiresInSeconds: ttl };
    const res = await rest.ok(user, 'POST', `/api/clusters/${world.cluster}/mcp/tokens`, body);
    world.minted.push(res.json.token); // every token of the run: the scan looks for each of them in every log
    return { ...res.json, headers: res.headers };
  };
  world.revoke = (token) => rest.ok(world.owner, 'DELETE', `/api/clusters/${world.cluster}/mcp/tokens/${token.id}`, undefined, [204]);
  world.client = (token, era = 'modern', base) => new McpHttp({ base, token: token?.token ?? token, era, seen: world.seen, label: token?.name ?? '' });

  /** Every row of the cluster's audit log (newest first), all pages. */
  world.audit = async () => {
    const rows = [];
    for (let page = 1; ; page++) {
      const res = await rest.ok(world.owner, 'GET', `/api/clusters/${world.cluster}/audit?page=${page}&pageSize=100`);
      rows.push(...res.json.items);
      if (rows.length >= res.json.total || res.json.items.length === 0) return rows;
    }
  };
  /** The MCP call rows of one token (by the name it was minted with), oldest first. */
  world.callRows = async (name) =>
    (await world.audit())
      .filter((r) => r.actorType === 'McpToken' && r.metadata?.tokenName === name)
      .reverse();

  /** The truth about a file, from the agent's own container (not from the product under test). */
  world.truth = async (key, path) => {
    const out = await sh(world.servers[key].container, `sha256sum '${path}' | cut -d' ' -f1; stat -c %s '${path}'`);
    const [sha, size] = out.trim().split('\n');
    return { sha, size: Number(size) };
  };
  world.fileBytes = async (key, path) => {
    const b64 = await sh(world.servers[key].container, `base64 -w0 '${path}'`);
    return Buffer.from(b64.trim(), 'base64');
  };
  return world;
}

/**
 * Reads a whole file through `read_file`, following `next_offset` until `eof`, and returns the bytes as
 * the client received them plus every chunk's envelope. `encoding` is `text` (UTF-8) or `base64`.
 */
export async function readWhole(client, serverId, path, { encoding = 'text', length } = {}) {
  const chunks = [];
  const parts = [];
  let offset = 0;
  for (let i = 0; i < 400; i++) {
    const args = { server_id: serverId, path, offset, encoding, ...(length ? { length } : {}) };
    const res = await client.tool('read_file', args);
    if (res.isError) return { error: res.code, res, chunks };
    const data = res.data;
    chunks.push(data);
    parts.push(encoding === 'base64' ? Buffer.from(data.content, 'base64') : Buffer.from(data.content, 'utf8'));
    if (data.eof) return { bytes: Buffer.concat(parts), chunks };
    if (!(data.next_offset > offset)) throw new Error(`no progress at offset ${offset} of ${path}`);
    offset = data.next_offset;
  }
  throw new Error(`more than 400 chunks for ${path}`);
}
