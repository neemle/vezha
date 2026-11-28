// Group 4: the life of a token and of the switches around it, all against the real stack: credentials,
// expiry, revoke (mid-session and mid-call), demotion and removal of the minting member, the server's mode
// and the platform kill switch (a second backend with MCP_ENABLED unset).
import { it, before } from 'node:test';
import assert from 'node:assert/strict';
import { NAMES, McpHttp } from '../../lib/http.mjs';
import { pause, unpause } from '../../lib/docker.mjs';
import { sleep, until } from '../../lib/world.mjs';

export function lifecycle(world, expiring) {
  let main;
  before(() => {
    main = world.id('main');
  });
  const readHello = (client, server = main) => client.tool('read_file', { server_id: server, path: '/srv/mcp/data/hello.txt' });

  it('no credential, a garbage one, and a Keycloak access token are all 401 with WWW-Authenticate, and run nothing', async () => {
    const keycloakJwt = await world.kc.bearer(world.owner);
    for (const token of [undefined, 'vzm_' + 'A'.repeat(43), 'not-a-token', keycloakJwt]) {
      const res = await new McpHttp({ token, era: 'modern', seen: world.seen }).rpc('tools/list');
      assert.equal(res.status, 401, `${String(token).slice(0, 12)}: ${res.text.slice(0, 200)}`);
      assert.match(res.headers.get('www-authenticate') ?? '', /^Bearer/i);
    }
  });

  it('an MCP token is no credential on the REST API, and a signed-in user is no credential on /mcp', async () => {
    const token = await world.mint({ name: 'rest-misuse' });
    const res = await fetch(`${NAMES.api}/api/clusters`, { headers: { authorization: `Bearer ${token.token}` } });
    assert.equal(res.status, 401);
    const cookie = await new McpHttp({ token: undefined, era: 'modern', seen: world.seen }).rpc('tools/list', {}, { headers: { cookie: 'access_token=anything; session=x' } });
    assert.equal(cookie.status, 401, 'the cookie is never read as a credential');
  });

  it('the minting response is shown once, uncached, and the list never shows the token again', async () => {
    const token = await world.mint({ name: 'shown-once' });
    assert.match(token.token, /^vzm_[A-Za-z0-9_-]{30,}$/);
    assert.equal(token.headers.get('cache-control'), 'no-store');
    const list = (await world.rest.ok(world.owner, 'GET', `/api/clusters/${world.cluster}/mcp/tokens`)).json;
    const text = JSON.stringify(list);
    assert.ok(!text.includes(token.token), 'the list does not carry the token');
    assert.ok(text.includes(token.prefix), 'only its prefix');
  });

  it('every call goes through the whole decision: a server switched to mode off is refused at the next call, and back on it is served', async () => {
    const client = world.client(await world.mint({ name: 'killswitch' }), 'modern');
    assert.equal((await readHello(client)).isError, false);
    await world.setSettings('main', { mode: 'off' });
    try {
      const off = await readHello(client);
      assert.equal(off.isError, true);
      assert.equal(off.code, 'mode_off', off.text.slice(0, 200));
      const listed = await client.tool('list_servers');
      assert.ok(!listed.data.servers.some((s) => s.server_id === main), 'and it is not listed');
    } finally {
      await world.setSettings('main', { mode: 'read' });
    }
    assert.equal((await readHello(client)).isError, false, 'the same token, served again');
  });

  it('the platform kill switch: a backend with MCP_ENABLED unset answers /mcp with the bare 404 of an unknown path, valid token or not', async () => {
    const token = await world.mint({ name: 'platform-off' });
    const off = (path, init = {}) => fetch(`${NAMES.apiOff}${path}`, { method: 'POST', ...init });
    const unknown = await off('/mcp/nope');
    assert.equal(unknown.status, 404);
    const unknownBody = await unknown.text();
    assert.equal(unknownBody, '');
    for (const [method, path, headers] of [
      ['POST', '/mcp', { authorization: `Bearer ${token.token}`, 'content-type': 'application/json' }],
      ['POST', '/mcp', {}],
      ['GET', '/mcp', {}],
      ['PUT', '/mcp', {}],
      ['POST', '/mcp/', {}],
      ['POST', '/mcp?x=1', {}],
    ]) {
      const res = await fetch(`${NAMES.apiOff}${path}`, { method, headers, body: method === 'GET' ? undefined : '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' });
      assert.equal(res.status, 404, `${method} ${path}`);
      assert.equal(await res.text(), unknownBody, `${method} ${path}: the body of an unknown path`);
      assert.equal(res.headers.get('allow'), null, 'no Allow header: nothing says the endpoint exists');
      assert.equal(res.headers.get('www-authenticate'), null);
    }
    // the same token is fine on the backend where MCP is on
    assert.equal((await readHello(world.client(token, 'modern'))).isError, false);
  });

  it('the platform kill switch also closes the administration routes (404 with the MCP-disabled code), for a signed-in owner', async () => {
    const bearer = await world.kc.bearer(world.owner);
    const headers = { authorization: `Bearer ${bearer}`, 'content-type': 'application/json' };
    for (const [method, path, body] of [
      ['GET', `/api/clusters/${world.cluster}/mcp/tokens`],
      ['POST', `/api/clusters/${world.cluster}/mcp/tokens`, { name: 'x', serverIds: [main] }],
      ['GET', `/api/clusters/${world.cluster}/servers/${main}/mcp`],
      ['POST', `/api/clusters/${world.cluster}/mcp/revoke-all`, {}],
    ]) {
      const res = await fetch(`${NAMES.apiOff}${path}`, { method, headers, body: body ? JSON.stringify(body) : undefined });
      assert.equal(res.status, 404, `${method} ${path}`);
    }
  });

  it('REVOKE MID-SESSION (legacy era): initialize, list, call, revoke, and the very next call is refused', async () => {
    const token = await world.mint({ name: 'revoke-session' });
    const client = world.client(token, 'legacy');
    assert.equal((await client.initialize()).status, 200);
    assert.equal((await client.rpc('tools/list')).status, 200);
    assert.equal((await readHello(client)).isError, false);
    await world.revoke(token);
    for (const res of [await client.rpc('tools/list'), await readHello(client), await client.rpc('ping')]) {
      assert.equal(res.status, 401, res.text.slice(0, 200));
      assert.ok(!res.text.includes('hello vezha'));
    }
    await world.revoke(token); // revoking again is not an error
  });

  it('REVOKE MID-CALL: a token revoked while the agent is still reading gets no bytes (the decision is made again before the answer is handed over)', async () => {
    const token = await world.mint({ name: 'revoke-midcall' });
    const client = world.client(token, 'modern');
    assert.equal((await readHello(client, world.id('live'))).isError, false);
    await pause(world.servers.live.container); // the agent cannot answer while the token is revoked
    let pending;
    try {
      pending = readHello(client, world.id('live'));
      await sleep(600);
      await world.revoke(token);
    } finally {
      await unpause(world.servers.live.container);
    }
    const res = await pending;
    assert.ok(!res.text.includes('hello vezha'), `no bytes: ${res.text.slice(0, 300)}`);
    assert.ok(res.status === 401 || res.isError, `${res.status} ${res.text.slice(0, 200)}`);
    const rows = await until('the call row to be final', async () => {
      const found = (await world.callRows('revoke-midcall')).filter((r) => r.metadata.tool === 'read_file');
      return found.length >= 2 && found.every((r) => r.metadata.status !== 'started') && found;
    });
    assert.equal(rows.at(-1).metadata.status, 'denied', JSON.stringify(rows.at(-1).metadata));
    assert.equal(rows.at(-1).metadata.sha256, undefined, 'a denied row carries no hash');
  });

  it('REVOKE ALL: every token of the cluster stops, the count is reported, the others of other clusters are not ours to see', async () => {
    const tokens = [await world.mint({ name: 'ra-1' }), await world.mint({ name: 'ra-2' })];
    for (const t of tokens) assert.equal((await readHello(world.client(t))).isError, false);
    const res = await world.rest.ok(world.owner, 'POST', `/api/clusters/${world.cluster}/mcp/revoke-all`, {});
    assert.ok(res.json.revoked >= 2);
    for (const t of tokens) assert.equal((await readHello(world.client(t))).status, 401);
  });

  it('DEMOTION: a member who minted a token is demoted below Admin and the token dies at the next call; the owner\'s own token does not', async () => {
    const ownerToken = world.client(await world.mint({ name: 'owner-survives' }), 'modern');
    const bToken = await world.mint({ name: 'by-admin-b', user: world.adminB });
    const client = world.client(bToken, 'modern');
    assert.equal((await readHello(client)).isError, false, 'an Admin member may mint and use a token');
    await world.rest.ok(world.owner, 'PUT', `/api/clusters/${world.cluster}/members/${world.adminB.id}`, { role: 'Viewer' });
    const res = await readHello(client);
    assert.equal(res.status, 401, res.text.slice(0, 300));
    assert.ok(!res.text.includes('hello vezha'));
    const list = (await world.rest.ok(world.owner, 'GET', `/api/clusters/${world.cluster}/mcp/tokens`)).json;
    const row = (list.tokens ?? list.items ?? list).find((t) => t.id === bToken.id);
    assert.ok(row, 'the token is still listed');
    assert.ok(row.revokedAt || row.revoked || row.status === 'revoked', `and shown as revoked: ${JSON.stringify(row)}`);
    assert.equal((await readHello(ownerToken)).isError, false, 'the owner\'s token is untouched');
  });

  it('REMOVAL: a member removed from the cluster loses the tokens they minted, immediately', async () => {
    const cToken = await world.mint({ name: 'by-admin-c', user: world.adminC });
    const client = world.client(cToken, 'modern');
    assert.equal((await readHello(client)).isError, false);
    await world.rest.ok(world.owner, 'DELETE', `/api/clusters/${world.cluster}/members/${world.adminC.id}`, undefined, [200, 204]);
    const res = await readHello(client);
    assert.equal(res.status, 401, res.text.slice(0, 300));
    // removed and added again: the old token is NOT revived
    await world.rest.ok(world.owner, 'POST', `/api/clusters/${world.cluster}/members`, { email: world.adminC.email, role: 'Admin' });
    assert.equal((await readHello(client)).status, 401, 'a re-added member does not get the old token back');
    const rows = (await world.audit()).filter((r) => r.actorType === 'McpToken' && r.metadata?.tokenName === 'by-admin-c');
    console.log(`    removal: the refused call is on record as ${JSON.stringify(rows.map((r) => [r.metadata.tool, r.metadata.status, r.metadata.reason]))}`);
  });

  it('a token cannot be minted by someone below Admin, nor for a server of another cluster', async () => {
    const denied = await world.rest.as(world.adminB, 'POST', `/api/clusters/${world.cluster}/mcp/tokens`, { name: 'viewer-try', serverIds: [main] });
    assert.ok([403, 404].includes(denied.status), `${denied.status} ${denied.text.slice(0, 200)}`);
    const foreign = await world.rest.as(world.owner, 'POST', `/api/clusters/${world.cluster}/mcp/tokens`, { name: 'foreign', serverIds: ['11111111-1111-4111-8111-111111111111'] });
    assert.equal(foreign.status, 404);
  });

  it('EXPIRY: the token minted with the shortest lifetime (60 s) worked at the start and is refused once it has run out', async () => {
    assert.equal(expiring.firstUse.isError, false, 'it worked while it was valid');
    const wait = expiring.mintedAt + 62_000 - Date.now();
    if (wait > 0) await sleep(wait);
    const res = await readHello(world.client(expiring.token, 'modern'));
    assert.equal(res.status, 401, res.text.slice(0, 300));
    assert.ok(!res.text.includes('hello vezha'));
    const tooShort = await world.rest.as(world.owner, 'POST', `/api/clusters/${world.cluster}/mcp/tokens`, { name: 'too-short', serverIds: [main], expiresInSeconds: 10 });
    assert.equal(tooShort.status, 400, 'the shortest lifetime is 60 s');
  });
}
