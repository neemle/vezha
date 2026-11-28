// Group: the limits of /mcp, and the client that hangs up. The per-token limit and the flood of invalid
// tokens are the real ones (defaults: 120 calls a minute per token, 60 invalid credentials a minute per
// source); the hang-up uses `docker pause` on the agent so that a call is really in flight when the
// client goes away.
import { it, before } from 'node:test';
import assert from 'node:assert/strict';
import { McpHttp } from '../../lib/http.mjs';
import { pause, unpause } from '../../lib/docker.mjs';
import { sleep, until } from '../../lib/world.mjs';

export function rateLimits(world) {
  it('429 with Retry-After at the per-token limit; another token is not affected; the limit is a bucket that refills', async () => {
    const hot = world.client(await world.mint({ name: 'hot' }), 'modern');
    const cool = world.client(await world.mint({ name: 'cool' }), 'modern');
    const answers = await Promise.all(Array.from({ length: 170 }, () => hot.rpc('tools/list')));
    const limited = answers.filter((a) => a.status === 429);
    assert.ok(limited.length >= 20, `429s: ${limited.length} of 170`);
    assert.ok(answers.filter((a) => a.status === 200).length >= 100, 'and the burst up to the limit was served');
    for (const a of limited) {
      assert.match(a.headers.get('retry-after') ?? '', /^[1-9][0-9]*$/, 'Retry-After is a whole number of seconds');
      assert.ok(a.json?.code && a.json?.error, 'the platform envelope, with its code');
    }
    assert.equal((await cool.rpc('tools/list')).status, 200, 'another token has its own bucket');
    const wait = Number(limited[0].headers.get('retry-after'));
    await sleep(Math.min(wait, 3) * 1000 + 500);
    assert.equal((await hot.rpc('tools/list')).status, 200, 'after the wait the token is served again');
  });

  it('a flood of INVALID tokens is braked and does not lock a valid token out', async () => {
    const valid = await world.mint({ name: 'flood-victim' });
    const client = world.client(valid, 'modern');
    assert.equal((await client.rpc('tools/list')).status, 200, 'the token is known to the process before the flood');
    const attacker = new McpHttp({ token: 'vzm_' + 'B'.repeat(43), era: 'modern', seen: [] });
    const results = [];
    for (let i = 0; i < 90; i++) {
      attacker.token = `vzm_${String(i).padStart(4, '0')}${'C'.repeat(39)}`;
      results.push(await attacker.rpc('tools/list'));
    }
    const statuses = new Set(results.map((r) => r.status));
    assert.ok(statuses.has(401), 'the first failures are 401');
    const braked = results.filter((r) => r.status === 429);
    assert.ok(braked.length > 0, `the flood hits the brake (statuses: ${[...statuses]})`);
    assert.match(braked[0].headers.get('retry-after') ?? '', /^[1-9][0-9]*$/);
    for (let i = 0; i < 5; i++) {
      const res = await client.rpc('tools/list');
      assert.equal(res.status, 200, `the valid token during the flood: ${res.status} ${res.text.slice(0, 200)}`);
    }
    assert.equal((await client.tool('list_servers')).isError, false);
    // the REST API of a signed-in user is not touched by the brake of /mcp
    assert.equal((await world.rest.as(world.owner, 'GET', '/api/auth/me')).status, 200);
  });

  it('PINNED (TL-V25-02): the first use of a token minted while a flood from the same source is on is braked, and heals by itself', async () => {
    const attacker = new McpHttp({ token: 'x', era: 'modern', seen: [] });
    for (let i = 0; i < 80; i++) {
      attacker.token = `vzm_${String(1000 + i)}${'D'.repeat(39)}`;
      await attacker.rpc('tools/list');
    }
    const fresh = world.client(await world.mint({ name: 'fresh-under-flood' }), 'modern');
    const t0 = Date.now();
    const statuses = [];
    let ok = false;
    while (Date.now() - t0 < 90_000 && !ok) {
      attacker.token = `vzm_${String(2000 + statuses.length)}${'E'.repeat(39)}`;
      await attacker.rpc('tools/list'); // the flood goes on
      const res = await fresh.rpc('tools/list');
      statuses.push(res.status);
      ok = res.status === 200;
      if (!ok) await sleep(500);
    }
    console.log(`    first use of a new token under a flood from its own source (TRUSTED_PROXY_COUNT unset): statuses ${statuses.join(',')} after ${Date.now() - t0} ms`);
    assert.ok(ok, 'the token is served once it has been found in the database');
  });
}

export function hangup(world) {
  it('an agent that does not answer gives `timeout` (retryable) at the backend\'s deadline, the row ends, and the slot is back', async () => {
    const token = await world.mint({ name: 'agent-silent' });
    const client = world.client(token, 'modern');
    const live = world.id('live');
    const container = world.servers.live.container;
    assert.equal((await client.tool('read_file', { server_id: live, path: '/srv/mcp/data/hello.txt' })).isError, false);
    await pause(container);
    let res;
    const started = Date.now();
    try {
      res = await client.tool('read_file', { server_id: live, path: '/srv/mcp/data/hello.txt' }, { noRetry: true });
    } finally {
      await unpause(container);
    }
    assert.equal(res.code, 'timeout', res.text.slice(0, 300));
    assert.equal(res.data.error.retryable, true);
    assert.ok(Date.now() - started >= 4500 && Date.now() - started < 12_000, `answered after ${Date.now() - started} ms (MCP_TOOL_TIMEOUT_SECS=5)`);
    const rows = (await world.callRows('agent-silent')).filter((r) => r.metadata.tool === 'read_file');
    assert.deepEqual(rows.at(-1).metadata.reason, 'timeout');
    assert.equal(rows.at(-1).metadata.status, 'error');
    for (let i = 0; i < 5; i++) {
      assert.equal((await client.tool('read_file', { server_id: live, path: '/srv/mcp/data/hello.txt' }, { noRetry: true })).isError, false, `call ${i + 1} after the timeout`);
    }
  });

  it('a client that hangs up in the middle of reads does not leak a concurrency slot or leave a row open', async () => {
    const token = await world.mint({ name: 'hangup' });
    const client = world.client(token, 'modern');
    const main = world.id('main');
    const container = world.servers.main.container;
    assert.equal((await client.tool('read_file', { server_id: main, path: '/srv/mcp/data/hello.txt' })).isError, false);

    await pause(container); // the agent cannot answer: every call is in flight until it is unpaused
    const gone = [];
    try {
      for (let i = 0; i < 6; i++) {
        const controller = new AbortController();
        gone.push(
          client
            .tool('read_file', { server_id: main, path: '/srv/mcp/data/big.txt', offset: i * 1000, length: 1000 }, { signal: controller.signal, noRetry: true })
            .then((r) => `answered ${r.code}`, (err) => (err.name === 'AbortError' ? 'hung up' : `failed: ${err.message}`)),
        );
        setTimeout(() => controller.abort(), 500);
      }
      await sleep(1200);
    } finally {
      await unpause(container); // the agent answers the calls whose client is gone
    }
    const outcomes = await Promise.all(gone);
    // four slots per server: four calls are in flight when the client goes away, the other two were
    // answered `busy` at once and never sent (that is the cap working)
    assert.equal(outcomes.filter((o) => o === 'hung up').length, 4, outcomes.join(', '));
    assert.deepEqual(outcomes.filter((o) => o !== 'hung up'), ['answered busy', 'answered busy']);

    // every row of the token ends: ok or error, never `started` (the call runs in a task of its own)
    const rows = await until('every row to be final', async () => {
      const found = (await world.callRows('hangup')).filter((r) => r.metadata.tool === 'read_file');
      return found.length >= 5 && found.every((r) => r.metadata.status !== 'started') && found;
    }, { ms: 20_000 });
    const final = new Set(rows.map((r) => r.metadata.status));
    assert.ok([...final].every((s) => ['ok', 'error', 'denied'].includes(s)), `statuses: ${[...final]}`);
    assert.ok(rows.filter((r) => r.metadata.status === 'ok').length >= 4, 'the four admitted reads ended ok although nobody was listening');

    // no slot leaked: the next calls are all served (4 slots per server, so 5 in a row prove a release)
    for (let i = 0; i < 5; i++) {
      const res = await client.tool('read_file', { server_id: main, path: '/srv/mcp/data/hello.txt' }, { noRetry: true });
      assert.equal(res.isError, false, `call ${i + 1} after the hang-ups: ${res.text.slice(0, 200)}`);
    }
  });

}
