// Group: an agent on ANOTHER node. The relay agent's gRPC stream ends at the `ingress` container, not at the
// backend that serves /mcp, so every file command travels backend -> NATS -> ingress -> agent and back.
import { it, before } from 'node:test';
import assert from 'node:assert/strict';
import { readWhole, sha256, until, sleep } from '../../lib/world.mjs';
import { pause, unpause, stop, start, PREFIX as P } from '../../lib/docker.mjs';

export function relay(world) {
  let client, relayId;
  before(async () => {
    client = world.client(await world.mint({ name: 'relay' }), 'modern');
    relayId = world.id('relay');
  });
  const read = (path, extra = {}, options = {}) => client.tool('read_file', { server_id: relayId, path, ...extra }, options);

  it('list, stat and read cross NATS and the bytes are the file on the other node\'s disk', async () => {
    const list = await client.tool('list_directory', { server_id: relayId, path: '/srv/mcp/data' });
    assert.equal(list.isError, false, list.text.slice(0, 300));
    assert.ok(list.data.entries.some((e) => e.name === 'hello.txt'));
    assert.equal((await client.tool('stat_path', { server_id: relayId, path: '/srv/mcp/data/hello.txt' })).data.entry.size, 12);
    const hello = await read('/srv/mcp/data/hello.txt');
    const truth = await world.truth('relay', '/srv/mcp/data/hello.txt');
    assert.deepEqual([hello.data.content, hello.data.sha256], ['hello vezha\n', truth.sha]);
  });

  it('a big file in the largest chunks the cap allows adds up over the relay (each answer fits the 1 MiB NATS payload)', async () => {
    const truth = await world.truth('relay', '/srv/mcp/data/big.txt');
    const text = await readWhole(client, relayId, '/srv/mcp/data/big.txt', { length: 262_144 });
    assert.equal(sha256(text.bytes), truth.sha);
    const bin = await world.truth('relay', '/srv/mcp/data/exact-256k-plus1.bin');
    const b64 = await readWhole(client, relayId, '/srv/mcp/data/exact-256k-plus1.bin', { encoding: 'base64', length: 65_536 });
    assert.equal(sha256(b64.bytes), bin.sha);
    assert.equal(b64.chunks.length, 5);
  });

  it('the refusals of the host come back through the relay as the same stable words', async () => {
    assert.equal((await read('/srv/mcp/deny/.env')).code, 'mcp_fs_denied');
    assert.equal((await read('/srv/mcp/links/out-file')).code, 'mcp_fs_denied');
    assert.equal((await read('/srv/mcp/data/nope.txt')).code, 'mcp_fs_not_found');
    assert.equal((await read('/etc/passwd')).code, 'mcp_fs_denied');
  });

  it('the tap proves the path: a read of the planted file crosses NATS for the relay agent and does not for the local one', async () => {
    const tap = world.tap;
    const path = '/srv/mcp/data/planted-content.txt';
    const before = tap.matches.length;
    const local = await client.tool('read_file', { server_id: world.id('main'), path });
    assert.ok(local.data.content.includes(world.secrets.content), 'the local read returned the secret to the client');
    assert.equal(tap.matchesSince(before, 'content').length, 0, 'a read from an agent on THIS node never touches NATS');
    const remote = await read(path);
    assert.ok(remote.data.content.includes(world.secrets.content));
    await sleep(300);
    const crossed = tap.matchesSince(before, 'content');
    assert.ok(crossed.length >= 1, 'the relayed answer crossed NATS, so the tap sees what a NATS dump would see');
    world.relayMatches = crossed.map((m) => `${m.subject} (${m.size} bytes)`);
  });

  it('the relay\'s own failures come out as words: a node that does not answer is `timeout`, a node that is gone is `agent_unavailable`; then it recovers', async () => {
    const ingress = `${P}-ingress`;
    await pause(ingress);
    try {
      const slow = await read('/srv/mcp/data/hello.txt', {}, { noRetry: true });
      assert.equal(slow.isError, true);
      console.log(`    relay: a node that does not answer (paused) -> "${slow.code}"`);
      assert.ok(['timeout', 'agent_unavailable'].includes(slow.code), `${slow.code}: ${slow.text.slice(0, 200)}`);
      assert.equal(slow.data.error.retryable, true);
      assert.ok(!slow.text.includes('hello vezha'));
    } finally {
      await unpause(ingress);
    }
    await stop(ingress);
    try {
      const gone = await read('/srv/mcp/data/hello.txt');
      assert.equal(gone.isError, true);
      assert.ok(['timeout', 'agent_unavailable'].includes(gone.code), `${gone.code}: ${gone.text.slice(0, 200)}`);
      console.log(`    relay: a node that is gone (stopped) -> "${gone.code}"`);
    } finally {
      await start(ingress);
    }
    // the agent reconnects by itself; the rows of the failed calls ended, none is left open
    await until('the relay agent to be served again', async () => (await read('/srv/mcp/data/hello.txt')).isError === false, { ms: 120_000, every: 2000 });
    const rows = (await world.callRows('relay')).filter((r) => r.metadata.tool === 'read_file');
    assert.ok(rows.every((r) => r.metadata.status !== 'started'));
    assert.ok(rows.some((r) => r.metadata.status === 'error' && ['timeout', 'agent_unavailable'].includes(r.metadata.reason)));
  });
}
