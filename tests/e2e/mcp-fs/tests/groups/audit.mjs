// Group: the audit log of the real stack. One row per call, metadata only, the actor named after the token.
import { it, before } from 'node:test';
import assert from 'node:assert/strict';
import { sha256 } from '../../lib/world.mjs';

export function audit(world) {
  it('exactly one row per call, with the outcome, the bytes and the sha256 of what was handed over, and "MCP token: <name>" as the actor', async () => {
    const token = await world.mint({ name: 'audit-actor' });
    const client = world.client(token, 'modern');
    const main = world.id('main');
    const hello = await world.truth('main', '/srv/mcp/data/hello.txt');
    const calls = [
      ['list_servers', {}],
      ['list_directory', { server_id: main, path: '/srv/mcp/data' }],
      ['stat_path', { server_id: main, path: '/srv/mcp/data/hello.txt' }],
      ['read_file', { server_id: main, path: '/srv/mcp/data/hello.txt' }],
      ['read_file', { server_id: main, path: '/srv/mcp/deny/.env' }],
      ['read_file', { server_id: main, path: '/srv/mcp/data/nope.txt' }],
    ];
    const answers = [];
    for (const [tool, args] of calls) answers.push(await client.tool(tool, args));

    const rows = await world.callRows('audit-actor');
    assert.equal(rows.length, calls.length, `one row per call: ${rows.map((r) => r.metadata.tool + ':' + r.metadata.status)}`);
    rows.forEach((row, i) => {
      assert.equal(row.actorType, 'McpToken');
      assert.equal(row.actorId, 'MCP token: audit-actor', 'the token is the actor, never the e-mail of the human who minted it');
      assert.equal(row.action, 'McpCall');
      assert.equal(row.metadata.tool, calls[i][0]);
      assert.notEqual(row.metadata.status, 'started', 'the call ended and its row says how');
      assert.ok(!JSON.stringify(row).includes(world.owner.email), 'no e-mail in an MCP row');
      assert.ok(!('content' in row.metadata) && !('data' in row.metadata), 'metadata only: no field that could hold content');
    });
    // the outcome, the bytes and the hash of what the client was handed
    for (const i of [0, 1, 2]) {
      assert.equal(rows[i].metadata.status, 'ok');
      assert.equal(rows[i].metadata.sha256, answers[i].data.sha256, `${calls[i][0]}: the row and the envelope agree on the hash`);
      assert.equal(rows[i].metadata.bytes, answers[i].data.bytes);
    }
    assert.deepEqual([rows[3].metadata.status, rows[3].metadata.bytes, rows[3].metadata.sha256], ['ok', 12, hello.sha]);
    assert.equal(rows[3].metadata.sha256, sha256('hello vezha\n'));
    assert.deepEqual([rows[4].metadata.status, rows[4].metadata.reason], ['denied', 'mcp_fs_denied'], 'the host\'s refusal is a denied row');
    assert.equal(rows[4].metadata.sha256, undefined, 'a refused read has no hash');
    assert.deepEqual([rows[5].metadata.status, rows[5].metadata.reason], ['error', 'mcp_fs_not_found']);
    assert.ok(rows.every((r) => typeof r.metadata.durationMs === 'number'));
    assert.ok(rows.every((r) => r.ip), 'the address of the caller is recorded');
    assert.equal(rows[3].metadata.path, '/srv/mcp/data/hello.txt', 'the path the client asked for is audit metadata (by design); content never is');
  });

  it('the administration leaves its own rows (mint, revoke, settings) and none of them carries a token', async () => {
    const all = await world.audit();
    const text = JSON.stringify(all);
    for (const token of world.minted) assert.ok(!text.includes(token), 'a minted token appears in the audit log');
    const actions = new Set(all.map((r) => r.action));
    for (const wanted of ['McpTokenCreate', 'McpServerModeSet', 'McpRootsSet']) {
      assert.ok(actions.has(wanted), `${wanted} is audited: ${[...actions].filter((a) => a.startsWith('Mcp'))}`);
    }
    const created = all.find((r) => r.action === 'McpTokenCreate' && r.metadata?.tokenName === 'audit-actor');
    assert.ok(created, 'the mint of a token is a row that names it');
    assert.ok(created.metadata.prefix.length < 20, 'and shows its prefix only');
    assert.equal(created.actorId, world.owner.email, 'an administrative row names the human who acted');
  });
}
