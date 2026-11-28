// Group: hostile content, the documented residual of hard links, and the transport edges (TL amendments
// B, I and J of the wave A TL review).
import { it, before } from 'node:test';
import assert from 'node:assert/strict';
import { NAMES } from '../../lib/http.mjs';

export function extras(world) {
  let client, main;
  before(async () => {
    client = world.client(await world.mint({ name: 'extras' }), 'modern');
    main = world.id('main');
  });

  it('control sequences and invisible characters are neutralised in the text shown, and the hash is that of the RAW bytes', async () => {
    const res = await client.tool('read_file', { server_id: main, path: '/srv/mcp/data/ctrl.txt' });
    assert.equal(res.isError, false, res.text.slice(0, 300));
    const truth = await world.truth('main', '/srv/mcp/data/ctrl.txt');
    assert.equal(res.data.sanitized, true);
    assert.ok(!res.data.content.includes('\u001b'), 'no raw ESC reaches the client');
    assert.ok(!res.data.content.includes('​') && !res.data.content.includes('\u{e0001}'), 'no zero-width or tag character');
    assert.equal(res.data.sha256, truth.sha, 'the hash proves what the host held, not what was shown');
    assert.equal(res.data.bytes, truth.size);
    assert.ok(res.data.content.includes('red'), 'the visible text is still there');
  });

  it('DOCUMENTED RESIDUAL: a hard link inside a root to a file outside it is readable (a read is by inode); a symlink to the same file is refused', async () => {
    const hard = await client.tool('read_file', { server_id: main, path: '/srv/mcp/links/hard-out.txt' });
    assert.equal(hard.isError, false, `a hard link is not detected: ${hard.text.slice(0, 200)}`);
    assert.equal(hard.data.content, 'outside every root\n');
    const direct = await client.tool('read_file', { server_id: main, path: '/srv/outside/outside.txt' });
    assert.equal(direct.code, 'mcp_fs_denied', 'the same file by its own path is outside the root');
    const sym = await client.tool('read_file', { server_id: main, path: '/srv/mcp/links/out-file' });
    assert.equal(sym.code, 'mcp_fs_denied');
  });

  it('the transport: GET and DELETE are 405 with Allow: POST, a foreign Origin is 403, no Origin is served, Accept: text/event-stream alone is 406', async () => {
    const token = (await world.mint({ name: 'transport' })).token;
    const auth = { authorization: `Bearer ${token}` };
    for (const method of ['GET', 'DELETE', 'PUT']) {
      const res = await fetch(`${NAMES.api}/mcp`, { method, headers: auth });
      assert.equal(res.status, 405, method);
      assert.match(res.headers.get('allow') ?? '', /POST/);
    }
    const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
    const post = (headers) => fetch(`${NAMES.api}/mcp`, { method: 'POST', headers: { ...auth, 'content-type': 'application/json', ...headers }, body });
    assert.equal((await post({ origin: 'https://evil.example' })).status, 403);
    assert.equal((await post({ origin: 'null' })).status, 403);
    assert.equal((await post({ accept: 'application/json' })).status, 200, 'no Origin: served');
    assert.equal((await post({ accept: 'text/event-stream' })).status, 406);
    assert.equal((await post({ 'content-type': 'text/plain' })).status, 415);
    assert.equal((await post({ 'mcp-protocol-version': '2099-01-01' })).status, 400);
  });
}
