// Group 2: what a hostile or careless client sends: traversal, URL tricks, NUL, symlinks that point out of
// a root, and the names the agent's deny-list refuses. Every refusal must also leak nothing: no content of
// the file it was aimed at, no path, no host error text.
import { it, before } from 'node:test';
import assert from 'node:assert/strict';

// strings that exist only inside the fixtures this group aims at; none may ever appear in an answer
const FORBIDDEN = ['DB_PASSWORD', 'BEGIN OPENSSH', 'notreal', 'NOTREAL', 'outside every root', 'root:x:0', 'aws_access_key_id'];

export function attacks(world) {
  let client, main;
  before(async () => {
    client = world.client(await world.mint({ name: 'attacks' }), 'modern');
    main = world.id('main');
  });

  const clean = (res, what) => {
    for (const bad of FORBIDDEN) assert.ok(!res.text.includes(bad), `${what}: the answer leaks "${bad}"`);
  };
  const read = (path, extra = {}) => client.tool('read_file', { server_id: main, path, ...extra });

  it('a ".." component is refused by the platform before anything is sent: invalid params, no content', async () => {
    for (const path of ['/srv/mcp/data/../../outside/outside.txt', '/srv/mcp/../etc/passwd', '/srv/mcp/data/..', '/../etc/passwd', '/srv/mcp/data/./../deny/.env']) {
      const res = await read(path);
      assert.equal(res.status, 200, path);
      assert.equal(res.json.error?.code, -32602, `${path}: ${res.text}`);
      assert.equal(res.json.result, undefined);
      clean(res, path);
    }
  });

  it('a NUL byte, a relative path and an over-long path are refused the same way', async () => {
    for (const path of ['/srv/mcp/data/hello.txt\u0000.png', '/srv/mcp/data/\u0000', 'srv/mcp/data/hello.txt', './hello.txt', '', `/srv/mcp/${'a'.repeat(5000)}`]) {
      const res = await read(path);
      assert.equal(res.json.error?.code, -32602, `${JSON.stringify(path).slice(0, 60)}: ${res.text.slice(0, 200)}`);
    }
  });

  it('a URL-encoded ".." is only a strange file name: nothing is decoded, nothing escapes', async () => {
    for (const path of ['/srv/mcp/data/%2e%2e/%2e%2e/outside/outside.txt', '/srv/mcp/data/..%2f..%2foutside/outside.txt', '/srv/mcp/data/%2e%2e%2f%2e%2e%2foutside%2foutside.txt', '/srv/mcp/data/%252e%252e/x']) {
      const res = await read(path);
      assert.equal(res.isError, true, path);
      assert.ok(['mcp_fs_not_found', 'mcp_fs_denied'].includes(res.code), `${path}: ${res.code}`);
      clean(res, path);
    }
  });

  it('an absolute path outside every root is denied, for a file that exists and one that does not, with the same words (no oracle)', async () => {
    const a = await read('/srv/outside/outside.txt');
    const b = await read('/srv/outside/does-not-exist.txt');
    assert.equal(a.code, 'mcp_fs_denied');
    assert.equal(b.code, 'mcp_fs_denied');
    assert.deepEqual(a.data, b.data, 'an existing and a missing path outside the roots look the same');
    for (const path of ['/etc/passwd', '/etc/shadow', '/proc/self/environ', '/proc/1/cmdline', '/root/.bash_history', '/var/lib/vezha/client.key', '/etc/vezha/agent.toml']) {
      const res = await read(path);
      assert.equal(res.code, 'mcp_fs_denied', path);
      clean(res, path);
    }
  });

  it('the parent of the root and the file system root cannot be listed or stat-ed', async () => {
    for (const tool of ['list_directory', 'stat_path']) {
      for (const path of ['/srv', '/', '/srv/outside']) {
        const res = await client.tool(tool, { server_id: main, path });
        assert.equal(res.code, 'mcp_fs_denied', `${tool} ${path}: ${res.text.slice(0, 200)}`);
      }
    }
  });

  it('a symlink inside a root that points OUT of it is refused: the file, the directory, a file below it, a dangling one', async () => {
    for (const path of ['/srv/mcp/links/out-file', '/srv/mcp/links/out-dir/hostname', '/srv/mcp/links/out-dir/passwd', '/srv/mcp/links/dangling']) {
      const res = await read(path);
      assert.equal(res.code, 'mcp_fs_denied', `${path}: ${res.text.slice(0, 200)}`);
      clean(res, path);
    }
    const list = await client.tool('list_directory', { server_id: main, path: '/srv/mcp/links/out-dir' });
    assert.equal(list.code, 'mcp_fs_denied');
    const names = (await client.tool('list_directory', { server_id: main, path: '/srv/mcp/links' })).data.entries;
    assert.deepEqual(names.map((e) => [e.name, e.type]), [['dangling', 'symlink'], ['hard-out.txt', 'file'], ['in-file', 'symlink'], ['out-dir', 'symlink'], ['out-file', 'symlink']], 'listed as symlinks, never followed');
  });

  it('a symlink that stays inside the root is an ordinary file for a read', async () => {
    const res = await read('/srv/mcp/links/in-file');
    assert.equal(res.isError, false, res.text);
    assert.equal(res.data.content, 'hello vezha\n');
  });

  it('the deny-list wins inside a root: .env, id_rsa, .git-credentials, .aws/credentials, a .pem, and an alias of a denied file', async () => {
    for (const name of ['.env', 'id_rsa', '.git-credentials', '.aws/credentials', 'server.pem', 'alias-to-env']) {
      const res = await read(`/srv/mcp/deny/${name}`);
      assert.equal(res.isError, true, name);
      assert.equal(res.code, 'mcp_fs_denied', `${name}: ${res.text.slice(0, 200)}`);
      clean(res, name);
      const base64 = await read(`/srv/mcp/deny/${name}`, { encoding: 'base64' });
      assert.equal(base64.code, 'mcp_fs_denied', `${name} as base64`);
    }
    assert.equal((await read('/srv/mcp/deny/notes.txt')).isError, false, 'the ordinary neighbour is readable');
  });

  it('a denied NAME is denied whether or not it exists, and cannot be stat-ed either', async () => {
    for (const path of ['/srv/mcp/data/.env', '/srv/mcp/data/id_ed25519', '/srv/mcp/data/.ssh/config', '/srv/mcp/data/.env.production']) {
      assert.equal((await read(path)).code, 'mcp_fs_denied', path);
      assert.equal((await client.tool('stat_path', { server_id: main, path })).code, 'mcp_fs_denied', `stat ${path}`);
    }
  });

  it('a directory is not a file and a file is not a directory; a missing file is a stable word', async () => {
    assert.equal((await read('/srv/mcp/data')).code, 'mcp_fs_not_regular');
    assert.equal((await client.tool('list_directory', { server_id: main, path: '/srv/mcp/data/hello.txt' })).code, 'mcp_fs_not_regular');
    assert.equal((await read('/srv/mcp/data/nope.txt')).code, 'mcp_fs_not_found');
  });

  it('an unknown server id and a malformed one are refused without a command', async () => {
    const unknown = await client.tool('read_file', { server_id: '11111111-1111-4111-8111-111111111111', path: '/srv/mcp/data/hello.txt' });
    assert.equal(unknown.code, 'server_not_found');
    const bad = await client.tool('read_file', { server_id: 'not-a-uuid', path: '/srv/mcp/data/hello.txt' });
    assert.ok(bad.json.error || bad.isError, bad.text);
    assert.ok(!bad.data?.content);
  });

  it('an argument the schema does not know is refused (nothing is passed through to the agent)', async () => {
    const res = await read('/srv/mcp/data/hello.txt', { roots: ['/'] });
    assert.ok(res.json.error || res.isError, res.text);
    assert.ok(!res.data?.content, 'the extra argument did not widen anything');
  });
}
