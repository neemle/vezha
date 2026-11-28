// Group 1: the happy path, byte for byte, in both protocol eras.
import { it, before } from 'node:test';
import assert from 'node:assert/strict';
import { readWhole, sha256 } from '../../lib/world.mjs';
import { sh } from '../../lib/docker.mjs';

const EMPTY_SHA = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

export function happy(world) {
  let modern, legacy, main;
  before(async () => {
    const token = await world.mint({ name: 'happy' });
    modern = world.client(token, 'modern');
    legacy = world.client(token, 'legacy');
    main = world.id('main');
    const init = await legacy.initialize();
    assert.equal(init.status, 200);
    assert.equal(init.json.result.capabilities.tools.listChanged, false);
  });

  it('list_servers names every granted server with the cloud roots, in both eras', async () => {
    for (const client of [modern, legacy]) {
      const res = await client.tool('list_servers');
      assert.equal(res.status, 200);
      assert.equal(res.isError, false);
      assert.equal(res.data.untrusted, true);
      assert.equal(res.data.count, 4, 'the agent without [mcp_fs] is not listed: ' + res.text);
      assert.ok(!res.data.servers.some((s) => s.server_id === world.id('nocap')));
      const mine = res.data.servers.find((s) => s.server_id === main);
      assert.deepEqual(mine.roots, ['/srv/mcp']);
      assert.equal(res.content[0].text, JSON.stringify(res.data), 'the text block is the same JSON as the structured content');
    }
  });

  it('the modern era needs no handshake and the legacy era is served after initialize', async () => {
    const a = await modern.rpc('tools/list');
    assert.equal(a.json.result.resultType, 'complete');
    assert.equal(a.json.result.tools.length, 4);
    const b = await legacy.rpc('tools/list');
    assert.deepEqual(b.json.result.tools.map((t) => t.name).sort(), ['list_directory', 'list_servers', 'read_file', 'stat_path']);
  });

  it('list_directory: sorted names, the sizes of the disk, the non-UTF-8 name skipped not fatal', async () => {
    const res = await modern.tool('list_directory', { server_id: main, path: '/srv/mcp/data' });
    assert.equal(res.isError, false, res.text);
    const names = res.data.entries.map((e) => e.name);
    assert.deepEqual(names, [...names].sort(), 'entries are sorted by name');
    assert.equal(res.data.skipped, 1, 'the one name that is not UTF-8');
    assert.ok(names.includes('hello.txt') && names.includes(`note-${world.secrets.name}.txt`));
    const hello = res.data.entries.find((e) => e.name === 'hello.txt');
    assert.deepEqual([hello.type, hello.size], ['file', (await world.truth('main', '/srv/mcp/data/hello.txt')).size]);
    assert.equal(res.data.truncated, false);
  });

  it('stat_path: a file, a directory and a symlink as what they are', async () => {
    const file = await modern.tool('stat_path', { server_id: main, path: '/srv/mcp/data/hello.txt' });
    assert.deepEqual([file.data.entry.type, file.data.entry.size, file.data.entry.mode], ['file', 12, '0644']);
    const dir = await modern.tool('stat_path', { server_id: main, path: '/srv/mcp/data' });
    assert.equal(dir.data.entry.type, 'directory');
    const link = await modern.tool('stat_path', { server_id: main, path: '/srv/mcp/links/out-file' });
    assert.equal(link.data.entry.type, 'symlink', 'a symlink is described, never followed');
  });

  it('read_file: content, bytes and sha256 of the envelope are those of the file on the agent disk', async () => {
    for (const client of [modern, legacy]) {
      const res = await client.tool('read_file', { server_id: main, path: '/srv/mcp/data/hello.txt' });
      assert.equal(res.isError, false, res.text);
      const truth = await world.truth('main', '/srv/mcp/data/hello.txt');
      assert.equal(res.data.content, 'hello vezha\n');
      assert.equal(res.data.bytes, truth.size);
      assert.equal(res.data.sha256, truth.sha);
      assert.equal(res.data.total_size, truth.size);
      assert.deepEqual([res.data.eof, res.data.truncated, res.data.untrusted, res.data.sanitized], [true, false, true, false]);
    }
  });

  it('a big text file in chunks adds up to the file, and each chunk carries the hash of its own bytes', async () => {
    const truth = await world.truth('main', '/srv/mcp/data/big.txt');
    const whole = await readWhole(modern, main, '/srv/mcp/data/big.txt', { length: 100_000 });
    assert.ok(whole.chunks.length >= 9, `chunks: ${whole.chunks.length}`);
    assert.equal(sha256(whole.bytes), truth.sha);
    assert.equal(whole.bytes.length, truth.size);
    let offset = 0;
    for (const chunk of whole.chunks) {
      assert.equal(chunk.offset, offset);
      assert.equal(chunk.sha256, sha256(Buffer.from(chunk.content, 'utf8')), 'the hash is that of the raw chunk');
      assert.equal(chunk.bytes, Buffer.byteLength(chunk.content, 'utf8'));
      assert.equal(chunk.total_size, truth.size);
      offset += chunk.bytes;
    }
  });

  it('the largest chunk (256 KiB asked) is served and the file still adds up', async () => {
    const truth = await world.truth('main', '/srv/mcp/data/big.txt');
    const whole = await readWhole(modern, main, '/srv/mcp/data/big.txt', { length: 262_144 });
    assert.equal(sha256(whole.bytes), truth.sha);
    assert.ok(whole.chunks[0].bytes > 200_000 && whole.chunks[0].bytes <= 262_144, `first chunk: ${whole.chunks[0].bytes}`);
  });

  it('exactly 256 KiB and one byte more, as base64 chunks of the binary cap', async () => {
    for (const [name, size] of [['exact-256k.bin', 262_144], ['exact-256k-plus1.bin', 262_145]]) {
      const path = `/srv/mcp/data/${name}`;
      const truth = await world.truth('main', path);
      assert.equal(truth.size, size);
      const whole = await readWhole(modern, main, path, { encoding: 'base64', length: 65_536 });
      assert.equal(whole.bytes.length, size, name);
      assert.equal(sha256(whole.bytes), truth.sha, name);
      assert.equal(whole.chunks.length, Math.ceil(size / 65_536));
      assert.ok(whole.chunks.at(-1).eof);
    }
  });

  it('a binary file is refused as text and served as base64', async () => {
    const text = await modern.tool('read_file', { server_id: main, path: '/srv/mcp/data/binary.bin' });
    assert.equal(text.isError, true);
    assert.equal(text.code, 'mcp_fs_binary');
    const b64 = await modern.tool('read_file', { server_id: main, path: '/srv/mcp/data/binary.bin', encoding: 'base64' });
    assert.equal(b64.isError, false, b64.text);
    assert.equal(sha256(Buffer.from(b64.data.content, 'base64')), (await world.truth('main', '/srv/mcp/data/binary.bin')).sha);
  });

  it('a UTF-8 character cut at the chunk edge: the agent backs off to the boundary and the chunks add up', async () => {
    const first = await modern.tool('read_file', { server_id: main, path: '/srv/mcp/data/euro.txt', length: 4 });
    assert.equal(first.isError, false, first.text);
    assert.deepEqual([first.data.content, first.data.bytes, first.data.next_offset, first.data.eof, first.data.truncated], ['€', 3, 3, false, true]);
    assert.equal(first.data.sha256, sha256(Buffer.from('€')), 'the hash covers the 3 bytes handed over, not the 4 asked for');
    const whole = await readWhole(modern, main, '/srv/mcp/data/euro.txt', { length: 4 });
    assert.equal(whole.bytes.toString('utf8'), '€'.repeat(10));
    assert.equal(whole.chunks.length, 10);
    const odd = await modern.tool('read_file', { server_id: main, path: '/srv/mcp/data/euro.txt', offset: 1, length: 8 });
    assert.equal(odd.isError, true, 'an offset inside a character is not a valid text chunk');
  });

  it('an offset at and past the end of the file', async () => {
    const at = await modern.tool('read_file', { server_id: main, path: '/srv/mcp/data/hello.txt', offset: 12 });
    assert.equal(at.isError, false, at.text);
    assert.deepEqual([at.data.content, at.data.bytes, at.data.eof], ['', 0, true]);
    const past = await modern.tool('read_file', { server_id: main, path: '/srv/mcp/data/hello.txt', offset: 1_000_000 });
    if (past.isError) {
      assert.match(past.code, /^mcp_fs_/, `a stable word, not a crash: ${past.code}`);
    } else {
      assert.deepEqual([past.data.content, past.data.bytes, past.data.eof], ['', 0, true]);
    }
  });

  it('a file that grows between two chunks reports its new size, and the chunks still read as one file', async () => {
    const path = '/srv/mcp/data/grow.txt';
    await sh(world.servers.main.container, `printf 'first part of a file that grows\\n' > ${path}`);
    const a = await modern.tool('read_file', { server_id: main, path, length: 10 });
    assert.deepEqual([a.data.total_size, a.data.eof], [32, false]);
    await sh(world.servers.main.container, `printf 'APPENDED LATER\\n' >> ${path}`);
    const b = await modern.tool('read_file', { server_id: main, path, offset: a.data.next_offset, length: 1000 });
    assert.deepEqual([b.data.total_size, b.data.eof, b.data.modified_unix >= a.data.modified_unix], [47, true, true]);
    assert.equal(a.data.content + b.data.content, 'first part of a file that grows\nAPPENDED LATER\n');
  });

  it('an empty file is an empty read that is a success', async () => {
    const res = await modern.tool('read_file', { server_id: main, path: '/srv/mcp/data/empty.txt' });
    assert.equal(res.isError, false, res.text);
    assert.deepEqual([res.data.content, res.data.bytes, res.data.eof, res.data.sha256], ['', 0, true, EMPTY_SHA]);
  });

  it('an empty directory is an empty listing that is a success, not a truncated one', async () => {
    const res = await modern.tool('list_directory', { server_id: main, path: '/srv/mcp/empty-dir' });
    assert.equal(res.isError, false, res.text);
    assert.deepEqual([res.data.count, res.data.entries, res.data.truncated, res.data.skipped], [0, [], false, 0]);
    assert.equal(res.data.next_cursor, undefined);
  });

  it('a directory of 250 entries pages by cursor, with no entry twice and none lost', async () => {
    const names = [];
    let cursor;
    let pages = 0;
    for (; pages < 10; pages++) {
      const res = await modern.tool('list_directory', { server_id: main, path: '/srv/mcp/many', limit: 100, ...(cursor ? { cursor } : {}) });
      assert.equal(res.isError, false, res.text);
      names.push(...res.data.entries.map((e) => e.name));
      if (!res.data.truncated) break;
      assert.equal(res.data.entries.length, 100);
      cursor = res.data.next_cursor;
      assert.ok(cursor, 'a truncated page has a cursor');
    }
    assert.equal(pages, 2, 'three pages: 100, 100, 50');
    assert.equal(names.length, 250);
    assert.equal(new Set(names).size, 250);
    assert.deepEqual(names, [...names].sort());
    const one = await modern.tool('list_directory', { server_id: main, path: '/srv/mcp/many', limit: 1000 });
    assert.deepEqual([one.data.count, one.data.truncated], [250, false]);
  });
}
