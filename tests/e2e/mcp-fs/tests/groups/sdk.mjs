// Group: a REAL MCP client, the official TypeScript SDK (pinned in package.json), as a smoke check of protocol
// compatibility. It speaks whatever revision it was built for; the suite records which.
import { it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { NAMES } from '../../lib/http.mjs';

export function sdk(world) {
  it('the official MCP SDK connects, lists the tools, and reads a file with the right bytes', async () => {
    const token = await world.mint({ name: 'sdk-smoke' });
    const transport = new StreamableHTTPClientTransport(new URL(`${NAMES.api}/mcp`), {
      requestInit: { headers: { authorization: `Bearer ${token.token}` } },
    });
    const client = new Client({ name: 'vezha-e2e-sdk', version: '1.0.0' });
    await client.connect(transport);
    try {
      const sdkVersion = JSON.parse(readFileSync(new URL('../../node_modules/@modelcontextprotocol/sdk/package.json', import.meta.url), 'utf8')).version;
      world.sdkInfo = { sdkVersion, protocolVersion: transport.protocolVersion, server: client.getServerVersion() };
      console.log(`    sdk ${sdkVersion} negotiated protocol ${transport.protocolVersion} with ${JSON.stringify(client.getServerVersion())}`);
      assert.equal(client.getServerVersion().name, 'vezha-mcp');
      const tools = await client.listTools();
      assert.deepEqual(tools.tools.map((t) => t.name).sort(), ['list_directory', 'list_servers', 'read_file', 'stat_path']);
      assert.ok(tools.tools.every((t) => t.description.includes('untrusted')), 'every description tells the client the result is untrusted data');
      const servers = await client.callTool({ name: 'list_servers', arguments: {} });
      const main = servers.structuredContent.servers.find((s) => s.name === 'a7-main');
      const read = await client.callTool({ name: 'read_file', arguments: { server_id: main.server_id, path: '/srv/mcp/data/hello.txt' } });
      assert.equal(read.isError, false);
      assert.equal(read.structuredContent.content, 'hello vezha\n');
      assert.equal(read.structuredContent.sha256, (await world.truth('main', '/srv/mcp/data/hello.txt')).sha);
      const denied = await client.callTool({ name: 'read_file', arguments: { server_id: main.server_id, path: '/srv/mcp/deny/.env' } });
      assert.equal(denied.isError, true);
      assert.equal(denied.structuredContent.error.code, 'mcp_fs_denied');
    } finally {
      await client.close();
    }
  });
}
