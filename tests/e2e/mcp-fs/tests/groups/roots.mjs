// Group 3: who decides what is readable. The agent's own host policy is the unit of truth: the cloud roots can
// narrow it and can never widen it; the operator can narrow it LIVE, by editing agent.toml of a running
// agent; an agent without [mcp_fs] is refused before anything is sent.
import { it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { sh } from '../../lib/docker.mjs';

export function roots(world) {
  let client, narrowId, mainId, liveId;
  before(async () => {
    client = world.client(await world.mint({ name: 'roots' }), 'modern');
    narrowId = world.id('narrow');
    mainId = world.id('main');
    liveId = world.id('live');
  });
  const read = (server_id, path, extra = {}) => client.tool('read_file', { server_id, path, ...extra });
  const list = (server_id, path) => client.tool('list_directory', { server_id, path });

  it('host roots NARROWER than the cloud roots: the agent serves its own subtree only', async () => {
    assert.equal((await read(narrowId, '/srv/mcp/pub/open.txt')).data?.content, 'public\n');
    assert.equal((await list(narrowId, '/srv/mcp/pub')).data?.count, 1);
    assert.equal((await read(narrowId, '/srv/mcp/private/hidden.txt')).code, 'mcp_fs_denied');
    assert.equal((await read(narrowId, '/srv/mcp/data/hello.txt')).code, 'mcp_fs_denied');
    assert.equal((await list(narrowId, '/srv/mcp')).code, 'mcp_fs_denied', 'the cloud root itself is wider than the host policy');
  });

  it('a path the host policy refuses answers the same for a file that exists and one that does not (no oracle)', async () => {
    const real = await read(narrowId, '/srv/mcp/private/hidden.txt');
    const ghost = await read(narrowId, '/srv/mcp/private/no-such-file.txt');
    assert.deepEqual(real.data, ghost.data);
  });

  it('cloud roots set WIDER than the host policy do not widen it', async () => {
    await world.setSettings('narrow', { mode: 'read', roots: ['/srv'] });
    try {
      assert.equal((await read(narrowId, '/srv/outside/outside.txt')).code, 'mcp_fs_denied');
      assert.equal((await read(narrowId, '/srv/mcp/private/hidden.txt')).code, 'mcp_fs_denied');
      assert.equal((await read(narrowId, '/srv/mcp/pub/open.txt')).isError, false);
    } finally {
      await world.setSettings('narrow', { mode: 'read', roots: ['/srv/mcp'] });
    }
  });

  it('cloud roots set to a place the host does not allow at all: denied, nothing readable', async () => {
    await world.setSettings('main', { mode: 'read', roots: ['/srv/outside'] });
    try {
      assert.equal((await read(mainId, '/srv/outside/outside.txt')).code, 'mcp_fs_denied');
      assert.equal((await read(mainId, '/srv/mcp/data/hello.txt')).code, 'mcp_fs_denied', 'and the host root is not reachable through them');
    } finally {
      await world.setSettings('main', { mode: 'read', roots: ['/srv/mcp'] });
    }
  });

  it('cloud roots NARROWER than the host policy do narrow it, per call', async () => {
    await world.setSettings('main', { mode: 'read', roots: ['/srv/mcp/data'] });
    try {
      assert.equal((await read(mainId, '/srv/mcp/data/hello.txt')).isError, false);
      assert.equal((await read(mainId, '/srv/mcp/deny/notes.txt')).code, 'mcp_fs_denied');
      assert.equal((await read(mainId, '/srv/mcp/pub/open.txt')).code, 'mcp_fs_denied');
      const servers = await client.tool('list_servers');
      assert.deepEqual(servers.data.servers.find((s) => s.server_id === mainId).roots, ['/srv/mcp/data']);
    } finally {
      await world.setSettings('main', { mode: 'read', roots: ['/srv/mcp'] });
    }
    assert.equal((await read(mainId, '/srv/mcp/deny/notes.txt')).isError, false, 'restored');
  });

  it('a server with no cloud roots is never sent a command: roots_not_configured', async () => {
    await world.setSettings('main', { mode: 'read', roots: [] });
    try {
      const res = await read(mainId, '/srv/mcp/data/hello.txt');
      assert.equal(res.code, 'roots_not_configured');
      assert.equal(res.data.error.retryable, false);
    } finally {
      await world.setSettings('main', { mode: 'read', roots: ['/srv/mcp'] });
    }
  });

  it('roots the administration cannot accept are refused when they are set (relative, NUL, too many)', async () => {
    const path = `/api/clusters/${world.cluster}/servers/${mainId}/mcp`;
    for (const bad of [['relative/dir'], ['/srv/mcp\u0000x'], Array.from({ length: 65 }, (_, i) => `/srv/r${i}`), ['/srv/mcp/../..']]) {
      const res = await world.rest.as(world.owner, 'PUT', path, { mode: 'read', roots: bad });
      assert.ok(res.status >= 400 && res.status < 500, `${JSON.stringify(bad).slice(0, 60)} -> ${res.status} ${res.text.slice(0, 120)}`);
    }
    assert.deepEqual((await world.getSettings('main')).roots, ['/srv/mcp'], 'unchanged');
  });

  liveNarrowing();

  function liveNarrowing() {
    const toml = '/etc/vezha/agent.toml';
    const container = () => world.servers.live.container;
    after(async () => {
      // whatever a test left, the live agent is back to its startup policy
      await sh(container(), `sed -i 's/^enabled = false/enabled = true/; s#^roots = .*#roots = ["/srv/mcp"]#' ${toml}`);
    });

    it('LIVE narrowing: the operator switches [mcp_fs] off in agent.toml of the RUNNING agent and it holds at the next call, as mcp_fs_disabled', async () => {
      assert.equal((await read(liveId, '/srv/mcp/data/hello.txt')).isError, false);
      await sh(container(), `sed -i 's/^enabled = true/enabled = false/' ${toml}`);
      const off = await read(liveId, '/srv/mcp/data/hello.txt');
      assert.equal(off.code, 'mcp_fs_disabled', `the word reaches the client as itself, not as agent_bad_response: ${off.text.slice(0, 200)}`);
      assert.equal(off.data.error.retryable, false);
      const probe = await world.probe('live');
      assert.equal(probe.state, 'disabled', JSON.stringify(probe));
      await sh(container(), `sed -i 's/^enabled = false/enabled = true/' ${toml}`);
      assert.equal((await read(liveId, '/srv/mcp/data/hello.txt')).isError, false, 'and back on');
    });

    it('LIVE narrowing of the roots holds at once; a root ADDED live does not widen the startup policy', async () => {
      await sh(container(), `sed -i 's#^roots = .*#roots = ["/srv/mcp/pub"]#' ${toml}`);
      assert.equal((await read(liveId, '/srv/mcp/pub/open.txt')).isError, false);
      assert.equal((await read(liveId, '/srv/mcp/data/hello.txt')).code, 'mcp_fs_denied');
      await sh(container(), `sed -i 's#^roots = .*#roots = ["/srv/mcp", "/srv/outside"]#' ${toml}`);
      assert.equal((await read(liveId, '/srv/outside/outside.txt')).code, 'mcp_fs_denied', 'a live root outside the startup roots is dropped');
      assert.equal((await read(liveId, '/srv/mcp/data/hello.txt')).isError, false);
    });

    it('a broken agent.toml fails CLOSED (the feature is off until the file is good again)', async () => {
      await sh(container(), `cp ${toml} /tmp/agent.toml.keep && printf 'this is [not toml' >> ${toml}`);
      try {
        const res = await read(liveId, '/srv/mcp/data/hello.txt');
        assert.equal(res.isError, true, res.text.slice(0, 200));
        assert.ok(['mcp_fs_disabled', 'mcp_fs_denied'].includes(res.code), res.code);
      } finally {
        await sh(container(), `cp /tmp/agent.toml.keep ${toml}`);
      }
      assert.equal((await read(liveId, '/srv/mcp/data/hello.txt')).isError, false, 'good again');
    });
  }

  it('an agent started WITHOUT [mcp_fs] does not advertise the capability: refused before anything is sent', async () => {
    const nocap = world.id('nocap');
    // a token of its own: the denied rows of a token are coalesced to one a minute, so its first refusal is the one on record
    const own = world.client(await world.mint({ name: 'roots-nocap' }), 'modern');
    const res = await own.tool('read_file', { server_id: nocap, path: '/srv/mcp/data/hello.txt' });
    assert.equal(res.code, 'agent_incapable');
    const listed = await client.tool('list_servers');
    assert.ok(!listed.data.servers.some((s) => s.server_id === nocap));
    const probe = await world.rest.as(world.owner, 'GET', `/api/clusters/${world.cluster}/servers/${nocap}/mcp/probe`);
    assert.equal(probe.status, 409, 'the REST probe says so too');
    assert.equal((await world.getSettings('nocap')).agentCapable, false);
    const rows = await world.callRows('roots-nocap');
    assert.ok(rows.some((r) => r.metadata.reason === 'agent_incapable'), `and it is on record: ${JSON.stringify(rows.map((r) => r.metadata))}`);
  });

  it('the probe of a capable agent states its policy as counts and limits, never as paths', async () => {
    const probe = await world.probe('main');
    assert.deepEqual([probe.state, probe.rootCount, probe.platformSupported, probe.capabilities], ['ok', 1, true, ['mcp_fs_v1']]);
    assert.equal(probe.maxReadBytes, 262_144);
    assert.ok(!JSON.stringify(probe).includes('/srv'));
  });
}
