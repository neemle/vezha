// VEZHA-25 A7: the end-to-end and security regression of MCP read-only file access, against a REAL stack
// (backend, Keycloak, Postgres, NATS, real agents). One process, one world, the groups in order: some
// groups spend a limit or wait, so the order below is part of the design (the flood of invalid tokens is
// the last group that calls /mcp, the planted-secret scan is the very last). Run it with `scripts/mcp-e2e.sh`.
import { describe, after, it } from 'node:test';
import assert from 'node:assert/strict';
import { buildWorld } from '../lib/world.mjs';
import { happy } from './groups/happy.mjs';
import { attacks } from './groups/attacks.mjs';
import { roots } from './groups/roots.mjs';
import { audit } from './groups/audit.mjs';
import { lifecycle } from './groups/lifecycle.mjs';
import { relay } from './groups/relay.mjs';
import { rateLimits, hangup } from './groups/limits.mjs';
import { sdk } from './groups/sdk.mjs';
import { extras } from './groups/extras.mjs';
import { plant, scan } from './groups/scan.mjs';

const only = process.env.E2E_ONLY ? new RegExp(process.env.E2E_ONLY, 'i') : null;
const group = (name, fn) => describe(name, { skip: only && !only.test(name) ? 'not selected by E2E_ONLY' : false, timeout: 400_000 }, fn);

const world = await buildWorld();
after(async () => {
  await world.tap.stop();
});

// the shortest lifetime a token can have is 60 s: mint it now, use it once now, and the lifecycle group
// (which runs after more than a minute of other work) proves it is refused when it has run out
const expiring = { token: await world.mint({ name: 'expiring', ttl: 60 }), mintedAt: Date.now() };
expiring.firstUse = await world.client(expiring.token, 'modern').tool('read_file', { server_id: world.id('main'), path: '/srv/mcp/data/hello.txt' });

group('0 the world', () => {
  it('five real agents are enrolled and the licence, mode and roots of their servers are set through the API', async () => {
    assert.equal(Object.keys(world.servers).length, 5);
    for (const key of Object.keys(world.servers)) assert.equal((await world.getSettings(key)).mode, 'read', key);
    assert.equal(expiring.firstUse.isError, false);
  });
});
group('1 happy path', () => happy(world));
group('2 traversal, symlinks and the deny-list', () => attacks(world));
group('3 roots: the host policy is the unit of truth', () => roots(world));
group('4 the audit log', () => audit(world));
group('5 token lifecycle, kill switch, demotion and expiry', () => lifecycle(world, expiring));
group('6 an agent on another node (NATS relay)', () => relay(world));
group('7 a client that hangs up', () => hangup(world));
group('8 a real MCP client (the official SDK)', () => sdk(world));
group('8b hostile content, hard links, transport edges', () => extras(world));
group('9 the planted reads', () => plant(world));
group('10 limits: 429 and the flood of invalid tokens', () => rateLimits(world));
group('11 planted-secret scan of every log, NATS and the database', () => scan(world));
