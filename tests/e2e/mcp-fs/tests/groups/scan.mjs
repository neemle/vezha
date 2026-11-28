// Last group: the planted-secret scan. The suite has read a file whose CONTENT carries one secret and listed
// a directory in which a file's NAME carries another, through a local agent and through an agent on another
// node. The secrets may be in the tool results of those reads and NOWHERE else: not in a log of the backend
// (every mode, at debug level with the MCP trace on), not in a log of an agent (debug), not in the NATS
// server's log, not in an audit row, not in any row of any table of the database. The same holds for every
// token the run minted and for the Keycloak admin password: none is in a log or in the database in clear.
import { it, before } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { logs, exec, PREFIX as P } from '../../lib/docker.mjs';
import { OUT_DIR } from '../../lib/world.mjs';

/** The needles found in a text, by name. Exported for the self-check: a scan that cannot find is worthless. */
export function findings(text, needles) {
  const found = needles.filter((n) => n.value && text.includes(n.value)).map((n) => n.name);
  // the PATTERN of a token (TL-V25-07, BA control 5), not only the tokens this run minted: any `vzm_` credential
  // in a log or a row is a leak, whoever minted it. The flood's invalid tokens are the only ones that may be sent.
  if (/vzm_[A-Za-z0-9_-]{49}/.test(text)) found.push('a vzm_ token pattern');
  return found;
}

/**
 * The two reads the scan is about, in both eras, through the local and the relayed agent. They run BEFORE the
 * flood of invalid tokens (a token's first use during a flood from its own source is braked: the residual the
 * A5 notes name), with tokens minted here.
 */
export function plant(world) {
  it('the content of one file and the name of another reach the client, through the local agent and the relayed one, in both eras', async () => {
    for (const era of ['modern', 'legacy']) {
      const client = world.client(await world.mint({ name: `scan-${era}` }), era);
      if (era === 'legacy') await client.initialize();
      for (const key of ['main', 'relay']) {
        const read = await client.tool('read_file', { server_id: world.id(key), path: '/srv/mcp/data/planted-content.txt' });
        assert.ok(read.data?.content.includes(world.secrets.content), `${key}/${era}: the client gets the content it asked for: ${read.text.slice(0, 200)}`);
        const list = await client.tool('list_directory', { server_id: world.id(key), path: '/srv/mcp/data' });
        assert.ok(list.data?.entries.some((e) => e.name.includes(world.secrets.name)), `${key}/${era}: the listing names the file`);
      }
    }
  });
}

export function scan(world) {
  const secrets = [
    { name: 'content secret', value: world.secrets.content },
    { name: 'name secret', value: world.secrets.name },
  ];
  const tokenNeedles = () => world.minted.map((t, i) => ({ name: `minted token #${i}`, value: t }));
  const everywhere = () => [...secrets, ...tokenNeedles(), { name: 'Keycloak admin password', value: process.env.E2E_KC_ADMIN_PASSWORD }];
  let logTexts;

  before(async () => {
    logTexts = {};
    const containers = ['api', 'api-off', 'enroll', 'ingress', 'nats', 'agent-main', 'agent-narrow', 'agent-nocap', 'agent-live', 'agent-relay'];
    for (const name of containers) logTexts[name] = await logs(`${P}-${name}`);
    fs.mkdirSync(`${OUT_DIR}/logs`, { recursive: true });
    for (const [name, text] of Object.entries(logTexts)) fs.writeFileSync(`${OUT_DIR}/logs/${name}.log`, text);
  });

  it('the scan can find: a text that holds a secret is reported, and the logs it reads are real (not empty)', () => {
    assert.deepEqual(findings(`xx ${world.secrets.content} yy`, secrets), ['content secret']);
    assert.deepEqual(findings('clean', secrets), []);
    assert.ok(logTexts.api.length > 5_000, `the backend log is ${logTexts.api.length} bytes`);
    assert.ok(/DEBUG vezha_backend::grpc_modes/.test(logTexts.api), 'the backend log is at debug level (the agent frames are traced), with the MCP trace filter on');
    assert.ok(/vezha_agent/.test(logTexts['agent-main']), 'and the agent log is the agent\'s');
    assert.ok(/DEBUG/.test(logTexts['agent-main']), 'at debug level');
  });

  it('the secrets are in the tool result of the read that asked for them, and in no other answer the client got', () => {
    const readers = world.seen.filter((s) => s.text.includes(world.secrets.content));
    const listers = world.seen.filter((s) => s.text.includes(world.secrets.name));
    assert.ok(readers.length >= 4 && listers.length >= 4, `the client saw the content ${readers.length} times and the name ${listers.length} times`);
    for (const s of readers) {
      assert.equal(s.params.name, 'read_file', `content in an answer to ${s.method}/${s.params.name}`);
      assert.match(s.params.arguments.path, /planted-content\.txt$/);
    }
    for (const s of listers) {
      assert.equal(s.params.name, 'list_directory', `the name in an answer to ${s.method}/${s.params.name}`);
      assert.equal(s.params.arguments.path, '/srv/mcp/data');
    }
    // and no token is ever echoed back by the server
    for (const s of world.seen) for (const f of findings(s.text, tokenNeedles())) assert.fail(`${f} in an answer to ${s.method}`);
  });

  for (const name of ['api', 'api-off', 'enroll', 'ingress']) {
    it(`no secret, no token and no password in the log of the backend (${name})`, () => {
      assert.deepEqual(findings(logTexts[name], everywhere()), []);
    });
  }
  for (const name of ['agent-main', 'agent-narrow', 'agent-nocap', 'agent-live', 'agent-relay']) {
    it(`no secret and no token in the log of the agent (${name})`, () => {
      assert.deepEqual(findings(logTexts[name], everywhere()), []);
    });
  }

  it('the agent logs one line per file command (a fingerprint of the path, never the path), and the agent without [mcp_fs] got none', () => {
    const lines = (name) => logTexts[name].split('\n').filter((l) => l.includes('mcp_fs request'));
    assert.equal(lines('agent-nocap').length, 0, 'the backend refused every call to it before anything was sent');
    const main = lines('agent-main');
    assert.ok(main.length > 50, `${main.length} commands on the main agent`);
    for (const line of main) {
      assert.match(line, /path_fp=[0-9a-f]{12} path_len=\d+/);
      assert.ok(!line.includes('/srv/'), 'no path in an agent log line');
    }
    assert.ok(lines('agent-live').some((l) => l.includes('outcome=mcp_fs_denied reason=outside_roots')), 'a refusal is logged with its reason word');
  });

  it('no secret and no token in the NATS server log', () => {
    assert.ok(logTexts.nats.length > 100);
    assert.deepEqual(findings(logTexts.nats, everywhere()), []);
  });

  it('NATS PAYLOADS: the secrets cross NATS only for the agent on another node (the relay), and no token ever does', () => {
    const tap = world.tap;
    assert.ok(tap.messages > 100, `the tap saw ${tap.messages} messages`);
    const content = tap.matches.filter((m) => m.needle === 'content');
    assert.ok(content.length >= 1, 'positive control: the relayed answer is visible to the tap');
    const subjects = new Set(content.map((m) => m.subject.replace(/[0-9a-f]{8}-[0-9a-f-]{27}/g, '<id>').replace(/_INBOX\.[A-Za-z0-9.]+/, '_INBOX.<id>')));
    console.log(`    NATS payloads holding the content secret: ${content.length}, subjects: ${[...subjects].join(' | ')}`);
    // (that a read from a local agent adds none is proved where it happens, in the relay group)
    assert.ok(tap.matches.every((m) => m.needle === 'content' || m.needle === 'name'));
  });

  it('no audit row carries a secret, a token or the content of any file (the REST view of every row of the cluster)', async () => {
    const rows = await world.audit();
    assert.ok(rows.length > 50, `${rows.length} rows`);
    const text = JSON.stringify(rows);
    assert.deepEqual(findings(text, everywhere()), []);
    assert.ok(!text.includes('hello vezha'), 'nor the content of the small test file');
    const calls = rows.filter((r) => r.actorType === 'McpToken');
    assert.ok(calls.length > 40);
  });

  it('no row of any table of the database carries a secret or a token in clear', async () => {
    const psql = (sql) => exec(`${P}-psql`, ['psql', '-At', '-c', sql]);
    const tables = (await psql("select table_name from information_schema.tables where table_schema='public' and table_type='BASE TABLE'")).stdout.split('\n').filter(Boolean);
    assert.ok(tables.length > 20, `${tables.length} tables`);
    let rows = 0;
    const found = [];
    for (const table of tables) {
      const out = await psql(`copy (select row_to_json(t) from "${table}" t) to stdout`);
      assert.equal(out.code, 0, `${table}: ${out.stderr}`);
      rows += out.stdout.split('\n').length;
      for (const f of findings(out.stdout, everywhere())) found.push(`${f} in ${table}`);
    }
    assert.ok(rows > 100);
    assert.deepEqual(found, []);
  });
}
