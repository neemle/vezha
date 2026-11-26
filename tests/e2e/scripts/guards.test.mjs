// Guards of the suite's own secret handling (VEZHA-26 R3 QA-fix). Run: `npm run test:guards`
// (node --test, no stack needed; the third test starts `playwright test` but it stops in global
// setup, before any browser or request). Each guard exists because the thing it guards was once a
// finding: a literal admin password, users that were never deleted, artifacts that nobody scanned.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { deflateRawSync } from 'node:zlib';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p) => readFileSync(join(root, p), 'utf8');

function* files(dir) {
  for (const name of readdirSync(dir)) {
    if (['node_modules', 'test-results', 'playwright-report', 'package-lock.json'].includes(name)) continue;
    const path = join(dir, name);
    if (statSync(path).isDirectory()) yield* files(path);
    else yield path;
  }
}

test('no admin password literal in the sources, no fallback for the admin pair', () => {
  const self = fileURLToPath(import.meta.url);
  for (const f of files(root)) {
    if (f === self) continue;
    assert.ok(!/e2e-test-only/.test(readFileSync(f, 'utf8')), `${relative(root, f)} holds the old throwaway admin password`);
  }
  const stack = read('fixtures/stack.ts');
  assert.ok(
    !/VEZHA_E2E_KC_ADMIN(_PASSWORD)?\s*(\|\||\?\?)/.test(stack),
    'fixtures/stack.ts gives the Keycloak admin pair a default',
  );
  assert.match(stack, /VEZHA_E2E_KC_ADMIN and VEZHA_E2E_KC_ADMIN_PASSWORD must be set/);
});

test('no Playwright action is given a password as its text (the report titles a step with the value)', () => {
  for (const f of files(root)) {
    if (!/\.(ts|mjs)$/.test(f) || f === fileURLToPath(import.meta.url)) continue;
    const text = readFileSync(f, 'utf8');
    assert.ok(
      !/\.(fill|pressSequentially|type)\(\s*\w+\.password/i.test(text),
      `${relative(root, f)} passes a test user's password to fill/type: it would be a step title in the HTML report`,
    );
  }
});

test('the test users get a random password of at least 16 bytes', () => {
  const m = /password = `Pw-\$\{randomBytes\((\d+)\)/.exec(read('fixtures/stack.ts'));
  assert.ok(m, 'stack.ts: the password is not built from randomBytes');
  assert.ok(Number(m[1]) >= 16, `randomBytes(${m[1]}) is too short`);
});

test('a run without the admin pair stops in global setup with a clear message', () => {
  const env = { ...process.env };
  delete env.VEZHA_E2E_KC_ADMIN;
  delete env.VEZHA_E2E_KC_ADMIN_PASSWORD;
  delete env.VEZHA_E2E_SKIP_USER_SETUP;
  const r = spawnSync(
    'npx',
    ['playwright', 'test', 'tests/smoke.spec.ts', '--project=desktop-1920', '--reporter=line'],
    { cwd: root, env, encoding: 'utf8', timeout: 120_000 },
  );
  assert.notEqual(r.status, 0, 'the run did not fail');
  assert.match(r.stdout + r.stderr, /VEZHA_E2E_KC_ADMIN and VEZHA_E2E_KC_ADMIN_PASSWORD must be set/);
});

test('the user lifecycle and the artifact scan are wired', () => {
  const cfg = read('playwright.config.ts');
  assert.match(cfg, /globalSetup:\s*'\.\/global-setup\.ts'/);
  assert.match(cfg, /globalTeardown:\s*'\.\/global-teardown\.ts'/);
  assert.match(cfg, /trace:\s*'retain-on-failure'/);
  const td = read('global-teardown.ts');
  assert.match(td, /await cleanUpRun\(\)/, 'global teardown does not delete the run\'s users');
  // the only way out before the deletion is the documented switch for a smoke-only run
  const returns = td.match(/\breturn\b[^\n]*/g) || [];
  assert.equal(returns.length, 1, 'global teardown has a return other than the smoke-only switch');
  assert.match(td, /VEZHA_E2E_SKIP_USER_SETUP === '1'\) return;/);
  const stack = read('fixtures/stack.ts');
  assert.match(stack, /for \(const id of createdUserIds\(\)\)\s*\{\s*await deleteUser\(id\)/);
  const pkg = JSON.parse(read('package.json'));
  assert.equal(pkg.scripts['scan:artifacts'], 'sh scripts/scan-artifacts.sh');
  assert.match(pkg.scripts['check:users'], /count-test-users\.mjs/);
  assert.match(pkg.scripts['test:checked'], /scan-artifacts\.sh/, 'test:checked does not scan');
  assert.match(pkg.scripts['test:checked'], /count-test-users\.mjs/, 'test:checked does not count users');
  assert.ok(statSync(join(root, 'scripts/scan-artifacts.sh')).isFile());
  assert.ok(statSync(join(root, 'scripts/scan-artifacts.mjs')).isFile());
});

// ---- the scan itself, against artifacts built here ----

/** A zip with one deflated entry (what a trace is), written by hand: no zip tool needed. */
function zip(name, data) {
  const nameBuf = Buffer.from(name);
  const comp = deflateRawSync(data);
  const local = Buffer.alloc(30);
  local.writeUInt32LE(0x04034b50, 0);
  local.writeUInt16LE(20, 4);
  local.writeUInt16LE(8, 8); // deflate
  local.writeUInt32LE(comp.length, 18);
  local.writeUInt32LE(data.length, 22);
  local.writeUInt16LE(nameBuf.length, 26);
  const central = Buffer.alloc(46);
  central.writeUInt32LE(0x02014b50, 0);
  central.writeUInt16LE(20, 4);
  central.writeUInt16LE(20, 6);
  central.writeUInt16LE(8, 10);
  central.writeUInt32LE(comp.length, 20);
  central.writeUInt32LE(data.length, 24);
  central.writeUInt16LE(nameBuf.length, 28);
  const cdOffset = local.length + nameBuf.length + comp.length;
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(1, 8);
  eocd.writeUInt16LE(1, 10);
  eocd.writeUInt32LE(central.length + nameBuf.length, 12);
  eocd.writeUInt32LE(cdOffset, 16);
  return Buffer.concat([local, nameBuf, comp, central, nameBuf, eocd]);
}

function scan(state, artifacts, env = {}) {
  const e = { ...process.env, VEZHA_E2E_STATE_DIR: state, ...env };
  delete e.VEZHA_E2E_KC_ADMIN_PASSWORD;
  Object.assign(e, env);
  return spawnSync('sh', [join(root, 'scripts/scan-artifacts.sh'), artifacts], { encoding: 'utf8', env: e });
}

test('the scan finds a planted secret in a file, a zip, a base64 report block, and passes clean artifacts', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'e2e-scan-guard-'));
  try {
    const state = join(tmp, 'state');
    mkdirSync(state);
    const secret = 'Pw-0123456789abcdef0123456789abcdef!';
    writeFileSync(join(state, 'secrets.txt'), secret + '\n');
    const art = join(tmp, 'art');
    mkdirSync(art);
    writeFileSync(join(art, 'clean.txt'), 'nothing to see here, a Pw- prefix alone is not a secret');

    let r = scan(state, art);
    assert.equal(r.status, 0, `clean artifacts must pass: ${r.stdout}${r.stderr}`);

    // 1. plain text, and a form body (URL-encoded)
    writeFileSync(join(art, 'plain.txt'), `x password=${encodeURIComponent(secret)} y`);
    r = scan(state, art);
    assert.equal(r.status, 1, 'a URL-encoded secret in a file');
    assert.ok(!(r.stdout + r.stderr).includes(secret), 'the scan printed the secret');
    rmSync(join(art, 'plain.txt'));

    // 2. inside a zip (a trace): the entry is deflated, so a plain grep would miss it
    writeFileSync(join(art, 'trace.zip'), zip('0-trace.network', Buffer.from(`{"headers":[{"cookie":"${secret}"}]}`)));
    r = scan(state, art);
    assert.equal(r.status, 1, 'a secret inside a deflated zip entry');
    assert.match(r.stderr, /trace\.zip/);
    rmSync(join(art, 'trace.zip'));

    // 3. inside a base64 block of an HTML file whose payload is a zip (the HTML report)
    const inner = zip('report.json', Buffer.from(JSON.stringify({ step: `locator.fill("${secret}")` })));
    writeFileSync(join(art, 'index.html'), `<script>window.data="data:application/zip;base64,${inner.toString('base64')}"</script>`);
    r = scan(state, art);
    assert.equal(r.status, 1, 'a secret inside the HTML report\'s base64 zip');
    rmSync(join(art, 'index.html'));

    // 4. the admin password from the environment is looked for too
    writeFileSync(join(art, 'log.txt'), 'admin password is hunter2hunter2');
    r = scan(state, art, { VEZHA_E2E_KC_ADMIN_PASSWORD: 'hunter2hunter2' });
    assert.equal(r.status, 1, 'the admin password from the environment');
    rmSync(join(art, 'log.txt'));

    // 5. --purge deletes what held a secret
    writeFileSync(join(art, 'plain.txt'), secret);
    r = spawnSync('sh', [join(root, 'scripts/scan-artifacts.sh'), '--purge', art], {
      encoding: 'utf8',
      env: { ...process.env, VEZHA_E2E_STATE_DIR: state },
    });
    assert.equal(r.status, 1);
    assert.throws(() => statSync(join(art, 'plain.txt')), 'the file with the secret was not purged');

    // 6. nothing to look for: exit 2, never a green scan
    const empty = join(tmp, 'empty-state');
    mkdirSync(empty);
    r = scan(empty, art);
    assert.equal(r.status, 2, 'a scan with no secrets to look for must not pass');
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
