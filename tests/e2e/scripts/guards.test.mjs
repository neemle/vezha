// Guards of the suite's own secret handling (VEZHA-26 R3 QA-fix). Run: `npm run test:guards`
// (node --test, no stack needed; the third test starts `playwright test` but it stops in global
// setup, before any browser or request). Each guard exists because the thing it guards was once a
// finding: a literal admin password, users that were never deleted, artifacts that nobody scanned.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { deflateRawSync } from 'node:zlib';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p) => readFileSync(join(root, p), 'utf8');
const stackSource = () => read('fixtures/stack.ts');

// The lifecycle module has no imports besides Node's own, so Node runs it directly (type
// stripping: Node 22.18+ / 24). A failure to load it fails the tests that need it, with the reason.
let lifecycle;
let secretsMod;
let loadError;
try {
  lifecycle = await import('../fixtures/lifecycle.ts');
  secretsMod = await import('../fixtures/secrets.ts');
} catch (e) {
  loadError = e;
}
const needLifecycle = () => assert.ok(lifecycle && secretsMod, `fixtures/lifecycle.ts did not load: ${loadError}`);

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
  // the teardown is a thin call of lifecycle.runTeardown (behaviour tested below with a fake API)
  assert.match(td, /await runTeardown\(adminApi,/, 'global teardown does not run the teardown');
  // the only way out before the deletion is the documented switch for a smoke-only run
  const returns = td.match(/\breturn\b[^\n]*/g) || [];
  assert.equal(returns.length, 1, 'global teardown has a return other than the smoke-only switch');
  assert.match(td, /VEZHA_E2E_SKIP_USER_SETUP === '1'\) return;/);
  const setup = read('global-setup.ts');
  assert.match(setup, /await sweepStaleUsers\(runId, startedAt\)/);
  assert.match(setup, /await ensureRunAttribute\(\)/);
  const pkg = JSON.parse(read('package.json'));
  assert.equal(pkg.scripts['scan:artifacts'], 'sh scripts/scan-artifacts.sh');
  assert.match(pkg.scripts['check:users'], /count-test-users\.mjs/);
  assert.match(pkg.scripts['test:checked'], /scan-artifacts\.sh/, 'test:checked does not scan');
  assert.match(pkg.scripts['test:checked'], /count-test-users\.mjs/, 'test:checked does not count users');
  assert.match(pkg.scripts['test:checked'], /VEZHA_E2E_DEFER_SECRETS_CLEANUP=1 playwright test/, 'test:checked does not defer the secrets cleanup to the scan');
  assert.match(pkg.scripts['test:checked'], /scan-artifacts\.sh --purge --cleanup/, 'the scan of test:checked does not remove the state');
  assert.ok(!/--allow-empty/.test(pkg.scripts['test:checked']), 'test:checked lets an empty scan pass');
  assert.match(cfg, /reporter:\s*\[\['list'\],\s*\['html'/, 'the HTML report must always be written (the scan needs an artifact directory)');
  assert.match(stackSource(), /attributes:\s*\{\s*\[RUN_ATTRIBUTE\]:\s*\[user\.runId\]\s*\}/, 'the fixture does not set the run attribute');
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

// ---- TL notes (run8-r3notes): what the scan must find, and must refuse to call clean ----

/** What a browser writes for a form post (`application/x-www-form-urlencoded`): `!` becomes `%21`. */
const formEncode = (s) => new URLSearchParams({ a: s }).toString().slice(2);

function scanArgs(state, args, { cwd, env = {} } = {}) {
  const e = { ...process.env, VEZHA_E2E_STATE_DIR: state };
  delete e.VEZHA_E2E_KC_ADMIN_PASSWORD;
  delete e.VEZHA_E2E_ARTIFACT_ROOT;
  Object.assign(e, env);
  return spawnSync('sh', [join(root, 'scripts/scan-artifacts.sh'), ...args], { encoding: 'utf8', env: e, cwd });
}

const SECRET = 'Pw-0123456789abcdef0123456789abcdef!';

function withState(fn) {
  const tmp = mkdtempSync(join(tmpdir(), 'e2e-scan-guard2-'));
  try {
    const state = join(tmp, 'state');
    mkdirSync(state);
    writeFileSync(join(state, 'secrets.txt'), SECRET + '\n');
    const art = join(tmp, 'art');
    mkdirSync(art);
    fn({ tmp, state, art });
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}

test('a form-encoded body (the password ends with "!", which a form writes as %21) is found, and so is its base64', () => {
  withState(({ state, art }) => {
    // the generated passwords end with "!": encodeURIComponent leaves it, a form post does not
    assert.equal(encodeURIComponent(SECRET), SECRET);
    assert.ok(formEncode(SECRET).endsWith('%21'));
    writeFileSync(join(art, 'body.txt'), `username=r3-x&password=${formEncode(SECRET)}&credentialId=`);
    let r = scanArgs(state, [art]);
    assert.equal(r.status, 1, `a %21 form body must be found: ${r.stdout}${r.stderr}`);
    assert.match(r.stderr, /form-encoded/);
    assert.ok(!(r.stdout + r.stderr).includes(SECRET) && !(r.stdout + r.stderr).includes(formEncode(SECRET)), 'the scan printed the secret');
    // lower-case hex escapes
    rmSync(join(art, 'body.txt'));
    writeFileSync(join(art, 'lower.txt'), formEncode(SECRET).replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase()));
    r = scanArgs(state, [art]);
    assert.equal(r.status, 1, 'lower-case %21 is the same escape');
    // base64 of the url-encoded body, in a file and as a JSON "postData" value
    rmSync(join(art, 'lower.txt'));
    const body = `username=r3-x&password=${formEncode(SECRET)}`;
    writeFileSync(join(art, 'har.json'), JSON.stringify({ postData: Buffer.from(body).toString('base64') }));
    r = scanArgs(state, [art]);
    assert.equal(r.status, 1, 'base64 of the form-encoded body');
  });
});

test('base64 of a secret is found at every alignment (offset 0, 1, 2 of the raw bytes) and with any suffix', () => {
  withState(({ state, art }) => {
    const forms = { raw: SECRET, form: formEncode(SECRET) };
    const planted = [];
    for (const [kind, text] of Object.entries(forms)) {
      for (let before = 0; before < 6; before++) {
        for (let after = 0; after < 4; after++) {
          const payload = Buffer.from('QRSTUV'.slice(0, before) + text + 'wxyz'.slice(0, after));
          const name = `b64-${kind}-${before}-${after}.txt`;
          writeFileSync(join(art, name), `{"data":"${payload.toString('base64')}"}`);
          planted.push(name);
        }
      }
    }
    // the URL-safe alphabet is the same data
    writeFileSync(
      join(art, 'b64-urlsafe.txt'),
      Buffer.from(`xx${SECRET}yy`).toString('base64').replace(/\+/g, '-').replace(/\//g, '_'),
    );
    planted.push('b64-urlsafe.txt');
    const r = scanArgs(state, [art]);
    assert.equal(r.status, 1);
    const missed = planted.filter((n) => !r.stderr.includes(join(art, n)));
    assert.deepEqual(missed, [], `base64 payloads that were not found: ${missed.join(', ')}`);
  });
});

test('base64 of an unrelated text is not a finding', () => {
  withState(({ state, art }) => {
    writeFileSync(join(art, 'ok.txt'), Buffer.from('username=r3-x&password=%2A%2A%2A and Pw-prefix only').toString('base64'));
    const r = scanArgs(state, [art]);
    assert.equal(r.status, 0, `${r.stdout}${r.stderr}`);
  });
});

test('a scan of zero files fails: an empty directory, a missing directory, the wrong working directory', () => {
  withState(({ tmp, state, art }) => {
    // empty directory
    let r = scanArgs(state, [art]);
    assert.equal(r.status, 3, `${r.stdout}${r.stderr}`);
    assert.match(r.stderr, /NOTHING SCANNED/);
    // a directory that is not there (a typo) is an error even with --allow-empty
    r = scanArgs(state, ['--allow-empty', join(tmp, 'nope')]);
    assert.equal(r.status, 3);
    assert.match(r.stderr, /directory not found/);
    // the explicit switch for a run that has no artifacts by design
    r = scanArgs(state, ['--allow-empty', art]);
    assert.equal(r.status, 0, `${r.stdout}${r.stderr}`);
    assert.match(r.stdout, /allowed by --allow-empty/);

    // the default directories belong to the script, not to the working directory: an artifact
    // root without any file fails, whatever directory the script is started from
    const elsewhere = join(tmp, 'elsewhere');
    mkdirSync(elsewhere);
    const root2 = join(tmp, 'root2');
    mkdirSync(join(root2, 'test-results'), { recursive: true });
    r = scanArgs(state, [], { cwd: elsewhere, env: { VEZHA_E2E_ARTIFACT_ROOT: root2 } });
    assert.equal(r.status, 3, `${r.stdout}${r.stderr}`);
    // with a file in them, started from the other directory, they are scanned (and the secret is found)
    writeFileSync(join(root2, 'test-results', 'trace.txt'), SECRET);
    r = scanArgs(state, [], { cwd: elsewhere, env: { VEZHA_E2E_ARTIFACT_ROOT: root2 } });
    assert.equal(r.status, 1, `${r.stdout}${r.stderr}`);
    assert.match(r.stderr, /trace\.txt/);

    // a decoy `test-results/` in the working directory is NOT what the default scans (it would have
    // been before): with no artifact root given the script looks next to itself. The script is
    // copied to <tmp>/copy/scripts, so "next to it" is <tmp>/copy, which holds nothing yet.
    const decoy = join(tmp, 'decoy');
    mkdirSync(join(decoy, 'test-results'), { recursive: true });
    writeFileSync(join(decoy, 'test-results', 'leak.txt'), SECRET);
    mkdirSync(join(tmp, 'copy', 'scripts'), { recursive: true });
    for (const f of ['scan-artifacts.sh', 'scan-artifacts.mjs']) copyFileSync(join(root, 'scripts', f), join(tmp, 'copy', 'scripts', f));
    const run = () =>
      spawnSync('sh', [join(tmp, 'copy', 'scripts', 'scan-artifacts.sh')], {
        encoding: 'utf8',
        cwd: decoy,
        env: { ...process.env, VEZHA_E2E_STATE_DIR: state, VEZHA_E2E_ARTIFACT_ROOT: '', VEZHA_E2E_KC_ADMIN_PASSWORD: '' },
      });
    r = run();
    assert.equal(r.status, 3, `the working directory's test-results was scanned: ${r.stdout}${r.stderr}`);
    mkdirSync(join(tmp, 'copy', 'playwright-report'));
    writeFileSync(join(tmp, 'copy', 'playwright-report', 'index.html'), `<p>${SECRET}</p>`);
    r = run();
    assert.equal(r.status, 1, `the script's own directory was not scanned: ${r.stdout}${r.stderr}`);
    assert.match(r.stderr, /copy.playwright-report.index\.html/);
  });
});

function statExists(p) {
  try {
    statSync(p);
    return true;
  } catch {
    return false;
  }
}

test('--cleanup removes the state directory on every outcome, also when nothing was scanned', () => {
  withState(({ state, art }) => {
    const r = scanArgs(state, ['--cleanup', art]); // zero files: exit 3
    assert.equal(r.status, 3);
    assert.throws(() => statSync(state), 'the state directory (secrets.txt) is still there');
  });
});

// ---- the user lifecycle against a fake Keycloak admin API ----

const MIN = 60_000;
const NOW = 1_800_000_000_000;

function fakeAdmin(users, { failDelete = new Set(), failList = false } = {}) {
  const deleted = [];
  const attempted = [];
  return {
    deleted,
    attempted,
    async deleteUser(id) {
      attempted.push(id);
      if (failDelete.has(id)) throw new Error(`HTTP 500 for ${id}`);
      deleted.push(id);
    },
    async listTestUsers() {
      if (failList) throw new Error('HTTP 503');
      return users;
    },
  };
}

const kcUser = (id, over = {}) => ({
  id,
  username: `r3-t-${id}`,
  email: `r3-t-${id}@example.test`,
  createdTimestamp: NOW - 120 * MIN,
  attributes: { vezha_e2e_run: ['old-run'] },
  ...over,
});

test('the sweeper deletes only marked users of other runs that are older than the grace period', async () => {
  needLifecycle();
  const users = [
    kcUser('old-marked'), // yes
    kcUser('own-run', { attributes: { vezha_e2e_run: ['cur'] } }), // this run's: never
    kcUser('young-marked', { createdTimestamp: NOW - 10 * MIN }), // a concurrent run: not yet
    kcUser('at-grace', { createdTimestamp: NOW - 30 * MIN }), // exactly the grace: not older
    kcUser('no-marker', { attributes: {} }), // somebody's own r3- user
    kcUser('no-attrs', { attributes: undefined }),
    kcUser('wrong-domain', { email: 'r3-x@corp.example' }),
    kcUser('no-email', { email: undefined }),
    kcUser('wrong-prefix', { username: 'alice' }),
    kcUser('no-created', { createdTimestamp: undefined }),
    kcUser('marked-string', { attributes: { vezha_e2e_run: 'old-run' } }), // attribute as a plain string
    kcUser('empty-marker', { attributes: { vezha_e2e_run: [''] } }),
  ];
  const api = fakeAdmin(users);
  const r = await lifecycle.sweepStale(api, { runId: 'cur', now: NOW, graceMs: lifecycle.sweepGraceMs({}) });
  assert.deepEqual(api.deleted.sort(), ['marked-string', 'old-marked']);
  assert.equal(r.deleted, 2);
  assert.deepEqual(r.errors, []);
});

test('the grace period is 30 minutes by default and never 0', () => {
  needLifecycle();
  assert.equal(lifecycle.sweepGraceMs({}), 30 * MIN);
  assert.equal(lifecycle.sweepGraceMs({ VEZHA_E2E_SWEEP_GRACE_MIN: '' }), 30 * MIN);
  assert.equal(lifecycle.sweepGraceMs({ VEZHA_E2E_SWEEP_GRACE_MIN: '90' }), 90 * MIN);
  for (const bad of ['0', '-5', '0.5', 'abc', 'NaN', 'Infinity']) {
    assert.throws(() => lifecycle.sweepGraceMs({ VEZHA_E2E_SWEEP_GRACE_MIN: bad }), /at least 1/, bad);
  }
  // and the sweeper itself refuses a zero grace
  return assert.rejects(lifecycle.sweepStale(fakeAdmin([]), { runId: 'cur', now: NOW, graceMs: 0 }), /grace/);
});

test('the sweeper keeps going after a failed delete and reports it', async () => {
  needLifecycle();
  const api = fakeAdmin([kcUser('a'), kcUser('b'), kcUser('c')], { failDelete: new Set(['a']) });
  const r = await lifecycle.sweepStale(api, { runId: 'cur', now: NOW, graceMs: 30 * MIN });
  assert.deepEqual(api.attempted, ['a', 'b', 'c']);
  assert.equal(r.deleted, 2);
  assert.equal(r.errors.length, 1);
  assert.match(r.errors[0], /^a:/);
});

test('cleanUpRun deletes the recorded ids and the users of THIS run, never another run\'s', async () => {
  needLifecycle();
  const users = [
    kcUser('recorded', { attributes: { vezha_e2e_run: ['cur'] } }),
    kcUser('unrecorded', { attributes: { vezha_e2e_run: ['cur'] }, createdTimestamp: NOW }),
    kcUser('other-run', { attributes: { vezha_e2e_run: ['concurrent'] }, createdTimestamp: NOW }),
    kcUser('no-marker', { attributes: {}, createdTimestamp: NOW }),
    kcUser('cur-wrong-domain', { attributes: { vezha_e2e_run: ['cur'] }, email: 'x@corp.example' }),
  ];
  const api = fakeAdmin(users);
  const r = await lifecycle.cleanUpRun(api, { runId: 'cur', recordedIds: ['recorded', 'gone-already'] });
  assert.deepEqual(api.deleted.sort(), ['gone-already', 'recorded', 'unrecorded']);
  assert.equal(r.deleted, 3);
});

test('cleanUpRun does not stop at the first failed delete: it tries all and fails at the end listing the ids', async () => {
  needLifecycle();
  const api = fakeAdmin([], { failDelete: new Set(['u1', 'u3']) });
  await assert.rejects(
    lifecycle.cleanUpRun(api, { runId: 'cur', recordedIds: ['u1', 'u2', 'u3', 'u4'] }),
    (e) => {
      assert.match(e.message, /u1/);
      assert.match(e.message, /u3/);
      assert.ok(!/ids: [^;]*u2/.test(e.message), 'a deleted id is listed as left');
      assert.match(e.message, /2 of 4/);
      return true;
    },
  );
  assert.deepEqual(api.attempted, ['u1', 'u2', 'u3', 'u4']);
  assert.deepEqual(api.deleted, ['u2', 'u4']);
});

test('cleanUpRun still deletes the recorded ids when the listing fails, and says so', async () => {
  needLifecycle();
  const api = fakeAdmin([], { failList: true });
  await assert.rejects(lifecycle.cleanUpRun(api, { runId: 'cur', recordedIds: ['u1', 'u2'] }), /listing the run's users/);
  assert.deepEqual(api.deleted, ['u1', 'u2']);
});

test('the realm profile gets the run attribute declared once, and is left alone when it is there', () => {
  needLifecycle();
  const base = { attributes: [{ name: 'username' }, { name: 'email' }], groups: [] };
  const first = lifecycle.withRunAttribute(base);
  assert.equal(first.changed, true);
  assert.deepEqual(first.profile.attributes.map((a) => a.name), ['username', 'email', 'vezha_e2e_run']);
  assert.deepEqual(first.profile.attributes.at(-1).permissions, { view: ['admin'], edit: ['admin'] });
  assert.deepEqual(first.profile.groups, []);
  assert.equal(lifecycle.withRunAttribute(first.profile).changed, false);
  assert.equal(lifecycle.withRunAttribute({ attributes: [], unmanagedAttributePolicy: 'ENABLED' }).changed, false);
});

// ---- the secrets file: created owner-only, removed by the teardown ----

function stateWithRun(tmp, { users = ['u1', 'u2'], runId = 'cur' } = {}) {
  const dir = join(tmp, 'vezha-e2e-state');
  mkdirSync(dir, { mode: 0o700 });
  writeFileSync(join(dir, 'secrets.txt'), `${SECRET}\n`, { mode: 0o600 });
  writeFileSync(join(dir, 'users.txt'), users.join('\n') + '\n');
  writeFileSync(join(dir, 'started.json'), JSON.stringify({ startedAt: NOW, runId }));
  return dir;
}

test('teardown deletes the run\'s users and removes secrets.txt (and the rest of the state)', async () => {
  needLifecycle();
  const tmp = mkdtempSync(join(tmpdir(), 'e2e-teardown-'));
  try {
    const dir = stateWithRun(tmp);
    const api = fakeAdmin([kcUser('u3', { attributes: { vezha_e2e_run: ['cur'] } })]);
    const r = await lifecycle.runTeardown(api, { stateDir: dir, env: {} });
    assert.equal(r.deleted, 3);
    assert.deepEqual(api.deleted.sort(), ['u1', 'u2', 'u3']);
    assert.throws(() => statSync(join(dir, 'secrets.txt')), 'secrets.txt is still on disk after the teardown');
    assert.throws(() => statSync(dir), 'the (now empty) state directory is still there');
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('teardown removes secrets.txt even when a deletion fails (and still fails, with the id)', async () => {
  needLifecycle();
  const tmp = mkdtempSync(join(tmpdir(), 'e2e-teardown-'));
  try {
    const dir = stateWithRun(tmp);
    const api = fakeAdmin([], { failDelete: new Set(['u1']) });
    await assert.rejects(lifecycle.runTeardown(api, { stateDir: dir, env: {} }), /u1/);
    assert.deepEqual(api.deleted, ['u2'], 'the other user was still deleted');
    assert.throws(() => statSync(join(dir, 'secrets.txt')), 'secrets.txt survived a failed teardown');
    // the ids of what is left stay for the report and the next sweep
    assert.ok(statExists(join(dir, 'users.txt')));
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('teardown with the scan pending (test:checked) keeps only secrets.txt, for the scan to read and remove', async () => {
  needLifecycle();
  const tmp = mkdtempSync(join(tmpdir(), 'e2e-teardown-'));
  try {
    const dir = stateWithRun(tmp);
    await lifecycle.runTeardown(fakeAdmin([]), { stateDir: dir, env: { VEZHA_E2E_DEFER_SECRETS_CLEANUP: '1' } });
    assert.ok(statExists(join(dir, 'secrets.txt')));
    assert.ok(!statExists(join(dir, 'users.txt')));
    // the scan that follows removes it with --cleanup (see the --cleanup guard above)
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('secrets.txt is created owner-only (0600) in a 0700 directory, and the admin password never goes into it', () => {
  needLifecycle();
  const tmp = mkdtempSync(join(tmpdir(), 'e2e-secrets-'));
  const keep = process.env.VEZHA_E2E_STATE_DIR;
  try {
    process.env.VEZHA_E2E_STATE_DIR = join(tmp, 'state');
    secretsMod.registerSecret('Pw-abcdef0123456789!');
    secretsMod.registerSecret('admin-password-never-written', false);
    const file = join(tmp, 'state', 'secrets.txt');
    const text = readFileSync(file, 'utf8');
    assert.ok(text.includes('Pw-abcdef0123456789!'));
    assert.ok(!text.includes('admin-password-never-written'), 'a secret registered with persist=false reached the disk');
    if (process.platform !== 'win32') {
      assert.equal(statSync(file).mode & 0o777, 0o600, 'secrets.txt is not 0600');
      assert.equal(statSync(join(tmp, 'state')).mode & 0o777, 0o700, 'the state directory is not 0700');
    }
  } finally {
    if (keep === undefined) delete process.env.VEZHA_E2E_STATE_DIR;
    else process.env.VEZHA_E2E_STATE_DIR = keep;
    rmSync(tmp, { recursive: true, force: true });
  }
});
