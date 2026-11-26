#!/usr/bin/env node
// Post-run scan of the Playwright artifacts for the secrets of the run (VEZHA-26 R3 QA-fix).
//
//   node scripts/scan-artifacts.mjs [--purge] [--cleanup] [dir ...]
//
// Looks in `test-results/` and `playwright-report/` (or the directories given) for
//   * every secret the run registered (`fixtures/secrets.ts`: the test users' passwords, the
//     session cookie values, the join OTPs, the Keycloak admin token), read from the state
//     directory (VEZHA_E2E_STATE_DIR, default <tmpdir>/vezha-e2e-state/secrets.txt), and
//   * the Keycloak admin password from VEZHA_E2E_KC_ADMIN_PASSWORD,
// raw, URL-encoded and base64-encoded, inside plain files, inside zip archives (a Playwright trace
// is one; archives inside archives are opened too) and inside base64 data blocks of text files (the
// HTML report embeds its data as a base64 zip). It never prints a secret, only the file, the entry
// and which secret (by its position) was found.
//
// Exit 0: clean. Exit 1: something was found, or an archive could not be read (fail closed).
// Exit 2: nothing to look for (no secrets file and no admin password): a scan that cannot find
// anything must not pass. `--purge` deletes every file that held a secret (a retained trace of a
// failed test, for CI to upload what is left). `--cleanup` removes the state directory after the
// scan, which is the last reader of it.
//
// What it cannot see: text drawn in a screenshot or a video frame. The README says why none shows
// a password (the sign-in is not recorded, the Windows form's password field is masked).

import { existsSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { inflateRawSync } from 'node:zlib';

const args = process.argv.slice(2);
const purge = args.includes('--purge');
const cleanup = args.includes('--cleanup');
const dirs = args.filter((a) => !a.startsWith('--'));
if (dirs.length === 0) dirs.push('test-results', 'playwright-report');

const stateDir = process.env.VEZHA_E2E_STATE_DIR || join(tmpdir(), 'vezha-e2e-state');
const secretsFile = join(stateDir, 'secrets.txt');
const secrets = new Set();
if (existsSync(secretsFile)) {
  for (const line of readFileSync(secretsFile, 'utf8').split('\n')) if (line.length >= 8) secrets.add(line);
}
const admin = process.env.VEZHA_E2E_KC_ADMIN_PASSWORD;
if (admin && admin.length >= 8) secrets.add(admin);

if (secrets.size === 0) {
  console.error(
    `scan-artifacts: no secrets to look for (${secretsFile} is missing or empty and ` +
      'VEZHA_E2E_KC_ADMIN_PASSWORD is not set): a scan that cannot find anything fails.',
  );
  process.exit(2);
}

// the forms a secret takes in an artifact: as is, URL-encoded (a form POST body), base64
const needles = [];
[...secrets].forEach((s, i) => {
  const forms = new Set([s, encodeURIComponent(s), Buffer.from(s).toString('base64').replace(/=+$/, '')]);
  for (const f of forms) needles.push({ index: i + 1, buf: Buffer.from(f) });
});

const findings = []; // {file, where, secret}
const unreadable = [];

function scanBuffer(buf, file, where) {
  for (const n of needles) {
    if (buf.includes(n.buf)) findings.push({ file, where, secret: n.index });
  }
  if (buf.length >= 4 && buf.readUInt32LE(0) === 0x04034b50) scanZip(buf, file, where);
  else scanBase64Blocks(buf, file, where);
}

// a base64 block that decodes to a zip: the HTML report keeps its data that way
function scanBase64Blocks(buf, file, where) {
  if (buf.length < 40 || buf.includes(0)) return; // binary: no embedded text blocks
  const text = buf.toString('latin1');
  // "UEsDB" is the base64 of a zip's first bytes ("PK\x03\x04")
  for (const m of text.matchAll(/UEsDB[A-Za-z0-9+/]{30,}={0,2}/g)) {
    let decoded;
    try {
      decoded = Buffer.from(m[0], 'base64');
    } catch {
      continue;
    }
    if (decoded.length > 4 && decoded.readUInt32LE(0) === 0x04034b50) {
      scanZip(decoded, file, `${where}#base64@${m.index}`);
    }
  }
}

function scanZip(buf, file, where) {
  try {
    // end of central directory: the last 0x06054b50 within the final 64 KiB
    let eocd = -1;
    for (let i = buf.length - 22; i >= Math.max(0, buf.length - 22 - 65535); i--) {
      if (buf.readUInt32LE(i) === 0x06054b50) {
        eocd = i;
        break;
      }
    }
    if (eocd < 0) throw new Error('no end of central directory');
    const count = buf.readUInt16LE(eocd + 10);
    let p = buf.readUInt32LE(eocd + 16);
    for (let k = 0; k < count; k++) {
      if (buf.readUInt32LE(p) !== 0x02014b50) throw new Error('bad central directory entry');
      const method = buf.readUInt16LE(p + 10);
      const compSize = buf.readUInt32LE(p + 20);
      const nameLen = buf.readUInt16LE(p + 28);
      const extraLen = buf.readUInt16LE(p + 30);
      const commentLen = buf.readUInt16LE(p + 32);
      const local = buf.readUInt32LE(p + 42);
      const name = buf.toString('utf8', p + 46, p + 46 + nameLen);
      p += 46 + nameLen + extraLen + commentLen;
      if (compSize === 0xffffffff || local === 0xffffffff) throw new Error('zip64 is not supported');
      if (buf.readUInt32LE(local) !== 0x04034b50) throw new Error('bad local header');
      const dataStart = local + 30 + buf.readUInt16LE(local + 26) + buf.readUInt16LE(local + 28);
      const raw = buf.subarray(dataStart, dataStart + compSize);
      let data;
      if (method === 0) data = raw;
      else if (method === 8) data = inflateRawSync(raw);
      else throw new Error(`compression method ${method}`);
      scanBuffer(data, file, `${where}!${name}`);
    }
  } catch (e) {
    unreadable.push({ file, where, why: e.message });
  }
}

function* walk(dir) {
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    const st = statSync(path);
    if (st.isDirectory()) yield* walk(path);
    else yield path;
  }
}

let files = 0;
for (const dir of dirs) {
  if (!existsSync(dir)) continue;
  for (const file of walk(dir)) {
    files++;
    scanBuffer(readFileSync(file), file, '');
  }
}

const dirty = [...new Set(findings.map((f) => f.file))];
for (const f of findings) {
  console.error(`SECRET #${f.secret} found in ${f.file}${f.where ? ` (${f.where})` : ''}`);
}
for (const u of unreadable) console.error(`UNREADABLE archive ${u.file} (${u.where || 'top'}): ${u.why}`);
console.log(
  `scan-artifacts: ${files} file(s) in ${dirs.join(', ')}, ${secrets.size} secret(s) looked for, ` +
    `${findings.length} finding(s) in ${dirty.length} file(s), ${unreadable.length} unreadable archive(s)`,
);

if (purge) {
  for (const f of new Set([...dirty, ...unreadable.map((u) => u.file)])) {
    rmSync(f, { force: true });
    console.error(`purged ${f}`);
  }
}
if (cleanup) rmSync(stateDir, { recursive: true, force: true });
process.exit(findings.length > 0 || unreadable.length > 0 ? 1 : 0);
