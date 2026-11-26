#!/usr/bin/env node
// Post-run scan of the Playwright artifacts for the secrets of the run (VEZHA-26 R3 QA-fix, TL notes).
//
//   node scripts/scan-artifacts.mjs [--purge] [--cleanup] [--allow-empty] [dir ...]
//
// Looks in `test-results/` and `playwright-report/` (or the directories given) for
//   * every secret the run registered (`fixtures/secrets.ts`: the test users' passwords, the
//     session cookie values, the join OTPs, the Keycloak admin token), read from the state
//     directory (VEZHA_E2E_STATE_DIR, default <tmpdir>/vezha-e2e-state/secrets.txt), and
//   * the Keycloak admin password from VEZHA_E2E_KC_ADMIN_PASSWORD,
// in these forms: as is, URL-encoded (`encodeURIComponent`, which leaves `!` alone), form-encoded
// (what a browser writes for `application/x-www-form-urlencoded`: `!` becomes `%21`, the generated
// passwords end with one; upper- and lower-case hex), and base64 (standard and URL-safe) of each of those at the three
// alignments a text can have inside a larger base64 payload (offset 0, 1 and 2 of the raw bytes:
// a payload that starts the secret at byte 1 or 2 shares no leading characters with the
// offset-0 encoding). Inside plain files, inside zip archives (a Playwright trace is one;
// archives inside archives are opened too) and inside base64 data blocks of text files (the HTML
// report embeds its data as a base64 zip). It never prints a secret, only the file, the entry,
// which secret (by its position) and which form was found.
//
// Where it looks: the default directories are resolved against the e2e directory that holds this
// script (or VEZHA_E2E_ARTIFACT_ROOT), NOT the current directory, so running it from another
// directory scans the same place. Directories given as arguments are resolved against the
// current directory, as written.
//
// Exit codes:
//   0  clean: at least one artifact file was scanned and none held a secret (or, with
//      --allow-empty, there was nothing to scan: for a run that passes by design without any
//      report or trace)
//   1  something was found, or an archive could not be read (fail closed)
//   2  nothing to look for (no secrets file and no admin password)
//   3  nothing to scan: a directory is missing or no file was scanned. A scan of zero files is a
//      scan that proves nothing, so it fails unless --allow-empty says it is expected. A run that
//      used `npm run test:checked` always has a `playwright-report/` (the config has the HTML
//      reporter), so there the case means the artifacts were not where they should be.
//
// `--purge` deletes every file that held a secret (a retained trace of a failed test, for CI to
// upload what is left). `--cleanup` removes the state directory after the scan (the last reader of
// it), on every outcome including the failures above.
//
// What it cannot see: text drawn in a screenshot or a video frame. The README says why none shows
// a password (the sign-in is not recorded, the Windows form's password field is masked).

import { existsSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { inflateRawSync } from 'node:zlib';

const args = process.argv.slice(2);
const purge = args.includes('--purge');
const cleanup = args.includes('--cleanup');
const allowEmpty = args.includes('--allow-empty');
const unknownFlags = args.filter((a) => a.startsWith('--') && !['--purge', '--cleanup', '--allow-empty'].includes(a));
const explicit = args.filter((a) => !a.startsWith('--'));

const stateDir = process.env.VEZHA_E2E_STATE_DIR || join(tmpdir(), 'vezha-e2e-state');

/** Percent-encode like a browser form post (`application/x-www-form-urlencoded`): `!`, `'`, `(`, `)`, `~` too. */
function formEncode(s) {
  return new URLSearchParams({ a: s }).toString().slice(2);
}

/** The text forms of one secret. */
function textForms(secret) {
  const forms = new Map(); // text -> label
  const add = (text, label) => {
    if (text.length > 0 && !forms.has(text)) forms.set(text, label);
  };
  add(secret, 'plain');
  add(encodeURIComponent(secret), 'url-encoded');
  const form = formEncode(secret);
  add(form, 'form-encoded');
  // percent escapes in lower-case hex (`%2f`): some encoders write them so
  for (const [text, label] of [...forms]) add(text.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase()), `${label}-lowerhex`);
  return forms;
}

/**
 * The base64 strings that appear inside ANY base64 encoding of a payload that contains `raw` at a
 * byte offset of 0, 1 or 2 (mod 3). Characters that depend on the neighbouring bytes (the leading
 * ones, when `raw` does not start on a 3-byte boundary, and the last one, when it does not end on
 * one) are cut off, so the needle is a substring of the encoding whatever surrounds the secret.
 */
function base64Needles(raw) {
  const out = [];
  for (let offset = 0; offset < 3; offset++) {
    const padded = Buffer.concat([Buffer.alloc(offset, 0x5a), raw]);
    let s = padded.toString('base64').replace(/=+$/, '');
    const skip = offset === 0 ? 0 : offset + 1;
    const drop = padded.length % 3 === 0 ? 0 : 1;
    s = s.slice(skip, s.length - drop);
    if (s.length >= 6) out.push({ text: s, label: `base64+${offset}` });
  }
  return out;
}

function buildNeedles(secrets) {
  const seen = new Set();
  const needles = [];
  const push = (buf, index, form) => {
    const key = buf.toString('latin1');
    if (seen.has(key)) return;
    seen.add(key);
    needles.push({ index, form, buf });
  };
  [...secrets].forEach((secret, i) => {
    const index = i + 1;
    for (const [text, label] of textForms(secret)) {
      push(Buffer.from(text), index, label);
      for (const b of base64Needles(Buffer.from(text))) {
        push(Buffer.from(b.text), index, `${label} ${b.label}`);
        // URL-safe alphabet (RFC 4648 section 5): `-` and `_` for `+` and `/`
        push(Buffer.from(b.text.replace(/\+/g, '-').replace(/\//g, '_')), index, `${label} ${b.label} url-safe`);
      }
    }
  });
  return needles;
}

function loadSecrets() {
  const secrets = new Set();
  const secretsFile = join(stateDir, 'secrets.txt');
  if (existsSync(secretsFile)) {
    for (const line of readFileSync(secretsFile, 'utf8').split('\n')) if (line.length >= 8) secrets.add(line);
  }
  const admin = process.env.VEZHA_E2E_KC_ADMIN_PASSWORD;
  if (admin && admin.length >= 8) secrets.add(admin);
  return { secrets, secretsFile };
}

const findings = []; // {file, where, secret, form}
const unreadable = [];
let needles = [];

function scanBuffer(buf, file, where) {
  for (const n of needles) {
    if (buf.includes(n.buf)) findings.push({ file, where, secret: n.index, form: n.form });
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

function run() {
  if (unknownFlags.length > 0) {
    console.error(`scan-artifacts: unknown option ${unknownFlags.join(' ')} (--purge, --cleanup, --allow-empty)`);
    return 64;
  }
  const { secrets, secretsFile } = loadSecrets();
  if (secrets.size === 0) {
    console.error(
      `scan-artifacts: no secrets to look for (${secretsFile} is missing or empty and ` +
        'VEZHA_E2E_KC_ADMIN_PASSWORD is not set): a scan that cannot find anything fails.',
    );
    return 2;
  }
  needles = buildNeedles(secrets);

  // default directories: next to this script (the e2e directory), whatever the current directory is
  const root = process.env.VEZHA_E2E_ARTIFACT_ROOT
    ? resolve(process.env.VEZHA_E2E_ARTIFACT_ROOT)
    : resolve(dirname(fileURLToPath(import.meta.url)), '..');
  const dirs = explicit.length > 0 ? explicit.map((d) => resolve(d)) : [join(root, 'test-results'), join(root, 'playwright-report')];

  const missing = dirs.filter((d) => !existsSync(d));
  let files = 0;
  for (const dir of dirs) {
    if (missing.includes(dir)) continue;
    for (const file of walk(dir)) {
      files++;
      scanBuffer(readFileSync(file), file, '');
    }
  }

  const dirty = [...new Set(findings.map((f) => f.file))];
  for (const f of findings) {
    console.error(`SECRET #${f.secret} (${f.form}) found in ${f.file}${f.where ? ` (${f.where})` : ''}`);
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
  if (findings.length > 0 || unreadable.length > 0) return 1;
  // a directory that was named on the command line and is not there is a mistake, not an empty run
  if (explicit.length > 0 && missing.length > 0) {
    console.error(`scan-artifacts: directory not found: ${missing.join(', ')}`);
    return 3;
  }
  if (files === 0) {
    const why = missing.length > 0 ? `not found: ${missing.join(', ')}` : `no file in ${dirs.join(', ')}`;
    if (allowEmpty) {
      console.log(`scan-artifacts: nothing to scan (${why}), allowed by --allow-empty`);
      return 0;
    }
    console.error(
      `scan-artifacts: NOTHING SCANNED (${why}). A scan of zero files proves nothing, so it fails. ` +
        'Run it where the artifacts are (the default directories are next to this script; ' +
        'VEZHA_E2E_ARTIFACT_ROOT or explicit directories override), or pass --allow-empty for a run ' +
        'that produces no report or trace by design.',
    );
    return 3;
  }
  return 0;
}

let code;
try {
  code = run();
} finally {
  // the state directory is removed on every outcome: this scan is the last reader of it
  if (cleanup) rmSync(stateDir, { recursive: true, force: true });
}
process.exit(code);
