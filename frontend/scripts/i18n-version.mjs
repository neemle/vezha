// VEZHA-208 E-UX3 (Q1): the version of the translation files of one build.
//
// The SPA asks for `./assets/i18n/<lang>.json?v=<this version>`. The server marks those files
// `no-cache` + ETag (F-5 of E-UX2), but a header cannot reach a browser that still holds an OLD copy
// that was stored as fresh for a day: that copy is answered from the cache without a request. A URL that
// changes whenever a file changes always misses such a copy, so a new build never reuses a stale file.
//
// The version is a hash of the CONTENT of every file of the directory (names included), so it changes
// exactly when a translation changes, and two builds of the same files agree. This module touches no
// path of its own (a unit test imports it through the bundler): `scripts/build.mjs` names the directory.
//
// VEZHA-208 E-UX4 (QF-2): CRLF is folded to LF before hashing, so a Windows checkout with core.autocrlf=true
// builds the same version as Linux CI from the same commit (the `.gitattributes` rule keeps the working tree LF
// too; this is the belt for a checkout that predates it). Only the pair CR LF is folded, a lone CR is content.
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

/**
 * @param {Buffer} buf the bytes of a file
 * @returns {Buffer} the same bytes with every CR LF pair turned into LF
 */
function foldCrlf(buf) {
  if (!buf.includes(13)) return buf;
  const out = Buffer.allocUnsafe(buf.length);
  let n = 0;
  for (let i = 0; i < buf.length; i++) {
    if (buf[i] === 13 && buf[i + 1] === 10) continue;
    out[n++] = buf[i];
  }
  return out.subarray(0, n);
}

/** @param {string} dir the directory of the `<lang>.json` files */
export function i18nVersion(dir) {
  const hash = createHash('sha256');
  for (const name of readdirSync(dir).filter((n) => n.endsWith('.json')).sort()) {
    const body = foldCrlf(readFileSync(join(dir, name)));
    hash.update(name + '\0' + body.length + '\0');
    hash.update(body);
    hash.update('\0');
  }
  return hash.digest('hex').slice(0, 12);
}
