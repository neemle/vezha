// `npm run build`: `ng build --configuration production` with the version of the translation files
// injected as the build-time constant `I18N_VERSION` (see scripts/i18n-version.mjs and
// src/app/core/i18n/translation-loader.ts). Extra arguments go to `ng build`.
//
// Fails closed: when the built bundle does not carry the version, the build is not handed on (a bundle
// without it would ask for unversioned translation files again, the defect this exists to prevent).
import { spawnSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { i18nVersion } from './i18n-version.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const version = i18nVersion(join(root, 'public', 'assets', 'i18n'));
const ng = join(root, 'node_modules', '@angular', 'cli', 'bin', 'ng.js');
const args = ['build', '--configuration', 'production', '--define', "I18N_VERSION='" + version + "'", ...process.argv.slice(2)];
console.log('build: translation files version ' + version);
const run = spawnSync(process.execPath, [ng, ...args], { cwd: root, stdio: 'inherit' });
if (run.status !== 0) process.exit(run.status ?? 1);

const out = join(root, 'dist', 'vezha', 'browser');
if (existsSync(out)) {
  const carried = readdirSync(out)
    .filter((n) => n.endsWith('.js'))
    .some((n) => {
      const text = readFileSync(join(out, n), 'utf8');
      // the constant is inlined as a string literal; the suffix it rides in is built next to it
      return text.includes('.json?v=') && (text.includes('"' + version + '"') || text.includes("'" + version + "'"));
    });
  if (!carried) {
    console.error('build: the bundle does not carry the translation version ' + version + '; refusing to hand it on');
    process.exit(1);
  }
}
