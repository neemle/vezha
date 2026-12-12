// `npm run build`: `ng build --configuration production` with the version of the translation files
// injected as the build-time constant `I18N_VERSION` (see scripts/i18n-version.mjs and
// src/app/core/i18n/translation-loader.ts). Extra arguments go to `ng build`.
//
// Fails closed: when the built bundle does not carry the version, the build is not handed on (a bundle
// without it would ask for unversioned translation files again, the defect this exists to prevent).
//
// VEZHA-208 E-UX4 (QF-1): the check looks at the directory the build REALLY writes to (`--output-path` of the
// arguments, else `outputPath` of angular.json, else `dist/vezha`), and that directory is emptied BEFORE the
// build, so that a bundle found afterwards is the bundle of THIS build (an old good `dist` can not stand in for a
// build that wrote nothing or wrote elsewhere). The directory is deleted recursively, so it is held to a hard rule:
// it must be a real directory (or absent) strictly inside this project and none of the project's own
// directories; anything else is refused (rc 1) before a single file is touched.
import { spawnSync } from 'node:child_process';
import { existsSync, lstatSync, readdirSync, readFileSync, realpathSync, rmSync } from 'node:fs';
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { i18nVersion } from './i18n-version.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const DEFAULT_OUTPUT = 'dist/vezha';
// directories of the project that a build output may never be, or be inside of
const PROTECTED = ['src', 'public', 'scripts', 'node_modules', '.git'];

function refuse(message) {
  console.error('build: ' + message);
  process.exit(1);
}

/** the last value of `--name <v>` / `--name=<v>` (any of `names`) in `argv`; undefined when absent */
function optionValue(argv, names) {
  let found;
  for (let i = 0; i < argv.length; i++) {
    for (const name of names) {
      if (argv[i] === name) {
        if (i + 1 >= argv.length || argv[i + 1].startsWith('-')) refuse('the option ' + name + ' has no value');
        found = argv[i + 1];
      } else if (argv[i].startsWith(name + '=')) {
        found = argv[i].slice(name.length + 1);
      }
    }
  }
  return found;
}

/** `outputPath` of the angular.json application build for `configuration`, as {base, browser} */
function configuredOutput(configuration) {
  let config;
  try {
    config = JSON.parse(readFileSync(join(root, 'angular.json'), 'utf8'));
  } catch {
    return { base: DEFAULT_OUTPUT, browser: 'browser' };
  }
  for (const project of Object.values(config.projects ?? {})) {
    const target = project?.architect?.build;
    if (!target || !/:application$/.test(target.builder ?? '')) continue;
    const value = target.configurations?.[configuration]?.outputPath ?? target.options?.outputPath;
    if (typeof value === 'string') return { base: value, browser: 'browser' };
    if (value && typeof value === 'object') {
      return { base: value.base ?? DEFAULT_OUTPUT, browser: value.browser ?? 'browser' };
    }
  }
  return { base: DEFAULT_OUTPUT, browser: 'browser' };
}

/** the output of this build: the directory `ng` writes (and that is emptied) and the one that holds the browser bundle */
function outputOf(argv) {
  const given = optionValue(argv, ['--output-path', '--outputPath']);
  const configuration = optionValue(argv, ['--configuration', '-c']) ?? 'production';
  const { base, browser } = given !== undefined ? { base: given, browser: 'browser' } : configuredOutput(configuration);
  return { base, browser };
}

/** `p` with its longest existing part resolved through symbolic links and junctions (the rest appended as written) */
function realish(p) {
  const tail = [];
  let cur = resolve(p);
  while (!existsSync(cur)) {
    const up = dirname(cur);
    if (up === cur) break;
    tail.unshift(basename(cur));
    cur = up;
  }
  return join(existsSync(cur) ? realpathSync(cur) : cur, ...tail);
}

/** the absolute output directory, or exit 1 with the reason: the only directory this script ever deletes */
function clearableOutput(base) {
  if (typeof base !== 'string' || base.trim() === '') refuse('refusing an empty output path');
  const target = resolve(root, base);
  const realRoot = realish(root);
  const realTarget = realish(target);
  const rel = relative(realRoot, realTarget);
  const inside = rel !== '' && rel !== '..' && !rel.startsWith('..' + sep) && !isAbsolute(rel);
  if (!inside) {
    refuse(
      "refusing to clear the output path '" + base + "' (" + target + '): it is not a directory strictly inside the frontend project ' + root,
    );
  }
  const first = rel.split(sep)[0].toLowerCase();
  if (PROTECTED.includes(first) || first === 'angular.json' || first === 'package.json') {
    refuse("refusing to clear the output path '" + base + "': it is part of the project's own sources (" + first + ')');
  }
  if (existsSync(target)) {
    const stat = lstatSync(target);
    if (stat.isSymbolicLink() || !stat.isDirectory()) {
      refuse("refusing to clear the output path '" + base + "': it is a " + (stat.isSymbolicLink() ? 'link' : 'file') + ', not a directory');
    }
  }
  return target;
}

const version = i18nVersion(join(root, 'public', 'assets', 'i18n'));
const ng = join(root, 'node_modules', '@angular', 'cli', 'bin', 'ng.js');
const extra = process.argv.slice(2);
const args = ['build', '--configuration', 'production', '--define', "I18N_VERSION='" + version + "'", ...extra];
console.log('build: translation files version ' + version);

const { base, browser } = outputOf(extra);
const outDir = clearableOutput(base);
const bundleDir = browser ? join(outDir, browser) : outDir;
rmSync(outDir, { recursive: true, force: true });

const run = spawnSync(process.execPath, [ng, ...args], { cwd: root, stdio: 'inherit' });
if (run.status !== 0) process.exit(run.status ?? 1);

if (!existsSync(bundleDir)) {
  refuse('the build wrote no bundle to ' + bundleDir + '; refusing to hand it on');
}
const carried = readdirSync(bundleDir)
  .filter((n) => n.endsWith('.js'))
  .some((n) => {
    const text = readFileSync(join(bundleDir, n), 'utf8');
    // the constant is inlined as a string literal; the suffix it rides in is built next to it
    return text.includes('.json?v=') && (text.includes('"' + version + '"') || text.includes("'" + version + "'"));
  });
if (!carried) {
  refuse('the bundle in ' + bundleDir + ' does not carry the translation version ' + version + '; refusing to hand it on');
}
