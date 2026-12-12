// `npm run build`: `ng build --configuration production` with the version of the translation files
// injected as the build-time constant `I18N_VERSION` (see scripts/i18n-version.mjs and
// src/app/core/i18n/translation-loader.ts). Extra arguments go to `ng build`.
//
// Fails closed: when the built bundle does not carry the version, the build is not handed on (a bundle
// without it would ask for unversioned translation files again, the defect this exists to prevent).
//
// VEZHA-208 E-UX4 (QF-1): the check looks at the directory the build REALLY writes to (`--output-path` of the
// arguments, else `outputPath` of angular.json for the effective configuration, else `dist/vezha`), and that
// directory is emptied BEFORE the build, so that a bundle found afterwards is the bundle of THIS build (an old good
// `dist` can not stand in for a build that wrote nothing or wrote elsewhere).
//
// VEZHA-208 E-UX5 (QA-1 .. QA-5 of the E-UX4 QA): what gets emptied is held to an ALLOW rule, not a list of names
// to avoid: the output directory must RESOLVE (through links, junctions, and on Windows through the native
// canonical form, which also folds 8.3 short names and trailing dots/spaces) to a directory STRICTLY UNDER this
// project's `dist/` (`dist` itself is refused). Everything else, the project's own directories, a link, a file, a
// sibling, the root, is refused with exit 1 and a `build:` line BEFORE a file is touched and before `ng` starts.
// Only the CONTENTS of the directory are removed and the directory itself stays (a mount point, or a directory
// in a parent that is not writable, then works); every error the file system raises is a `build:` line, never a stack
// trace; a failure midway says what was and what was not removed. A comma list of configurations
// (`-c alt,production`) is read the way `ng` merges it: later names win, names are trimmed.
//
// The guard covers `npm run build` only: `npx ng build --output-path <dir>` bypasses this wrapper and `ng` then
// deletes and writes wherever it is told to. `ng` knows only `--output-path` (kebab case); `--outputPath` is refused.
//
// VEZHA-208 E-UX6 (QA-E5-1): INVARIANT: the directory the bundle is read from (`<output>/<browser>`) is the emptied
// output directory or lies STRICTLY BELOW it, judged on canonical paths, so everything the check can find was written
// by this build. `ng`'s schema accepts `outputPath.browser` = `..` (pattern `^[-\w.]*$`), which puts the bundle in the
// PARENT of the emptied directory, where an old good bundle could stand in for a build that wrote nothing; such an
// `angular.json` is refused (exit 1, a `build:` line naming the rule) before a file is touched.
//
// RESIDUAL (QA-E5-2), accepted and not closed here: the check of the output directory and its emptying are NOT atomic.
// A process that can WRITE to `dist/` (or to a directory below it) while the build runs and swaps the output directory
// or one of its parents for a link to another directory in that window makes the emptying delete same-named entries
// in the link's target, outside `dist/` (the E-UX5 QA measured this in 1 of 120 and in 7 of 120 runs of a tight rename
// loop against 3 000 entries). Node has no `unlinkat`/`openat`: every removal re-resolves the path. The threat model
// is a hostile process with write access to `dist/` during the build; such a process can already alter the bundle
// itself, so nothing is gained that it did not have. The guarantee is that of a quiet `dist/`.
import { spawnSync } from 'node:child_process';
import { existsSync, lstatSync, readdirSync, readFileSync, realpathSync, rmSync } from 'node:fs';
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { i18nVersion } from './i18n-version.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const DEFAULT_OUTPUT = 'dist/vezha';
// the only directory a build output may be strictly under (relative to the project)
const ALLOWED_BASE = 'dist';
// file systems that fold the case of a name: the comparison of two real paths does the same
const FOLDS_CASE = process.platform === 'win32' || process.platform === 'darwin';

function refuse(message) {
  console.error('build: ' + message);
  process.exit(1);
}

/** a path, shortened for a message (a name of 5 000 characters must not bury the reason) */
const shown = (p) => (p.length > 160 ? p.slice(0, 160) + '... (' + p.length + ' characters)' : p);

/**
 * the reason of a file-system error as ONE line: its code and message, no stack. Node's message of a system error
 * already starts with the code (`EACCES: permission denied, ...`): the code is not said twice; some errors (the
 * `rmSync` of Node 24 on a mount point) carry no code and a message that starts with a comma: the comma is dropped.
 */
function why(e) {
  const text = String(e && e.message !== undefined ? e.message : e).split('\n')[0].replace(/^[\s,]+/, '');
  const code = e && e.code ? String(e.code) : '';
  return (code !== '' && !text.startsWith(code + ':') ? code + ': ' : '') + shown(text);
}

/** run `fn`; an error it throws (EBUSY, EACCES, ENAMETOOLONG, ENOENT, a NUL byte, ...) is a `build:` line, exit 1 */
function guarded(what, fn) {
  try {
    return fn();
  } catch (e) {
    return refuse('cannot ' + what + ': ' + why(e));
  }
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

/** the configurations of this build in the order `ng` merges them (a comma list; names are trimmed, later wins) */
function configurationNames(argv) {
  const raw = optionValue(argv, ['--configuration', '-c']) ?? 'production';
  const names = raw.split(',').map((n) => n.trim());
  if (names.length > 1 && names.some((n) => n === '')) {
    refuse("the configuration list '" + shown(raw) + "' has an empty name (ng refuses it as well)");
  }
  return names;
}

/** `outputPath` of the angular.json application build for the configurations `names`, as {base, browser} */
function configuredOutput(names) {
  let config;
  try {
    config = JSON.parse(readFileSync(join(root, 'angular.json'), 'utf8'));
  } catch {
    return { base: DEFAULT_OUTPUT, browser: 'browser' };
  }
  for (const project of Object.values(config.projects ?? {})) {
    const target = project?.architect?.build;
    if (!target || !/:application$/.test(target.builder ?? '')) continue;
    // `ng` merges the configurations of a comma list in order over the options: the LAST one that sets it wins
    let value = target.options?.outputPath;
    for (const name of names) {
      const own = target.configurations?.[name]?.outputPath;
      if (own !== undefined && own !== null) value = own;
    }
    if (typeof value === 'string') return { base: value, browser: 'browser' };
    if (value && typeof value === 'object') {
      return { base: value.base ?? DEFAULT_OUTPUT, browser: value.browser ?? 'browser' };
    }
  }
  return { base: DEFAULT_OUTPUT, browser: 'browser' };
}

/** the output of this build: the directory `ng` writes (and that is emptied) and the one that holds the browser bundle */
function outputOf(argv) {
  const camel = argv.find((a) => a === '--outputPath' || a.startsWith('--outputPath='));
  if (camel !== undefined) refuse('ng does not know the option --outputPath (it says "Unknown argument"); the option is --output-path');
  const given = optionValue(argv, ['--output-path']);
  const { base, browser } = given !== undefined ? { base: given, browser: 'browser' } : configuredOutput(configurationNames(argv));
  return { base, browser };
}

/** the canonical form of an EXISTING path: links and junctions resolved, on Windows the native form (long names, no trailing dots) */
function canonical(p) {
  try {
    return realpathSync.native(p);
  } catch {
    return realpathSync(p);
  }
}

/** `p` with its longest existing part made canonical (the rest appended as written) */
function realish(p) {
  const tail = [];
  let cur = resolve(p);
  while (!existsSync(cur)) {
    const up = dirname(cur);
    if (up === cur) break;
    tail.unshift(basename(cur));
    cur = up;
  }
  return join(existsSync(cur) ? canonical(cur) : cur, ...tail);
}

/** `child` relative to `parent` when it is STRICTLY below it, else undefined */
function strictlyBelow(parent, child) {
  const fold = (s) => (FOLDS_CASE ? s.toLowerCase() : s);
  const rel = relative(fold(parent), fold(child));
  const below = rel !== '' && rel !== '..' && !rel.startsWith('..' + sep) && !isAbsolute(rel);
  return below ? rel : undefined;
}

/** the absolute output directory, or exit 1 with the reason: the only directory this script ever empties */
function clearableOutput(base) {
  if (typeof base !== 'string') refuse('refusing to clear an output path that is not a string (it is ' + (base === null ? 'null' : typeof base) + ')');
  if (base.trim() === '') refuse('refusing an empty output path');
  const target = resolve(root, base);
  const realRoot = realish(root);
  const realTarget = realish(target);
  if (strictlyBelow(realRoot, realTarget) === undefined) {
    refuse(
      "refusing to clear the output path '" + shown(base) + "' (" + shown(target) + '): it is not a directory strictly inside the frontend project ' + root,
    );
  }
  // a link or a file is refused by what it is; an error of the file system is reported only after the rule below
  // has had its say, so that a path the rule refuses is refused by name (the rule does not look at the error)
  let stat;
  let statError;
  try {
    stat = lstatSync(target);
  } catch (e) {
    if (e.code !== 'ENOENT') statError = e;
  }
  if (stat && (stat.isSymbolicLink() || !stat.isDirectory())) {
    refuse("refusing to clear the output path '" + shown(base) + "': it is a " + (stat.isSymbolicLink() ? 'link' : 'file') + ', not a directory');
  }
  // THE RULE: strictly under <project>/dist, judged on the canonical paths of both sides
  const allowed = join(realRoot, ALLOWED_BASE);
  const rel = strictlyBelow(allowed, realTarget);
  if (rel === undefined) {
    refuse(
      "refusing to clear the output path '" + shown(base) + "': the allow rule is that the output directory must resolve to a directory " +
        'strictly under ' + shown(allowed) + ' (' + ALLOWED_BASE + ' itself is refused); it resolves to ' + shown(realTarget),
    );
  }
  // a name that a file system maps onto another (Windows: a trailing dot or space, `name::$DATA`) is not a plain name
  const odd = rel.split(sep).find((s) => /[. ]$/.test(s) || s.includes(':'));
  if (odd !== undefined) {
    refuse("refusing to clear the output path '" + shown(base) + "': the name '" + shown(odd) + "' ends in a dot or a space or contains a colon, which some file systems read as another name");
  }
  if (statError) throw statError;
  return { target, realTarget };
}

/**
 * the directory the bundle is read from: `<outDir>/<browser>`, which must be the (emptied) output directory itself or
 * STRICTLY BELOW it, judged on canonical paths (E-UX6 QA-E5-1: `browser` = `..` is a name `ng` accepts and puts the
 * bundle OUTSIDE the directory this script empties). `realOut` is the canonical form of the output directory.
 */
function bundleDirectory(outDir, realOut, browser) {
  if (browser === undefined || browser === null || browser === '') return outDir;
  if (typeof browser !== 'string') refuse('refusing a bundle directory name that is not a string (it is ' + typeof browser + ')');
  // `resolve`, like `ng` does it: an absolute name replaces the output directory instead of being appended to it
  const dir = resolve(outDir, browser);
  const realDir = realish(dir);
  const same = (a, b) => (FOLDS_CASE ? a.toLowerCase() === b.toLowerCase() : a === b);
  if (!same(realDir, realOut) && strictlyBelow(realOut, realDir) === undefined) {
    refuse(
      "refusing the bundle directory name '" + shown(browser) + "' (outputPath.browser): the bundle directory must be the output directory " +
        shown(realOut) + ' or strictly below it, so that the bundle found after the build is the one this build wrote and not an old one the ' +
        'emptying did not reach; it resolves to ' + shown(realDir),
    );
  }
  return dir;
}

/** empty `dir` (its contents, never the directory itself); on a failure say what was and what was not removed */
function emptyDirectory(dir) {
  let names;
  try {
    names = readdirSync(dir);
  } catch (e) {
    if (e.code === 'ENOENT') return;
    return refuse('cannot read the output directory ' + shown(dir) + ': ' + why(e) + '; nothing was removed');
  }
  const removed = [];
  const failed = [];
  for (const name of names) {
    try {
      rmSync(join(dir, name), { recursive: true, force: true });
      removed.push(name);
    } catch (e) {
      failed.push(name + ' (' + why(e) + ')');
    }
  }
  if (failed.length > 0) {
    const list = (items) => items.slice(0, 8).join(', ') + (items.length > 8 ? ', ... (' + items.length + ' in all)' : '');
    refuse(
      'cannot empty the output directory ' + shown(dir) + ': removed ' + removed.length + ' of ' + names.length + ' entries' +
        (removed.length > 0 ? ' (' + list(removed) + ')' : '') + '; NOT removed (an entry may be partly emptied): ' + list(failed),
    );
  }
}

const version = i18nVersion(join(root, 'public', 'assets', 'i18n'));
const ng = join(root, 'node_modules', '@angular', 'cli', 'bin', 'ng.js');
const extra = process.argv.slice(2);
const args = ['build', '--configuration', 'production', '--define', "I18N_VERSION='" + version + "'", ...extra];
console.log('build: translation files version ' + version);

const { base, browser } = outputOf(extra);
const { target: outDir, realTarget } = guarded('check the output path', () => clearableOutput(base));
// checked BEFORE a file is touched: a refused bundle directory leaves the tree as it was
const bundleDir = guarded('check the bundle directory', () => bundleDirectory(outDir, realTarget, browser));
emptyDirectory(outDir);

const run = spawnSync(process.execPath, [ng, ...args], { cwd: root, stdio: 'inherit' });
if (run.status !== 0) process.exit(run.status ?? 1);

if (!existsSync(bundleDir)) {
  refuse('the build wrote no bundle to ' + bundleDir + '; refusing to hand it on');
}
const carried = guarded('read the bundle in ' + shown(bundleDir), () =>
  readdirSync(bundleDir)
    .filter((n) => n.endsWith('.js'))
    .some((n) => {
      const text = readFileSync(join(bundleDir, n), 'utf8');
      // the constant is inlined as a string literal; the suffix it rides in is built next to it
      return text.includes('.json?v=') && (text.includes('"' + version + '"') || text.includes("'" + version + "'"));
    }),
);
if (!carried) {
  refuse('the bundle in ' + bundleDir + ' does not carry the translation version ' + version + '; refusing to hand it on');
}
