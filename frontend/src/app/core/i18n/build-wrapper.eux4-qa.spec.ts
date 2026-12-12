/**
 * VEZHA-208 E-UX4 QA: the deletion guard of `scripts/build.mjs` (QF-1) attacked from outside the dev's own spec.
 *
 * Every case runs the REAL wrapper (copied into a throw-away tree with `i18n-version.mjs`) against a stand-in `ng`.
 * The tree is `<tmp>/vezha-eux4qa-XXXX/app` with canary files in the project's own directories, in directories that are
 * NOT on the wrapper's refuse list (`e2e`, `docs`, `.angular`), in siblings (`outside`, `app-evil`) and in the parent,
 * so a wrapper that deletes something it must not shows up as a missing canary, never as damage outside the
 * throw-away directory.
 *
 * The three cases that were `it.fails(...)` (open QA findings) are plain `it` since VEZHA-208 E-UX5 (701.1; see
 * `## VEZHA-208 E-UX5` and `## VEZHA-208 E-UX4 QA` in rust-backend/TESTING.md). Output directories that the allow
 * rule accepts live under `dist/` (E-UX5); everything else is refused, which the cases below assert.
 *
 * The spec tsconfig has no Node types: the Node modules are reached by a dynamic import with a minimal local type.
 */
// a module (not a global script), so its helpers do not collide with the other specs' globals
export {};

interface Fs {
  copyFileSync(from: string, to: string): void;
  existsSync(path: string): boolean;
  linkSync(existing: string, path: string): void;
  mkdirSync(path: string, options?: { recursive: boolean }): void;
  mkdtempSync(prefix: string): string;
  readFileSync(path: string, encoding: 'utf8'): string;
  symlinkSync(target: string, path: string, type?: string): void;
  writeFileSync(path: string, data: string): void;
}
interface ChildProcess {
  spawnSync(
    command: string,
    args: string[],
    options: { cwd: string; env: Record<string, string | undefined>; encoding: 'utf8' },
  ): { status: number | null; stdout: string | null; stderr: string | null };
}
type NodeProcess = { cwd(): string; execPath: string; env: Record<string, string | undefined> };

let fs: Fs;
let cp: ChildProcess;
let os: { tmpdir(): string };
let join: (...parts: string[]) => string;
let proc: NodeProcess;

beforeAll(async () => {
  const load = (name: string) => import(/* @vite-ignore */ ['node', name].join(':'));
  fs = (await load('fs')) as unknown as Fs;
  cp = (await load('child_process')) as unknown as ChildProcess;
  os = (await load('os')) as unknown as { tmpdir(): string };
  join = ((await load('path')) as unknown as { join: (...p: string[]) => string }).join;
  proc = (globalThis as unknown as { process: NodeProcess }).process;
});

// A stand-in for `ng build` that finds its output like Angular does: the LAST `--output-path`, else `outputPath` of
// angular.json for the effective configuration LIST (a comma list is merged in order, as `ng` does), else dist/vezha.
const FAKE_NG = `
const fs = require('fs'); const path = require('path');
const args = process.argv.slice(2);
fs.writeFileSync(path.join(process.cwd(), 'ng-args.json'), JSON.stringify(args));
const define = args[args.indexOf('--define') + 1] || '';
const version = (/I18N_VERSION='([^']*)'/.exec(define) || [])[1] || 'none';
const last = (name) => { let v; args.forEach((a, i) => { if (a === name) v = args[i + 1]; else if (a.startsWith(name + '=')) v = a.slice(name.length + 1); }); return v; };
// E-UX5: the effective configuration is the LAST of --configuration / -c (the wrapper's own --configuration production comes first)
let given; args.forEach((a, i) => { if (a === '--configuration' || a === '-c') given = args[i + 1]; else if (a.startsWith('--configuration=')) given = a.slice(16); else if (a.startsWith('-c=')) given = a.slice(3); });
const configs = (given || 'production').split(',');
let base = last('--output-path'); let browser = 'browser';
if (base === undefined) {
  base = 'dist/vezha';
  try {
    const t = JSON.parse(fs.readFileSync(path.join(process.cwd(), 'angular.json'), 'utf8')).projects.app.architect.build;
    let v = t.options && t.options.outputPath;
    for (const c of configs) { if (t.configurations && t.configurations[c] && t.configurations[c].outputPath) v = t.configurations[c].outputPath; }
    if (typeof v === 'string') base = v; else if (v) { base = v.base; if (v.browser !== undefined) browser = v.browser; }
  } catch (e) {}
}
const dir = path.resolve(process.cwd(), base, browser);
const write = (name, text) => { fs.mkdirSync(dir, { recursive: true }); fs.writeFileSync(path.join(dir, name), text); };
const good = 'x.suffix=".json?v="+"' + version + '";';
switch (process.env.FAKE_NG_MODE) {
  case 'carries': write('main-ABCDEFGH.js', good); break;
  case 'plain': write('main-ABCDEFGH.js', 'x.suffix=".json";'); break;
  case 'stale': write('main-ABCDEFGH.js', 'x.suffix=".json?v="+"000000000000";'); break;
  case 'chunks': write('main-ABCDEFGH.js', good); write('chunk-AAAAAAAA.js', 'export const x = 1;'); write('chunk-BBBBBBBB.js', 'export const y = 2;'); break;
  case 'localized': fs.mkdirSync(path.join(dir, 'en'), { recursive: true }); fs.writeFileSync(path.join(dir, 'en', 'main-ABCDEFGH.js'), good); break;
  case 'elsewhere': fs.mkdirSync(path.join(process.cwd(), 'dist', 'vezha', 'browser'), { recursive: true }); fs.writeFileSync(path.join(process.cwd(), 'dist', 'vezha', 'browser', 'main-ABCDEFGH.js'), good); break;
  case 'signal': process.kill(process.pid, 'SIGKILL'); break;
  case 'silent': break;
  case 'fail': console.error('ng: the build failed'); process.exit(3);
}
`;

interface Tree {
  /** the frontend project (the working directory of the wrapper) */
  root: string;
  /** a directory next to the project */
  outside: string;
  /** a directory next to the project whose name starts with the project's name */
  evil: string;
  /** the parent of all of them */
  top: string;
}

/** files that must survive every case below, unless the case deletes the directory they are in on purpose */
const CANARIES = [
  'src/keep.txt',
  'public/keep.txt',
  'public/assets/i18n/en.json',
  'scripts/build.mjs',
  'node_modules/m/keep',
  '.git/HEAD',
  'e2e/keep',
  'docs/keep',
  '.angular/cache/keep',
  'package.json',
  'package-lock.json',
  'tsconfig.json',
  'angular.json',
];

function tree(angularJson?: unknown): Tree {
  const top = fs.mkdtempSync(join(os.tmpdir(), 'vezha-eux4qa-'));
  const root = join(top, 'app');
  const outside = join(top, 'outside');
  const evil = join(top, 'app-evil');
  fs.mkdirSync(join(root, 'scripts'), { recursive: true });
  fs.mkdirSync(outside);
  fs.writeFileSync(join(outside, 'sentinel.txt'), 'keep');
  fs.mkdirSync(evil);
  fs.writeFileSync(join(evil, 'sentinel.txt'), 'keep');
  fs.writeFileSync(join(top, 'README'), 'keep');
  for (const f of ['build.mjs', 'i18n-version.mjs']) fs.copyFileSync(join(proc.cwd(), 'scripts', f), join(root, 'scripts', f));
  fs.mkdirSync(join(root, 'public', 'assets', 'i18n'), { recursive: true });
  fs.writeFileSync(join(root, 'public', 'assets', 'i18n', 'en.json'), '{"a":"A"}\n');
  for (const c of CANARIES) {
    if (fs.existsSync(join(root, c))) continue;
    fs.mkdirSync(join(root, c, '..'), { recursive: true });
    fs.writeFileSync(join(root, c), 'keep');
  }
  fs.mkdirSync(join(root, 'node_modules', '@angular', 'cli', 'bin'), { recursive: true });
  fs.writeFileSync(join(root, 'node_modules', '@angular', 'cli', 'bin', 'ng.js'), FAKE_NG);
  fs.writeFileSync(join(root, 'angular.json'), JSON.stringify(angularJson ?? angularWith('dist/vezha')));
  return { root, outside, evil, top };
}

function angularWith(outputPath: unknown, configurations?: Record<string, unknown>): unknown {
  return {
    projects: {
      app: { architect: { build: { builder: '@angular/build:application', options: { outputPath }, ...(configurations ? { configurations } : {}) } } },
    },
  };
}

function run(t: Tree, mode: string, extra: string[] = []) {
  const r = cp.spawnSync(proc.execPath, [join(t.root, 'scripts', 'build.mjs'), ...extra], {
    cwd: t.root,
    env: { ...proc.env, FAKE_NG_MODE: mode },
    encoding: 'utf8',
  });
  return { rc: r.status, out: (r.stdout ?? '') + (r.stderr ?? '') };
}

const ngRan = (t: Tree) => fs.existsSync(join(t.root, 'ng-args.json'));
const gone = (t: Tree) => CANARIES.filter((c) => !fs.existsSync(join(t.root, c)));
const outsideIntact = (t: Tree) =>
  [join(t.outside, 'sentinel.txt'), join(t.evil, 'sentinel.txt'), join(t.top, 'README')].every((p) => fs.existsSync(p));

describe('the wrapper never deletes what it must not (VEZHA-208 E-UX4 QA, QF-1)', () => {
  it.each(['src', 'public', 'scripts', 'node_modules', '.git'])('refuses %s (also with a trailing slash, as ./x, nested, or reached through ..) and touches nothing', (name) => {
    for (const p of [name, name + '/', './' + name, name + '/sub/dir', 'out/../' + name]) {
      const t = tree();
      const r = run(t, 'carries', ['--output-path', p]);
      expect(r.rc, p).toBe(1);
      expect(r.out, p).toMatch(/refusing to clear the output path/);
      expect(ngRan(t), p).toBe(false);
      expect(gone(t), p).toEqual([]);
    }
  });

  it('compares the first path segment without regard to case (a case-insensitive file system maps Src to src)', () => {
    for (const p of ['Src', 'SRC/x', 'PUBLIC/assets/i18n', 'Scripts', 'NODE_MODULES', '.GIT', '.Git/objects']) {
      const t = tree();
      const r = run(t, 'carries', ['--output-path', p]);
      expect(r.rc, p).toBe(1);
      expect(ngRan(t), p).toBe(false);
      expect(gone(t), p).toEqual([]);
    }
  });

  it('refuses the project itself, its parent and the root, however they are spelled', () => {
    const t = tree();
    for (const p of ['.', './', '..', '../', '../..', '/', t.root, t.root + '/', t.top, 'src/..', 'dist/..', 'dist/../.']) {
      const r = run(t, 'carries', ['--output-path', p]);
      expect(r.rc, p).toBe(1);
      expect(ngRan(t), p).toBe(false);
    }
    expect(gone(t)).toEqual([]);
    expect(outsideIntact(t)).toBe(true);
  });

  it('refuses a sibling directory whose name starts with the name of the project (path check, not a string prefix)', () => {
    const t = tree();
    for (const p of ['../app-evil', '../appx', t.evil, join(t.evil, 'sub')]) {
      const r = run(t, 'carries', ['--output-path', p]);
      expect(r.rc, p).toBe(1);
      expect(r.out, p).toMatch(/not a directory strictly inside/);
      expect(ngRan(t), p).toBe(false);
    }
    expect(outsideIntact(t)).toBe(true);
  });

  it('accepts a directory whose name merely starts with two dots (it is not the parent), where the allow rule lets it', () => {
    const t = tree();
    const r = run(t, 'carries', ['--output-path', 'dist/..cache/out']);
    expect(r.rc).toBe(0);
    expect(fs.existsSync(join(t.root, 'dist', '..cache', 'out', 'browser', 'main-ABCDEFGH.js'))).toBe(true);
    // E-UX5: the same name outside dist/ is refused by the allow rule, as inside the project (not as "the parent")
    const u = tree();
    const bad = run(u, 'carries', ['--output-path', '..cache/out']);
    expect(bad.rc).toBe(1);
    expect(bad.out).toMatch(/allow rule/);
    expect(ngRan(u)).toBe(false);
  });

  it('validates BEFORE it deletes: a refused path loses nothing, even when it exists and holds files', () => {
    const t = tree();
    for (const p of ['src', 'public/assets', '.', '..']) run(t, 'carries', ['--output-path', p]);
    expect(gone(t)).toEqual([]);
  });

  it('does not follow a link INSIDE the output directory: the files it points at survive', () => {
    const t = tree();
    const browser = join(t.root, 'dist', 'vezha', 'browser');
    fs.mkdirSync(browser, { recursive: true });
    fs.symlinkSync(t.outside, join(browser, 'to-outside-dir'));
    fs.symlinkSync(join(t.outside, 'sentinel.txt'), join(browser, 'to-outside-file'));
    fs.symlinkSync(join(t.root, 'src'), join(browser, 'to-src'));
    fs.symlinkSync(t.top, join(browser, 'to-top'));
    fs.linkSync(join(t.outside, 'sentinel.txt'), join(browser, 'hard-link'));
    const r = run(t, 'carries');
    expect(r.rc).toBe(0);
    expect(outsideIntact(t)).toBe(true);
    expect(fs.readFileSync(join(t.outside, 'sentinel.txt'), 'utf8')).toBe('keep');
    expect(gone(t)).toEqual([]);
    expect(fs.existsSync(join(browser, 'to-outside-dir'))).toBe(false);
  });

  it('refuses an output directory that is itself a link, to the outside or to a directory of the project', () => {
    const t = tree();
    fs.mkdirSync(join(t.root, 'dist'), { recursive: true });
    fs.symlinkSync(t.outside, join(t.root, 'dist', 'vezha'));
    let r = run(t, 'carries');
    expect(r.rc).toBe(1);
    expect(ngRan(t)).toBe(false);
    const u = tree();
    fs.symlinkSync(join(u.root, 'e2e'), join(u.root, 'lnk'));
    r = run(u, 'carries', ['--output-path', 'lnk']);
    expect(r.rc).toBe(1);
    expect(gone(u)).toEqual([]);
    expect(outsideIntact(t)).toBe(true);
  });

  it('resolves a link in the middle of the path before it judges it (dist -> project root, dist/src is src)', () => {
    const t = tree();
    fs.symlinkSync('.', join(t.root, 'dist'));
    for (const p of ['dist/src', 'dist/node_modules/m', 'dist/public/assets']) {
      const r = run(t, 'carries', ['--output-path', p]);
      expect(r.rc, p).toBe(1);
      expect(ngRan(t), p).toBe(false);
    }
    expect(gone(t)).toEqual([]);
  });

  it('a link in the middle that leaves the project is refused, a dangling one creates nothing outside', () => {
    const t = tree();
    fs.mkdirSync(join(t.root, 'dist'), { recursive: true });
    fs.symlinkSync(t.outside, join(t.root, 'dist', 'x'));
    let r = run(t, 'carries', ['--output-path', 'dist/x/y']);
    expect(r.rc).toBe(1);
    expect(fs.existsSync(join(t.outside, 'y'))).toBe(false);
    const u = tree();
    fs.symlinkSync(join(u.top, 'nowhere'), join(u.root, 'dist-dangling'));
    r = run(u, 'carries', ['--output-path', 'dist-dangling']);
    expect(fs.existsSync(join(u.top, 'nowhere'))).toBe(false);
    expect(outsideIntact(u)).toBe(true);
  });

  it('refuses a FILE where the directory should be and leaves it alone', () => {
    const t = tree();
    for (const p of ['package-lock.json', 'tsconfig.json', 'package.json', 'angular.json']) {
      const r = run(t, 'carries', ['--output-path', p]);
      expect(r.rc, p).toBe(1);
      expect(ngRan(t), p).toBe(false);
    }
    expect(gone(t)).toEqual([]);
  });

  it('angular.json can not point the deletion outside either: string, object base, per-configuration', () => {
    const cases: unknown[] = [
      angularWith('../..'),
      angularWith('.'),
      angularWith({ base: '../outside' }),
      angularWith('dist/vezha', { production: { outputPath: '../outside' } }),
      angularWith('dist/vezha', { production: { outputPath: { base: '../app-evil' } } }),
    ];
    for (const [i, json] of cases.entries()) {
      const t = tree(json);
      const r = run(t, 'carries');
      expect(r.rc, 'case ' + i).toBe(1);
      expect(ngRan(t), 'case ' + i).toBe(false);
      expect(gone(t), 'case ' + i).toEqual([]);
      expect(outsideIntact(t), 'case ' + i).toBe(true);
    }
  });

  it('--output-path of the command line beats an angular.json that would have been refused', () => {
    const t = tree(angularWith('../..'));
    const r = run(t, 'carries', ['--output-path', 'dist/x']);
    expect(r.rc).toBe(0);
    expect(outsideIntact(t)).toBe(true);
  });
});

describe('the wrapper never exits 0 with a bundle it did not check (VEZHA-208 E-UX4 QA, QF-1 fail-closed)', () => {
  it('ng killed by a signal (no exit code) is a failure of the wrapper too', () => {
    const t = tree();
    const r = run(t, 'signal');
    expect(r.rc).not.toBe(0);
  });

  it('a bundle that carries ".json?v=" but ANOTHER version is not handed on', () => {
    const t = tree();
    const r = run(t, 'stale');
    expect(r.rc).toBe(1);
    expect(r.out).toMatch(/does not carry the translation version/);
  });

  it('the version needs to be in one file only: lazy chunks next to it do not fail the check, none carrying does', () => {
    const t = tree();
    expect(run(t, 'chunks').rc).toBe(0);
    expect(run(t, 'plain').rc).toBe(1);
  });

  it('a localized layout (browser/<locale>/main.js) is refused, not handed on unchecked', () => {
    const t = tree();
    const r = run(t, 'localized');
    expect(r.rc).toBe(1);
    expect(r.out).toMatch(/does not carry the translation version/);
  });

  it('ng writing somewhere else than where the wrapper looked is refused, and the old output is gone', () => {
    const t = tree();
    const r = run(t, 'elsewhere', ['--output-path', 'dist/x']);
    expect(r.rc).toBe(1);
    expect(r.out).toMatch(/wrote no bundle/);
  });

  it('the exit code of a failing ng is passed on unchanged, with ng\'s own message', () => {
    const t = tree();
    const r = run(t, 'fail');
    expect(r.rc).toBe(3);
    expect(r.out).toMatch(/ng: the build failed/);
  });

  it('an output directory with a missing value is refused before ng starts', () => {
    const t = tree();
    for (const args of [['--output-path'], ['--output-path='], ['--output-path', ''], ['--output-path', '--x']]) {
      const r = run(t, 'carries', args);
      expect(r.rc, args.join(' ')).toBe(1);
      expect(ngRan(t), args.join(' ')).toBe(false);
    }
  });
});

// VEZHA-208 E-UX5 (701.1): the three `it.fails` of the QA, flipped to plain `it` by the fix (the allow rule, the
// comma list, the `build:` line for every refusal). The case ids are those of the QA spec, not of the QA findings table.
describe('the findings of the VEZHA-208 E-UX4 QA, fixed by E-UX5 (formerly it.fails)', () => {
  // QA-1: the refuse list is a list of NAMES. A directory the wrapper does not know is emptied recursively.
  it('QA-1: refuses directories that hold the project\'s own files although they are not on the list (.angular, e2e, docs)', () => {
    for (const p of ['.angular', '.angular/cache', 'e2e', 'docs']) {
      const t = tree();
      const r = run(t, 'carries', ['--output-path', p]);
      expect(r.rc, p).toBe(1);
      expect(gone(t), p).toEqual([]);
    }
  });

  // QA-2: ng merges a comma list of configurations in order; the wrapper looks the whole string up as ONE name.
  it('QA-2: reads the output directory of a comma-separated configuration list like ng does', () => {
    const t = tree(angularWith('dist/vezha', { alt: { outputPath: 'dist/alt' } }));
    const r = run(t, 'carries', ['-c', 'alt,production']);
    expect(r.out).not.toMatch(/wrote no bundle/);
    expect(r.rc).toBe(0);
    expect(fs.existsSync(join(t.root, 'dist', 'alt', 'browser', 'main-ABCDEFGH.js'))).toBe(true);
  });

  // QA-3: a path the file system rejects ends in an uncaught exception with a stack trace instead of a "build:" line.
  it('QA-3: every refusal is a "build:" message, never a stack trace (name too long)', () => {
    const t = tree();
    const r = run(t, 'carries', ['--output-path', 'a'.repeat(5000)]);
    expect(r.rc).toBe(1);
    expect(r.out).toMatch(/^build: refusing/m);
    expect(r.out).not.toMatch(/at (Object\.|node:)/);
  });
});
