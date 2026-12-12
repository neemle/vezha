/**
 * VEZHA-208 E-UX5: the allow rule, the emptying of the CONTENTS, the `build:` line for every file-system error and the
 * comma list of configurations in `scripts/build.mjs` (the four things the E-UX4 QA found: QA-1/QA-2, QA-3/QA-5, QA-4).
 *
 * Every case runs the REAL wrapper (copied into a throw-away tree with `i18n-version.mjs`) against a stand-in `ng`.
 * The tree is `<tmp>/vezha-eux5-XXXX/app` with canaries in the project's own directories, in directories that no list
 * would know (`.angular`, `e2e`, `docs`, `out`, `newdir`), in `dist/` next to the output and outside the project, so
 * a wrapper that empties something it must not shows up as a missing canary inside the throw-away directory.
 *
 * Each rule has a case that fails when the rule is taken out (the plants of `## VEZHA-208 E-UX5` in
 * rust-backend/TESTING.md name the case that kills each one).
 *
 * The cases that need a file system that says "no" (EACCES) run as a non-root user on a POSIX host and skip
 * otherwise (root and Windows are not stopped by a mode). The spec tsconfig has no Node types: the Node modules are
 * reached by a dynamic import with a minimal local type.
 */
// a module (not a global script), so its helpers do not collide with the other specs' globals
export {};

interface Fs {
  chmodSync(path: string, mode: number): void;
  copyFileSync(from: string, to: string): void;
  existsSync(path: string): boolean;
  mkdirSync(path: string, options?: { recursive: boolean }): void;
  mkdtempSync(prefix: string): string;
  renameSync(from: string, to: string): void;
  readdirSync(path: string): string[];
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
type NodeProcess = { cwd(): string; execPath: string; env: Record<string, string | undefined>; platform: string; getuid?: () => number };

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

// A stand-in for `ng build`: the output is found like Angular does (the LAST `--output-path`, else `outputPath` of
// angular.json merged over the options in the order of the configuration list, names trimmed, else dist/vezha).
const FAKE_NG = `
const fs = require('fs'); const path = require('path');
const args = process.argv.slice(2);
fs.writeFileSync(path.join(process.cwd(), 'ng-args.json'), JSON.stringify(args));
const define = args[args.indexOf('--define') + 1] || '';
const version = (/I18N_VERSION='([^']*)'/.exec(define) || [])[1] || 'none';
const last = (name) => { let v; args.forEach((a, i) => { if (a === name) v = args[i + 1]; else if (a.startsWith(name + '=')) v = a.slice(name.length + 1); }); return v; };
// the effective configuration is the LAST of --configuration / -c, either spelling (the wrapper puts its own first)
let given; args.forEach((a, i) => { if (a === '--configuration' || a === '-c') given = args[i + 1]; else if (a.startsWith('--configuration=')) given = a.slice(16); else if (a.startsWith('-c=')) given = a.slice(3); });
const configs = (given || 'production').split(',').map((c) => c.trim());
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
switch (process.env.FAKE_NG_MODE) {
  case 'carries': write('main-ABCDEFGH.js', 'x.suffix=".json?v="+"' + version + '";'); break;
  case 'silent': break;
}
`;

interface Tree {
  /** the frontend project (the working directory of the wrapper) */
  root: string;
  /** a directory next to the project */
  outside: string;
  /** the parent of all of them */
  top: string;
}

/** files that must survive every refusal below (no canary is under `dist/vezha`, the default output) */
const CANARIES = [
  'src/keep.txt',
  'public/keep.txt',
  'scripts/build.mjs',
  'node_modules/m/keep',
  '.git/HEAD',
  'e2e/keep',
  'docs/keep',
  'out/keep',
  'newdir/keep',
  '.angular/cache/keep',
  'dist/other/keep',
  'dist-old/keep',
  'package.json',
  'angular.json',
];

function tree(angularJson?: unknown): Tree {
  const top = fs.mkdtempSync(join(os.tmpdir(), 'vezha-eux5-'));
  const root = join(top, 'app');
  const outside = join(top, 'outside');
  fs.mkdirSync(join(root, 'scripts'), { recursive: true });
  fs.mkdirSync(outside);
  fs.writeFileSync(join(outside, 'sentinel.txt'), 'keep');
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
  return { root, outside, top };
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
const bundle = (t: Tree, ...dir: string[]) => join(t.root, ...dir, 'browser', 'main-ABCDEFGH.js');
/** a refusal is a `build:` line and nothing else of a program: no stack frame, no "node:internal" */
const noStack = (out: string) => {
  expect(out).not.toMatch(/\n\s+at .*[(:]/);
  expect(out).not.toMatch(/node:internal|Uncaught|Error:/);
};

/** an old output the directory holds, so that "emptied" can be told from "never filled" */
function oldOutput(t: Tree, ...dir: string[]): string {
  fs.mkdirSync(join(t.root, ...dir, 'browser'), { recursive: true });
  fs.writeFileSync(join(t.root, ...dir, 'browser', 'old.js'), 'old');
  fs.writeFileSync(join(t.root, ...dir, '.hidden'), 'old');
  return join(t.root, ...dir, 'browser', 'old.js');
}

describe('the allow rule: only a directory strictly under dist/ is ever emptied (VEZHA-208 E-UX5, QA-1 + QA-2)', () => {
  it('dist ITSELF is refused, however it is spelled, and its other outputs survive', () => {
    for (const p of ['dist', 'dist/', './dist', 'dist/.', 'dist/x/..', 'dist//']) {
      const t = tree();
      const r = run(t, 'carries', ['--output-path', p]);
      expect(r.rc, p).toBe(1);
      expect(r.out, p).toMatch(/allow rule/);
      expect(ngRan(t), p).toBe(false);
      expect(gone(t), p).toEqual([]);
    }
    const t = tree();
    const abs = run(t, 'carries', ['--output-path', join(t.root, 'dist')]);
    expect(abs.rc).toBe(1);
    expect(gone(t)).toEqual([]);
  });

  it('a directory of the project that no list knows is refused (.angular, e2e, docs, out, newdir, dist-old), canaries intact', () => {
    for (const p of ['.angular', '.angular/cache', 'e2e', 'docs', 'out', 'newdir', 'dist-old', 'dist-old/sub', 'distx/y']) {
      const t = tree();
      const r = run(t, 'carries', ['--output-path', p]);
      expect(r.rc, p).toBe(1);
      expect(r.out, p).toMatch(/^build: refusing to clear the output path/m);
      expect(r.out, p).toMatch(/allow rule/);
      expect(ngRan(t), p).toBe(false);
      expect(gone(t), p).toEqual([]);
    }
  });

  it('the message names the rule and the directory the path resolves to', () => {
    const t = tree();
    const r = run(t, 'carries', ['--output-path', 'e2e']);
    expect(r.out).toContain('the output directory must resolve to a directory strictly under');
    expect(r.out).toContain('(dist itself is refused)');
    expect(r.out).toContain(join('app', 'e2e'));
  });

  it('the same holds for outputPath of angular.json (string, object base, per configuration)', () => {
    const cases: unknown[] = [
      angularWith('out'),
      angularWith({ base: 'docs' }),
      angularWith('dist/vezha', { production: { outputPath: '.angular' } }),
      angularWith('dist/vezha', { production: { outputPath: { base: 'e2e', browser: 'x' } } }),
      angularWith('dist'),
    ];
    for (const [i, json] of cases.entries()) {
      const t = tree(json);
      const r = run(t, 'carries');
      expect(r.rc, 'case ' + i).toBe(1);
      expect(r.out, 'case ' + i).toMatch(/allow rule/);
      expect(ngRan(t), 'case ' + i).toBe(false);
      expect(gone(t), 'case ' + i).toEqual([]);
    }
  });

  it('a path is judged on its REAL location: a link under dist/ that leads to another directory of the project is refused', () => {
    const t = tree();
    fs.mkdirSync(join(t.root, 'e2e', 'sub'), { recursive: true });
    fs.writeFileSync(join(t.root, 'e2e', 'sub', 'canary'), 'keep');
    fs.symlinkSync(join(t.root, 'e2e'), join(t.root, 'dist', 'lnk'), 'dir');
    const r = run(t, 'carries', ['--output-path', 'dist/lnk/sub']);
    expect(r.rc).toBe(1);
    expect(r.out).toMatch(/allow rule/);
    expect(ngRan(t)).toBe(false);
    expect(fs.readFileSync(join(t.root, 'e2e', 'sub', 'canary'), 'utf8')).toBe('keep');
    expect(gone(t)).toEqual([]);
  });

  it('dist itself a link to another directory of the project: nothing under it is emptied', () => {
    const t = tree();
    fs.mkdirSync(join(t.root, 'out', 'vezha'), { recursive: true });
    fs.writeFileSync(join(t.root, 'out', 'vezha', 'canary'), 'keep');
    // the real dist is moved away and its name taken by a link to `out`: the default output dist/vezha is then out/vezha
    fs.renameSync(join(t.root, 'dist'), join(t.root, 'dist-moved'));
    fs.symlinkSync(join(t.root, 'out'), join(t.root, 'dist'), 'dir');
    const r = run(t, 'carries');
    expect(r.rc).toBe(1);
    expect(r.out).toMatch(/allow rule/);
    expect(ngRan(t)).toBe(false);
    expect(fs.readFileSync(join(t.root, 'out', 'vezha', 'canary'), 'utf8')).toBe('keep');
  });

  it('a link inside dist/ that stays inside dist/ is followed to its real place and allowed', () => {
    const t = tree();
    fs.mkdirSync(join(t.root, 'dist', 'real'), { recursive: true });
    fs.symlinkSync(join(t.root, 'dist', 'real'), join(t.root, 'dist', 'alias'), 'dir');
    const r = run(t, 'carries', ['--output-path', 'dist/alias/sub']);
    expect(r.rc, r.out).toBe(0);
    expect(fs.existsSync(bundle(t, 'dist', 'real', 'sub'))).toBe(true);
  });

  it('a name that a file system reads as another (trailing dot or space, a colon) is refused even where nothing exists yet', () => {
    for (const p of ['dist/x.', 'dist/x ', 'dist/a/b.', 'dist/a::$DATA', 'dist/c:d']) {
      const t = tree();
      const r = run(t, 'carries', ['--output-path', p]);
      expect(r.rc, p).toBe(1);
      expect(r.out, p).toMatch(/^build: refusing/m);
      expect(ngRan(t), p).toBe(false);
      expect(gone(t), p).toEqual([]);
    }
  });

  it('the default output (dist/vezha) and a nested one under dist/ are accepted and emptied of their old files', () => {
    for (const p of [undefined, 'dist/vezha', 'dist/a/b/c', 'dist/' + 'x'.repeat(100)]) {
      const t = tree();
      const dir = p === undefined ? ['dist', 'vezha'] : p.split('/');
      const old = oldOutput(t, ...dir);
      const r = run(t, 'carries', p === undefined ? [] : ['--output-path', p]);
      expect(r.rc, String(p) + r.out).toBe(0);
      expect(fs.existsSync(old)).toBe(false);
      expect(fs.existsSync(join(t.root, ...dir, '.hidden'))).toBe(false);
      expect(fs.existsSync(bundle(t, ...dir))).toBe(true);
      expect(gone(t)).toEqual([]);
    }
  });

  it('--outputPath (camel case) is refused before anything is touched: ng does not know it', () => {
    for (const args of [['--outputPath', 'dist/x'], ['--outputPath=dist/x']]) {
      const t = tree();
      const old = oldOutput(t, 'dist', 'vezha');
      const r = run(t, 'carries', args);
      expect(r.rc, args.join(' ')).toBe(1);
      expect(r.out, args.join(' ')).toMatch(/^build: ng does not know the option --outputPath/m);
      expect(ngRan(t), args.join(' ')).toBe(false);
      expect(fs.existsSync(old), args.join(' ')).toBe(true);
    }
  });
});

describe('only the CONTENTS are emptied, the directory stays (VEZHA-208 E-UX5, QA-3)', () => {
  it('a build that writes nothing leaves the output directory in place and empty (it is not removed and recreated)', () => {
    const t = tree();
    oldOutput(t, 'dist', 'vezha');
    fs.mkdirSync(join(t.root, 'dist', 'vezha', 'nested', 'deep'), { recursive: true });
    fs.writeFileSync(join(t.root, 'dist', 'vezha', 'nested', 'deep', 'f'), 'old');
    const r = run(t, 'silent');
    expect(r.rc).toBe(1);
    expect(r.out).toMatch(/wrote no bundle/);
    expect(fs.existsSync(join(t.root, 'dist', 'vezha'))).toBe(true);
    expect(fs.readdirSync(join(t.root, 'dist', 'vezha'))).toEqual([]);
    expect(fs.existsSync(join(t.root, 'dist', 'other', 'keep'))).toBe(true);
  });

  it('the same for a --output-path directory (a sibling output under dist/ is not touched)', () => {
    const t = tree();
    oldOutput(t, 'dist', 'x');
    const r = run(t, 'silent', ['--output-path', 'dist/x']);
    expect(r.rc).toBe(1);
    expect(fs.readdirSync(join(t.root, 'dist', 'x'))).toEqual([]);
    expect(gone(t)).toEqual([]);
  });

  it('a link inside the directory is removed, not followed', () => {
    const t = tree();
    fs.mkdirSync(join(t.root, 'dist', 'vezha'), { recursive: true });
    fs.symlinkSync(join(t.root, 'e2e'), join(t.root, 'dist', 'vezha', 'to-e2e'), 'dir');
    const r = run(t, 'carries');
    expect(r.rc, r.out).toBe(0);
    expect(gone(t)).toEqual([]);
    expect(fs.existsSync(join(t.root, 'dist', 'vezha', 'to-e2e'))).toBe(false);
  });

  it('a failure midway reports what was removed and what was not, as a build: line, and ng does not start', ({ skip }) => {
    if (proc.platform === 'win32' || proc.getuid?.() === 0) skip();
    const t = tree();
    const out = join(t.root, 'dist', 'vezha');
    fs.mkdirSync(join(out, 'locked'), { recursive: true });
    fs.writeFileSync(join(out, 'locked', 'inner.js'), 'old');
    fs.writeFileSync(join(out, 'a.js'), 'old');
    fs.writeFileSync(join(out, 'b.js'), 'old');
    fs.chmodSync(join(out, 'locked'), 0o555);
    try {
      const r = run(t, 'carries');
      expect(r.rc).toBe(1);
      expect(r.out).toMatch(/^build: cannot empty the output directory .*removed 2 of 3 entries/m);
      expect(r.out).toMatch(/NOT removed .*locked \(EACCES/);
      expect(r.out).toMatch(/a\.js|b\.js/);
      noStack(r.out);
      expect(ngRan(t)).toBe(false);
      expect(fs.existsSync(join(out, 'a.js'))).toBe(false);
      expect(fs.existsSync(join(out, 'b.js'))).toBe(false);
      expect(fs.existsSync(join(out, 'locked', 'inner.js'))).toBe(true);
    } finally {
      fs.chmodSync(join(out, 'locked'), 0o755);
    }
  });

  it('a directory that can not be read is a build: line that says nothing was removed', ({ skip }) => {
    if (proc.platform === 'win32' || proc.getuid?.() === 0) skip();
    const t = tree();
    const out = join(t.root, 'dist', 'vezha');
    fs.mkdirSync(out, { recursive: true });
    fs.chmodSync(out, 0o000);
    try {
      const r = run(t, 'carries');
      expect(r.rc).toBe(1);
      expect(r.out).toMatch(/^build: cannot read the output directory .*EACCES.*nothing was removed/m);
      noStack(r.out);
      expect(ngRan(t)).toBe(false);
    } finally {
      fs.chmodSync(out, 0o755);
    }
  });

  it('a parent that is not writable does not matter: the contents of dist/vezha are emptied, the directory is not removed', ({ skip }) => {
    if (proc.platform === 'win32' || proc.getuid?.() === 0) skip();
    const t = tree();
    const old = oldOutput(t, 'dist', 'vezha');
    fs.chmodSync(join(t.root, 'dist'), 0o555);
    try {
      const r = run(t, 'carries');
      expect(r.rc, r.out).toBe(0);
      expect(fs.existsSync(old)).toBe(false);
      expect(fs.existsSync(bundle(t, 'dist', 'vezha'))).toBe(true);
    } finally {
      fs.chmodSync(join(t.root, 'dist'), 0o755);
    }
  });
});

describe('a file-system error is a build: line and exit 1, never a stack trace (VEZHA-208 E-UX5, QA-3 + QA-5)', () => {
  it('a name too long for the file system, under dist/ (ENAMETOOLONG)', () => {
    const t = tree();
    const r = run(t, 'carries', ['--output-path', 'dist/' + 'a'.repeat(5000)]);
    expect(r.rc).toBe(1);
    expect(r.out).toMatch(/^build: cannot check the output path: ENAMETOOLONG/m);
    noStack(r.out);
    expect(r.out.length).toBeLessThan(2000);
    expect(ngRan(t)).toBe(false);
    expect(gone(t)).toEqual([]);
  });

  it('a NUL byte in the outputPath of angular.json', () => {
    for (const json of [angularWith('dist/a\u0000b'), angularWith({ base: 'dist/a\u0000b' })]) {
      const t = tree(json);
      const r = run(t, 'carries');
      expect(r.rc).toBe(1);
      expect(r.out).toMatch(/^build: cannot check the output path: /m);
      noStack(r.out);
      expect(ngRan(t)).toBe(false);
      expect(gone(t)).toEqual([]);
    }
  });

  it('an outputPath that is not a string (a number, a list) is said so, not called empty', () => {
    for (const json of [angularWith({ base: 5 }), angularWith({ base: ['dist/a'] })]) {
      const t = tree(json);
      const r = run(t, 'carries');
      expect(r.rc).toBe(1);
      expect(r.out).toMatch(/^build: refusing to clear an output path that is not a string/m);
      expect(r.out).not.toMatch(/empty/);
      noStack(r.out);
      expect(ngRan(t)).toBe(false);
    }
  });

  it('an output directory under dist/ whose parent is a FILE is a build: line', () => {
    const t = tree();
    fs.writeFileSync(join(t.root, 'dist', 'afile'), 'x');
    const r = run(t, 'carries', ['--output-path', 'dist/afile/sub']);
    expect(r.rc).toBe(1);
    expect(r.out).toMatch(/^build: /m);
    noStack(r.out);
    expect(ngRan(t)).toBe(false);
  });
});

describe('a comma list of configurations is read the way ng merges it (VEZHA-208 E-UX5, QA-4)', () => {
  const configs = {
    alt: { outputPath: 'dist/alt' },
    other: { outputPath: 'dist/other-out' },
    quiet: {},
    bad: { outputPath: '../outside' },
    objective: { outputPath: { base: 'dist/obj', browser: 'client' } },
  };

  it('the LATER configuration that sets outputPath wins, in both orders; whitespace around a name is trimmed', () => {
    const cases: [string, string[]][] = [
      ['alt,other', ['dist', 'other-out']],
      ['other,alt', ['dist', 'alt']],
      ['alt, other', ['dist', 'other-out']],
      ['alt ,other ', ['dist', 'other-out']],
      ['production,alt', ['dist', 'alt']],
      ['alt,quiet', ['dist', 'alt']],
      ['quiet,alt', ['dist', 'alt']],
      ['alt', ['dist', 'alt']],
      ['quiet', ['dist', 'vezha']],
    ];
    for (const [list, dir] of cases) {
      const t = tree(angularWith('dist/vezha', configs));
      const old = oldOutput(t, ...dir);
      const r = run(t, 'carries', ['-c', list]);
      expect(r.rc, list + r.out).toBe(0);
      expect(fs.existsSync(bundle(t, ...dir)), list).toBe(true);
      expect(fs.existsSync(old), list).toBe(false);
      expect(gone(t), list).toEqual([]);
    }
  });

  it('every spelling of the option is read: -c <v>, -c=<v>, --configuration <v>, --configuration=<v>; the last one wins', () => {
    for (const form of [['-c', 'alt,other'], ['-c=alt,other'], ['--configuration', 'alt,other'], ['--configuration=alt,other'], ['-c', 'other', '-c', 'alt,other'], ['-c', 'alt,other', '--configuration', 'alt']]) {
      const t = tree(angularWith('dist/vezha', configs));
      const dir = form.join(' ').endsWith('alt') ? 'alt' : 'other-out';
      const r = run(t, 'carries', form);
      expect(r.rc, form.join(' ') + r.out).toBe(0);
      expect(fs.existsSync(bundle(t, 'dist', dir)), form.join(' ')).toBe(true);
    }
  });

  it('the object form of a later configuration replaces the whole value, as ng merges it (a browser sub-directory included)', () => {
    const t = tree(angularWith('dist/vezha', configs));
    const r = run(t, 'carries', ['-c', 'alt,objective']);
    expect(r.rc, r.out).toBe(0);
    expect(fs.existsSync(join(t.root, 'dist', 'obj', 'client', 'main-ABCDEFGH.js'))).toBe(true);
  });

  it('a later configuration that points outside dist/ is refused, whatever the earlier ones say', () => {
    const t = tree(angularWith('dist/vezha', configs));
    const r = run(t, 'carries', ['-c', 'alt,bad']);
    expect(r.rc).toBe(1);
    expect(r.out).toMatch(/^build: refusing to clear/m);
    expect(ngRan(t)).toBe(false);
    expect(gone(t)).toEqual([]);
    expect(fs.readFileSync(join(t.outside, 'sentinel.txt'), 'utf8')).toBe('keep');
  });

  it('an empty name in the list is refused before anything is touched (ng refuses it too)', () => {
    for (const list of ['alt,', ',alt', 'alt,,other', 'alt, ']) {
      const t = tree(angularWith('dist/vezha', configs));
      const old = oldOutput(t, 'dist', 'vezha');
      const r = run(t, 'carries', ['-c', list]);
      expect(r.rc, list).toBe(1);
      expect(r.out, list).toMatch(/^build: the configuration list .* has an empty name/m);
      expect(ngRan(t), list).toBe(false);
      expect(fs.existsSync(old), list).toBe(true);
    }
  });

  it('--output-path beats the list', () => {
    const t = tree(angularWith('dist/vezha', configs));
    const r = run(t, 'carries', ['-c', 'alt,other', '--output-path', 'dist/given']);
    expect(r.rc, r.out).toBe(0);
    expect(fs.existsSync(bundle(t, 'dist', 'given'))).toBe(true);
  });
});
