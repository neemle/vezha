/**
 * VEZHA-208 E-UX6: the bundle directory of `scripts/build.mjs` (QA-E5-1) and the two cosmetic message glitches (QA-E5-3).
 *
 * QA-E5-1: `ng`'s schema accepts `outputPath.browser` = `..`, which writes the bundle into the PARENT of the directory the
 * wrapper empties. The wrapper now refuses unless `<output>/<browser>` is the output directory itself or STRICTLY BELOW
 * it, judged on canonical paths, and does so before a file is touched. Every case runs the REAL wrapper (copied into a
 * throw-away tree with `i18n-version.mjs`) against a stand-in `ng` that writes where ng writes
 * (`resolve(base, browser)`, the schema is not enforced, so the cases can also try names the real schema refuses).
 * One case runs the REAL `ng` (skipped, with the reason, where `node_modules/@angular/cli` is not installed) to pin the
 * premise: that `..` really puts the bundle outside the output directory.
 *
 * QA-E5-3: the one-line message of a file-system error said the code twice (`EACCES: EACCES: permission denied`) and
 * started with a comma for an error without a code (`sub (, Unknown error: ...)`, a mount point inside the output
 * directory on Node 24). The errors are produced by a preload (`node --require`) that makes `readdirSync` / `rmSync` throw
 * exactly what Node throws, so the exact messages are tested as root, on Windows and without a mount point as well.
 *
 * The spec tsconfig has no Node types: the Node modules are reached by a dynamic import with a minimal local type.
 */
// a module (not a global script), so its helpers do not collide with the other specs' globals
export {};

interface Fs {
  copyFileSync(from: string, to: string): void;
  existsSync(path: string): boolean;
  lstatSync(path: string): { isSymbolicLink(): boolean; isDirectory(): boolean };
  mkdirSync(path: string, options?: { recursive: boolean }): void;
  mkdtempSync(prefix: string): string;
  readdirSync(path: string): string[];
  readFileSync(path: string, encoding: 'utf8'): string;
  symlinkSync(target: string, path: string, type?: string): void;
  writeFileSync(path: string, data: string): void;
}
interface ChildProcess {
  spawnSync(
    command: string,
    args: string[],
    options: { cwd: string; env: Record<string, string | undefined>; encoding: 'utf8'; timeout?: number },
  ): { status: number | null; stdout: string | null; stderr: string | null };
}
type NodeProcess = { cwd(): string; execPath: string; env: Record<string, string | undefined>; platform: string };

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

// stand-in `ng`: writes a bundle that carries the version to `resolve(base, browser)`, base and browser from angular.json
const FAKE_NG = `
const fs = require('fs'); const path = require('path');
const args = process.argv.slice(2);
fs.writeFileSync(path.join(process.cwd(), 'ng-args.json'), JSON.stringify(args));
const define = args[args.indexOf('--define') + 1] || '';
const version = (/I18N_VERSION='([^']*)'/.exec(define) || [])[1] || 'none';
let base = 'dist/vezha'; let browser = 'browser';
const t = JSON.parse(fs.readFileSync(path.join(process.cwd(), 'angular.json'), 'utf8')).projects.app.architect.build;
const v = t.options && t.options.outputPath;
if (typeof v === 'string') base = v; else if (v) { if (v.base !== undefined) base = v.base; if (v.browser !== undefined) browser = v.browser; }
const dir = path.resolve(process.cwd(), base, String(browser));
if (process.env.FAKE_NG_MODE !== 'silent') { fs.mkdirSync(dir, { recursive: true }); fs.writeFileSync(path.join(dir, 'main-ABCDEFGH.js'), 'x.suffix=".json?v="+"' + version + '";'); }
`;

// a preload that makes the file system fail with exactly the error Node produces (EUX6_FAULT selects the case)
const FAULT = `
const fs = require('fs');
const fault = process.env.EUX6_FAULT;
const err = (message, code) => { const e = new Error(message); if (code) e.code = code; return e; };
if (fault === 'scandir') {
  const real = fs.readdirSync;
  fs.readdirSync = function (p, ...rest) {
    if (String(p).replace(/\\\\/g, '/').endsWith('/dist/vezha')) throw err("EACCES: permission denied, scandir '" + p + "'", 'EACCES');
    return real.call(this, p, ...rest);
  };
}
if (fault === 'busy' || fault === 'foreign') {
  const real = fs.rmSync;
  fs.rmSync = function (p, ...rest) {
    if (String(p).endsWith('sub')) {
      // Node 24 on a mount point: no code, and a message that starts with a comma; 'foreign': a code that the message does not carry
      throw fault === 'busy' ? err(", Unknown error: Device or resource busy '" + p + "'") : err('boom of the disk', 'EIO');
    }
    return real.call(this, p, ...rest);
  };
}
`;

interface Tree {
  root: string;
  top: string;
}

function put(top: string, rel: string): void {
  const f = join(top, rel);
  fs.mkdirSync(join(f, '..'), { recursive: true });
  fs.writeFileSync(f, 'keep ' + rel);
}

function tree(angularJson: unknown): Tree {
  const top = fs.mkdtempSync(join(os.tmpdir(), 'vezha-eux6-'));
  const root = join(top, 'app');
  fs.mkdirSync(join(root, 'scripts'), { recursive: true });
  for (const f of ['build.mjs', 'i18n-version.mjs']) fs.copyFileSync(join(proc.cwd(), 'scripts', f), join(root, 'scripts', f));
  fs.mkdirSync(join(root, 'public', 'assets', 'i18n'), { recursive: true });
  fs.writeFileSync(join(root, 'public', 'assets', 'i18n', 'en.json'), '{"a":"A"}\n');
  for (const f of [
    'app/src/keep.txt', 'app/dist/vezha/keepme', 'app/dist/vezha/browser/old.js', 'app/dist/other/keep', 'app/dist/vezha2/keep',
    'app/dist/keep-in-dist', 'app/e2e/keep', 'outside/sentinel.txt',
  ]) put(top, f);
  fs.mkdirSync(join(root, 'node_modules', '@angular', 'cli', 'bin'), { recursive: true });
  fs.writeFileSync(join(root, 'node_modules', '@angular', 'cli', 'bin', 'ng.js'), FAKE_NG);
  fs.writeFileSync(join(root, 'angular.json'), JSON.stringify(angularJson));
  fs.writeFileSync(join(root, 'preload.cjs'), FAULT);
  return { root, top };
}

const angularWith = (outputPath: unknown) => ({
  projects: { app: { architect: { build: { builder: '@angular/build:application', options: { outputPath } } } } },
});
const withBrowser = (browser: unknown, base = 'dist/vezha') => angularWith({ base, browser });

/** every entry of the tree by relative path and kind (a link is listed as a link and not followed) */
function listing(top: string): string[] {
  const out: string[] = [];
  const walk = (dir: string, rel: string): void => {
    for (const name of fs.readdirSync(dir)) {
      const f = join(dir, name);
      const r = rel === '' ? name : rel + '/' + name;
      const st = fs.lstatSync(f);
      if (st.isSymbolicLink()) out.push(r + ' (link)');
      else if (st.isDirectory()) {
        out.push(r + '/');
        walk(f, r);
      } else out.push(r);
    }
  };
  walk(top, '');
  return out.sort();
}

function run(t: Tree, mode: string, env: Record<string, string> = {}) {
  const r = cp.spawnSync(proc.execPath, [join(t.root, 'scripts', 'build.mjs')], {
    cwd: t.root,
    env: { ...proc.env, FAKE_NG_MODE: mode, ...env },
    encoding: 'utf8',
  });
  return { rc: r.status, out: (r.stdout ?? '') + (r.stderr ?? '') };
}
const ngRan = (t: Tree) => fs.existsSync(join(t.root, 'ng-args.json'));
/** a run that must be refused: rc 1, the rule named in a `build:` line, ng not started, the tree exactly as it was */
function expectRefused(t: Tree, message: RegExp, mode = 'carries'): void {
  const before = listing(t.top);
  const r = run(t, mode);
  expect(r.rc, r.out).toBe(1);
  expect(r.out).toMatch(message);
  expect(r.out).not.toMatch(/\n\s+at /); // no stack trace
  expect(ngRan(t)).toBe(false);
  expect(listing(t.top)).toEqual(before);
}

describe('the bundle directory is the output directory or strictly below it (VEZHA-208 E-UX6, QA-E5-1)', () => {
  it('outputPath.browser ".." is refused, naming the rule, before anything is touched', () => {
    expectRefused(tree(withBrowser('..')), /^build: refusing the bundle directory name '\.\.' \(outputPath\.browser\): the bundle directory must be the output directory .* or strictly below it/m);
  });

  it('a silent build is refused as well (the old good bundle of the parent can not stand in for it)', () => {
    const t = tree(withBrowser('..'));
    put(t.top, 'app/dist/main-OLDOLDOL.js');
    expectRefused(t, /refusing the bundle directory name '\.\.'/, 'silent');
  });

  it.each(['../other', '../vezha2', '../../e2e', '../../..', '../../../outside', '../../src'])(
    'a name that leaves the output directory is refused, a SIBLING under dist/ included: %s',
    (browser) => {
      // ng's schema (^[-\w.]*$) refuses these itself; the wrapper does not rely on it
      expectRefused(tree(withBrowser(browser)), /^build: refusing the bundle directory name '/m);
    },
  );

  it('an absolute name is refused', () => {
    const t = tree(withBrowser(join(proc.cwd(), 'nowhere-eux6')));
    expectRefused(t, /^build: refusing the bundle directory name '/m);
  });

  it('a bundle directory that is a LINK is judged on where it leads, not on its name', () => {
    // dist/vezha/browser2 -> dist/other: below the output directory by its name, in dist/other by its place (the
    // emptying would unlink the link, so this is the conservative reading: the rule is about canonical paths)
    const t = tree(withBrowser('browser2'));
    fs.symlinkSync(join(t.root, 'dist', 'other'), join(t.root, 'dist', 'vezha', 'browser2'), 'dir');
    expectRefused(t, /^build: refusing the bundle directory name 'browser2' .*it resolves to .*other/m);
  });

  it('a name that is not a string is a build: line, not a stack trace', () => {
    expectRefused(tree(withBrowser(5)), /^build: refusing a bundle directory name that is not a string \(it is number\)/m);
    expectRefused(tree(withBrowser({ x: 1 })), /^build: refusing a bundle directory name that is not a string \(it is object\)/m);
  });

  it.each(['browser', '', '.', '...', 'a.b', 'sub-dir_1'])('inside the output directory is accepted: %j', (browser) => {
    const t = tree(withBrowser(browser));
    const r = run(t, 'carries');
    expect(r.rc, r.out).toBe(0);
    expect(fs.existsSync(join(t.root, 'dist', 'vezha', browser, 'main-ABCDEFGH.js'))).toBe(true);
    // the emptying still happened, and only in dist/vezha
    expect(fs.existsSync(join(t.root, 'dist', 'vezha', 'keepme'))).toBe(false);
    expect(fs.existsSync(join(t.root, 'dist', 'other', 'keep'))).toBe(true);
    expect(fs.existsSync(join(t.root, 'dist', 'keep-in-dist'))).toBe(true);
  });

  it('a configuration that holds the string form still uses the default bundle directory', () => {
    const t = tree(angularWith('dist/vezha'));
    expect(run(t, 'carries').rc).toBe(0);
    expect(fs.existsSync(join(t.root, 'dist', 'vezha', 'browser', 'main-ABCDEFGH.js'))).toBe(true);
  });
});

describe('the real ng writes the bundle where the rule assumes (VEZHA-208 E-UX6, QA-E5-1)', () => {
  it('outputPath.browser ".." puts the bundle in the parent of the output directory; the wrapper refuses it', ({ skip }) => {
    const ngBin = join(proc.cwd(), 'node_modules', '@angular', 'cli', 'bin', 'ng.js');
    if (!fs.existsSync(ngBin)) skip('node_modules/@angular/cli is not installed here, the real ng can not run');
    const top = fs.mkdtempSync(join(os.tmpdir(), 'vezha-eux6-realng-'));
    const app = join(top, 'app');
    fs.mkdirSync(join(app, 'src'), { recursive: true });
    fs.mkdirSync(join(app, 'scripts'), { recursive: true });
    fs.symlinkSync(join(proc.cwd(), 'node_modules'), join(app, 'node_modules'), 'dir');
    fs.writeFileSync(join(app, 'src', 'main.ts'), "console.log('eux6');\n");
    fs.writeFileSync(join(app, 'src', 'index.html'), '<!doctype html><html><head></head><body></body></html>\n');
    fs.writeFileSync(
      join(app, 'tsconfig.app.json'),
      JSON.stringify({ compilerOptions: { strict: true, target: 'ES2022', module: 'preserve', moduleResolution: 'bundler', types: [] }, files: ['src/main.ts'] }),
    );
    fs.writeFileSync(
      join(app, 'angular.json'),
      JSON.stringify({
        $schema: './node_modules/@angular/cli/lib/config/schema.json',
        version: 1,
        cli: { analytics: false, cache: { enabled: false } },
        projects: {
          app: {
            projectType: 'application',
            root: '',
            sourceRoot: 'src',
            architect: {
              build: {
                builder: '@angular/build:application',
                options: {
                  outputPath: { base: 'dist/vezha', browser: '..' },
                  browser: 'src/main.ts',
                  index: 'src/index.html',
                  tsConfig: 'tsconfig.app.json',
                  optimization: false,
                },
              },
            },
          },
        },
      }),
    );
    // ng itself, called directly (as `npx ng build` would): the bundle lands in dist/, not in dist/vezha/
    const ng = cp.spawnSync(proc.execPath, [ngBin, 'build'], {
      cwd: app,
      env: { ...proc.env, NG_CLI_ANALYTICS: 'false', CI: '1', NO_COLOR: '1' },
      encoding: 'utf8',
      timeout: 120_000,
    });
    const said = (ng.stdout ?? '') + (ng.stderr ?? '');
    expect(ng.status, said).toBe(0);
    expect(said).toContain('Output location');
    expect(fs.existsSync(join(app, 'dist', 'index.html'))).toBe(true);
    expect(fs.readdirSync(join(app, 'dist')).some((n) => n.startsWith('main') && n.endsWith('.js'))).toBe(true);
    // (the base keeps only what is not part of the browser bundle: 3rdpartylicenses.txt, prerendered-routes.json)
    expect(fs.readdirSync(join(app, 'dist', 'vezha')).filter((n) => n === 'index.html' || n.endsWith('.js'))).toEqual([]);
    // the same angular.json through the wrapper: refused before ng is started
    for (const f of ['build.mjs', 'i18n-version.mjs']) fs.copyFileSync(join(proc.cwd(), 'scripts', f), join(app, 'scripts', f));
    fs.mkdirSync(join(app, 'public', 'assets', 'i18n'), { recursive: true });
    fs.writeFileSync(join(app, 'public', 'assets', 'i18n', 'en.json'), '{"a":"A"}\n');
    const before = listing(top);
    const w = cp.spawnSync(proc.execPath, [join(app, 'scripts', 'build.mjs')], { cwd: app, env: proc.env, encoding: 'utf8', timeout: 60_000 });
    expect(w.status).toBe(1);
    expect(w.stderr ?? '').toMatch(/^build: refusing the bundle directory name '\.\.'/m);
    expect(listing(top)).toEqual(before);
  }, 180_000);
});

describe('the one-line messages of a file-system error (VEZHA-208 E-UX6, QA-E5-3)', () => {
  const faulty = (t: Tree, fault: string) => run(t, 'carries', { EUX6_FAULT: fault, NODE_OPTIONS: '--require ' + join(t.root, 'preload.cjs') });

  it('an unreadable output directory says its code once', () => {
    const t = tree(angularWith('dist/vezha'));
    const r = faulty(t, 'scandir');
    expect(r.rc, r.out).toBe(1);
    const line = r.out.split('\n').find((l) => l.startsWith('build: cannot read the output directory')) ?? '';
    expect(line).toMatch(/: EACCES: permission denied, scandir '[^']*dist[\\/]vezha'; nothing was removed$/);
    expect(line).not.toContain('EACCES: EACCES');
    expect(ngRan(t)).toBe(false);
  });

  it('an entry that fails with no code and a message that starts with a comma (a mount point) has neither a stray comma nor an empty code', () => {
    const t = tree(angularWith('dist/vezha'));
    put(t.top, 'app/dist/vezha/sub/inner.txt');
    const r = faulty(t, 'busy');
    expect(r.rc, r.out).toBe(1);
    const line = r.out.split('\n').find((l) => l.startsWith('build: cannot empty the output directory')) ?? '';
    expect(line).toMatch(/NOT removed \(an entry may be partly emptied\): sub \(Unknown error: Device or resource busy '[^']*sub'\)$/);
    expect(line).not.toContain('(,');
    expect(line).not.toContain(', Unknown');
    expect(ngRan(t)).toBe(false);
  });

  it('a code that the message does not carry is still put in front of it', () => {
    const t = tree(angularWith('dist/vezha'));
    put(t.top, 'app/dist/vezha/sub/inner.txt');
    const r = faulty(t, 'foreign');
    expect(r.rc, r.out).toBe(1);
    expect(r.out).toMatch(/NOT removed \(an entry may be partly emptied\): sub \(EIO: boom of the disk\)$/m);
  });
});
