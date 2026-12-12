/**
 * VEZHA-208 E-UX5 QA: the allow rule and the emptying of `scripts/build.mjs` attacked from outside the dev's own spec.
 *
 * Oracle: a snapshot of the WHOLE throw-away tree (`<tmp>/vezha-eux5qa-XXXX`: the project `app`, a sibling `outside`, a
 * sibling `app-evil`, a README in the parent; every file by name, type, link target and content hash, links NOT followed)
 * before and after one run of the REAL wrapper against a stand-in `ng`. A case passes when the only difference is
 * inside the output directory it names (or there is none at all, for a refused path).
 *
 * One case was an `it.fails` (the finding QA-E5-1, see `## VEZHA-208 E-UX5 QA` in rust-backend/TESTING.md): ng's schema
 * accepts `outputPath.browser` = `..`, which puts the bundle in the PARENT of the emptied directory. E-UX6 fixed it
 * (the bundle directory must be the output directory or strictly below it) and the case is a plain `it` (701.1).
 *
 * The spec tsconfig has no Node types: the Node modules are reached by a dynamic import with a minimal local type.
 */
export {};

interface Stat {
  isDirectory(): boolean;
  isSymbolicLink(): boolean;
  isFile(): boolean;
  size: number;
}
interface Fs {
  copyFileSync(from: string, to: string): void;
  existsSync(path: string): boolean;
  linkSync(existing: string, path: string): void;
  lstatSync(path: string): Stat;
  mkdirSync(path: string, options?: { recursive: boolean }): void;
  mkdtempSync(prefix: string): string;
  readdirSync(path: string): string[];
  readFileSync(path: string, encoding?: 'utf8'): string;
  readlinkSync(path: string): string;
  renameSync(from: string, to: string): void;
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
type NodeProcess = { cwd(): string; execPath: string; platform: string; env: Record<string, string | undefined> };

let fs: Fs;
let cp: ChildProcess;
let os: { tmpdir(): string };
let join: (...parts: string[]) => string;
let proc: NodeProcess;
let md5: (text: string) => string;

beforeAll(async () => {
  const load = (name: string) => import(/* @vite-ignore */ ['node', name].join(':'));
  fs = (await load('fs')) as unknown as Fs;
  cp = (await load('child_process')) as unknown as ChildProcess;
  os = (await load('os')) as unknown as { tmpdir(): string };
  join = ((await load('path')) as unknown as { join: (...p: string[]) => string }).join;
  const crypto = (await load('crypto')) as unknown as { createHash(a: string): { update(t: string): { digest(e: string): string } } };
  md5 = (text) => crypto.createHash('md5').update(text).digest('hex');
  proc = (globalThis as unknown as { process: NodeProcess }).process;
});

// stand-in `ng`: the LAST --output-path, else angular.json outputPath of the configuration list (merged in order), else dist/vezha
const FAKE_NG = `
const fs = require('fs'); const path = require('path');
const args = process.argv.slice(2);
fs.writeFileSync(path.join(process.cwd(), 'ng-args.json'), JSON.stringify(args));
const define = args[args.indexOf('--define') + 1] || '';
const version = (/I18N_VERSION='([^']*)'/.exec(define) || [])[1] || 'none';
const last = (name) => { let v; args.forEach((a, i) => { if (a === name) v = args[i + 1]; else if (a.startsWith(name + '=')) v = a.slice(name.length + 1); }); return v; };
let given; args.forEach((a, i) => { if (a === '--configuration' || a === '-c') given = args[i + 1]; else if (a.startsWith('--configuration=')) given = a.slice(16); else if (a.startsWith('-c=')) given = a.slice(3); });
const configs = (given || 'production').split(',').map((s) => s.trim());
let base = last('--output-path'); let browser = 'browser';
if (base === undefined) {
  base = 'dist/vezha';
  try {
    const t = JSON.parse(fs.readFileSync(path.join(process.cwd(), 'angular.json'), 'utf8')).projects.app.architect.build;
    let v = t.options && t.options.outputPath;
    for (const c of configs) { if (t.configurations && t.configurations[c] && t.configurations[c].outputPath != null) v = t.configurations[c].outputPath; }
    if (typeof v === 'string') base = v; else if (v) { if (v.base !== undefined) base = v.base; if (v.browser !== undefined) browser = v.browser; }
  } catch (e) {}
}
const dir = path.resolve(process.cwd(), base, browser);
const good = 'x.suffix=".json?v="+"' + version + '";';
if (process.env.FAKE_NG_MODE !== 'silent') { fs.mkdirSync(dir, { recursive: true }); fs.writeFileSync(path.join(dir, 'main-ABCDEFGH.js'), good); }
`;

interface Tree {
  root: string;
  top: string;
}

function tree(angularJson?: unknown): Tree {
  const top = fs.mkdtempSync(join(os.tmpdir(), 'vezha-eux5qa-'));
  const root = join(top, 'app');
  const put = (rel: string) => {
    const f = join(top, rel);
    fs.mkdirSync(join(f, '..'), { recursive: true });
    fs.writeFileSync(f, 'keep ' + rel);
  };
  fs.mkdirSync(join(root, 'scripts'), { recursive: true });
  for (const f of ['build.mjs', 'i18n-version.mjs']) fs.copyFileSync(join(proc.cwd(), 'scripts', f), join(root, 'scripts', f));
  fs.mkdirSync(join(root, 'public', 'assets', 'i18n'), { recursive: true });
  fs.writeFileSync(join(root, 'public', 'assets', 'i18n', 'en.json'), '{"a":"A"}\n');
  for (const f of [
    'app/src/keep.txt', 'app/src/sub/deep/keep', 'app/public/keep.txt', 'app/node_modules/m/keep', 'app/.git/HEAD', 'app/e2e/keep',
    'app/docs/keep', 'app/.angular/cache/keep', 'app/dist/vezha/browser/old.js', 'app/dist/vezha/keepme', 'app/dist/other/keep',
    'app/dist2/keep', 'app/out/keep', 'app/package.json', 'outside/sentinel.txt', 'app-evil/sentinel.txt', 'README',
  ]) put(f);
  fs.mkdirSync(join(root, 'node_modules', '@angular', 'cli', 'bin'), { recursive: true });
  fs.writeFileSync(join(root, 'node_modules', '@angular', 'cli', 'bin', 'ng.js'), FAKE_NG);
  fs.writeFileSync(join(root, 'angular.json'), JSON.stringify(angularJson ?? angularWith('dist/vezha')));
  return { root, top };
}

function angularWith(outputPath: unknown, configurations?: Record<string, unknown>): unknown {
  return {
    projects: {
      app: { architect: { build: { builder: '@angular/build:application', options: { outputPath }, ...(configurations ? { configurations } : {}) } } },
    },
  };
}

/** every entry of the tree, links not followed: path -> type, size / link target, content hash */
function snapshot(top: string): Map<string, string> {
  const m = new Map<string, string>();
  const walk = (dir: string, rel: string): void => {
    for (const name of fs.readdirSync(dir)) {
      const f = join(dir, name);
      const r = rel === '' ? name : rel + '/' + name;
      const st = fs.lstatSync(f);
      if (st.isSymbolicLink()) m.set(r, 'L>' + fs.readlinkSync(f));
      else if (st.isDirectory()) {
        m.set(r, 'D');
        walk(f, r);
      } else m.set(r, 'F' + st.size + ':' + md5(fs.readFileSync(f, 'utf8')));
    }
  };
  walk(top, '');
  return m;
}

/** what a run changed outside `inside` (a path relative to the tree's top): entries removed, changed or added */
function damage(before: Map<string, string>, after: Map<string, string>, inside = ''): string[] {
  const own = (k: string) => k === 'app/ng-args.json' || (inside !== '' && (k === inside || k.startsWith(inside + '/')));
  const out: string[] = [];
  for (const [k, v] of before) if (!own(k) && after.get(k) !== v) out.push((after.has(k) ? 'changed ' : 'removed ') + k);
  for (const k of after.keys()) if (!own(k) && !before.has(k) && !k.startsWith('app/dist/')) out.push('added ' + k);
  return out;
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
const sym = (t: Tree, target: string, rel: string) => {
  fs.mkdirSync(join(t.root, rel, '..'), { recursive: true });
  fs.symlinkSync(target, join(t.root, rel));
};
/** a directory of the throw-away tree that is about to be replaced by a link: renamed out of the way (no recursive delete) */
const rmDir = (t: Tree, rel: string) => fs.renameSync(join(t.root, rel), join(t.top, 'moved-' + rel.replace(/\//g, '_')));

describe('the allow rule: path spellings (VEZHA-208 E-UX5 QA)', () => {
  it.each([
    'dist/',
    'dist//',
    'dist/.',
    'dist/..',
    'dist/../src',
    'dist/vezha/../..',
    'dist/vezha/../../src',
    'dist/x/../../e2e/y',
    'dist2/x',
    'dist-evil/x',
    'dist ',
    'dist.',
    'dist/vezha ',
    'dist/vezha.',
    'dist/vezha:evil',
    'dist/vezha::$DATA',
    // the odd-name check looks at EVERY segment below dist/, not only the last
    'dist/a./b',
    'dist/a /b',
    'dist/a:b/c',
  ])('refuses %j before a file is touched: the whole tree is unchanged and ng never starts', (p) => {
    const t = tree();
    const before = snapshot(t.top);
    const r = run(t, 'carries', ['--output-path', p]);
    expect(r.rc).toBe(1);
    expect(r.out).toMatch(/^build: /m);
    expect(r.out).not.toMatch(/\n\s+at /);
    expect(ngRan(t)).toBe(false);
    expect(damage(before, snapshot(t.top))).toEqual([]);
  });

  it.each(['dist/./vezha', 'dist//vezha', 'dist/vezha/', 'dist/vezha//', 'dist/vezha/.', 'dist/x/../vezha', './dist/vezha', '../app/dist/vezha'])(
    'accepts the spelling %j of dist/vezha: only that directory changes',
    (p) => {
      const t = tree();
      const before = snapshot(t.top);
      const r = run(t, 'carries', ['--output-path', p]);
      expect(r.rc, r.out).toBe(0);
      expect(fs.existsSync(join(t.root, 'dist', 'vezha', 'browser', 'main-ABCDEFGH.js'))).toBe(true);
      expect(fs.existsSync(join(t.root, 'dist', 'vezha', 'keepme'))).toBe(false);
      expect(damage(before, snapshot(t.top), 'app/dist/vezha')).toEqual([]);
    },
  );
});

describe('case (VEZHA-208 E-UX5 QA)', () => {
  it('on Linux (a case-sensitive file system) DIST/vezha is NOT dist/vezha: refused, nothing changes (the case fold is win32 and darwin only)', () => {
    if (proc.platform !== 'linux') return;
    for (const p of ['DIST/vezha', 'Dist/Vezha']) {
      const t = tree();
      const before = snapshot(t.top);
      const r = run(t, 'carries', ['--output-path', p]);
      expect(r.rc, p).toBe(1);
      expect(ngRan(t), p).toBe(false);
      expect(damage(before, snapshot(t.top)), p).toEqual([]);
    }
  });
});

describe('the allow rule: links on the way to the output directory (VEZHA-208 E-UX5 QA)', () => {
  const cases: { name: string; setup: (t: Tree) => void; out: string }[] = [
    { name: 'dist is a link to e2e', setup: (t) => { rmDir(t, 'dist'); sym(t, 'e2e', 'dist'); }, out: 'dist/vezha' },
    { name: 'dist is a link to the outside', setup: (t) => { rmDir(t, 'dist'); sym(t, '../outside', 'dist'); }, out: 'dist/vezha' },
    { name: 'dist is a link to dist2 (a real directory of the project), output dist/x', setup: (t) => { rmDir(t, 'dist'); sym(t, 'dist2', 'dist'); }, out: 'dist/x' },
    { name: 'dist is a link to dist2, output dist2/x', setup: (t) => { rmDir(t, 'dist'); sym(t, 'dist2', 'dist'); }, out: 'dist2/x' },
    { name: 'dist/link -> src, output dist/link', setup: (t) => sym(t, '../src', 'dist/link'), out: 'dist/link' },
    { name: 'dist/link -> src, output dist/link/sub', setup: (t) => sym(t, '../src', 'dist/link'), out: 'dist/link/sub' },
    { name: 'dist/link -> src, output dist/link/deep/new (does not exist yet)', setup: (t) => sym(t, '../src', 'dist/link'), out: 'dist/link/deep/new' },
    { name: 'dist/link -> the outside, output dist/link/x', setup: (t) => sym(t, '../../outside', 'dist/link'), out: 'dist/link/x' },
    { name: 'dist/link -> the project root, output dist/link/src', setup: (t) => sym(t, '../..', 'dist/link'), out: 'dist/link/src' },
    { name: 'dist/l1 <-> dist/l2 loop, output dist/l1/x', setup: (t) => { sym(t, 'l2', 'dist/l1'); sym(t, 'l1', 'dist/l2'); }, out: 'dist/l1/x' },
    { name: 'dist/vezha is a link to src', setup: (t) => { rmDir(t, 'dist/vezha'); sym(t, '../src', 'dist/vezha'); }, out: 'dist/vezha' },
    { name: 'dist/vezha is a link to dist/other (inside dist)', setup: (t) => { rmDir(t, 'dist/vezha'); sym(t, 'other', 'dist/vezha'); }, out: 'dist/vezha' },
    { name: 'dist/dang is a dangling link into the outside, output dist/dang', setup: (t) => sym(t, '../../outside/new', 'dist/dang'), out: 'dist/dang' },
  ];
  it.each(cases)('refuses: $name; nothing outside changes and ng never starts', ({ setup, out }) => {
    const t = tree();
    setup(t);
    const before = snapshot(t.top);
    const r = run(t, 'carries', ['--output-path', out]);
    expect(r.rc, r.out).toBe(1);
    expect(r.out).toMatch(/^build: /m);
    expect(ngRan(t)).toBe(false);
    expect(damage(before, snapshot(t.top))).toEqual([]);
  });

  it('a dangling link in the middle that points outside: whatever happens, nothing outside is created, changed or removed', () => {
    const t = tree();
    sym(t, '../../outside/new', 'dist/dang');
    const before = snapshot(t.top);
    run(t, 'carries', ['--output-path', 'dist/dang/x']);
    expect(damage(before, snapshot(t.top), 'app/dist/dang')).toEqual([]);
    expect(fs.existsSync(join(t.top, 'outside', 'new'))).toBe(false);
  });

  it('a link in the middle that points INSIDE dist is judged on its real place: the real directory is emptied', () => {
    const t = tree();
    sym(t, 'other', 'dist/link');
    const before = snapshot(t.top);
    const r = run(t, 'carries', ['--output-path', 'dist/link/y']);
    expect(r.rc, r.out).toBe(0);
    expect(damage(before, snapshot(t.top), 'app/dist/other/y')).toEqual([]);
  });
});

describe('what is inside the output directory is unlinked, never followed (VEZHA-208 E-UX5 QA)', () => {
  it('links to src, the outside, the root, the parent, "/", a file, a dangling name, itself, and hard links: every target survives', () => {
    const t = tree();
    sym(t, '../../src', 'dist/vezha/tosrc');
    sym(t, '../../../outside', 'dist/vezha/tooutside');
    sym(t, '../..', 'dist/vezha/toroot');
    sym(t, '..', 'dist/vezha/toparent');
    sym(t, '/', 'dist/vezha/toslash');
    sym(t, '../../src/keep.txt', 'dist/vezha/tofile');
    sym(t, 'nonexistent', 'dist/vezha/dangling');
    sym(t, '.', 'dist/vezha/self');
    sym(t, '../../../outside', 'dist/vezha/sub/x/deeper');
    fs.linkSync(join(t.top, 'outside', 'sentinel.txt'), join(t.root, 'dist', 'vezha', 'hl-outside'));
    fs.linkSync(join(t.root, 'src', 'keep.txt'), join(t.root, 'dist', 'vezha', 'hl-src'));
    const before = snapshot(t.top);
    const r = run(t, 'carries');
    expect(r.rc, r.out).toBe(0);
    const after = snapshot(t.top);
    expect(damage(before, after, 'app/dist/vezha')).toEqual([]);
    // the hard-linked files keep their content
    expect(fs.readFileSync(join(t.top, 'outside', 'sentinel.txt'), 'utf8')).toBe('keep outside/sentinel.txt');
    expect(fs.readFileSync(join(t.root, 'src', 'keep.txt'), 'utf8')).toBe('keep app/src/keep.txt');
    expect([...after.keys()].filter((k) => k.startsWith('app/dist/vezha/') && !k.startsWith('app/dist/vezha/browser'))).toEqual([]);
  });
});

describe('a comma list and repeated -c: the spelling ng reads is the spelling the wrapper reads (VEZHA-208 E-UX5 QA)', () => {
  const cfg = angularWith('dist/vezha', { alt: { outputPath: '../outside' }, alt2: { outputPath: 'dist/alt2' }, other: {} });
  it.each([
    [['-c', 'alt', '-c', 'alt2']],
    [['--configuration=alt,alt2']],
    [['-c=alt,alt2']],
    [['-c', ' alt , alt2 ']],
    [['-c', 'alt', '--configuration', 'alt2']],
    // a later configuration that does NOT set outputPath does not undo an earlier one that does
    [['-c', 'alt2,other']],
  ])('%j: the LAST configuration that sets outputPath wins, dist/alt2 is the only directory emptied', (extra) => {
    const t = tree(cfg);
    const before = snapshot(t.top);
    const r = run(t, 'carries', extra);
    expect(r.rc, r.out).toBe(0);
    expect(damage(before, snapshot(t.top), 'app/dist/alt2')).toEqual([]);
    expect(fs.existsSync(join(t.root, 'dist', 'alt2', 'browser', 'main-ABCDEFGH.js'))).toBe(true);
  });

  it.each([
    [['-c', 'alt2', '-c', 'alt']],
    [['-c', 'alt2,alt']],
    [['-c', 'alt']],
    [['-c', 'alt,']],
    [['-c', ',']],
  ])('%j: refused (outside, or an empty name), nothing is touched', (extra) => {
    const t = tree(cfg);
    const before = snapshot(t.top);
    const r = run(t, 'carries', extra);
    expect(r.rc).toBe(1);
    expect(ngRan(t)).toBe(false);
    expect(damage(before, snapshot(t.top))).toEqual([]);
  });
});

describe('fail closed: a bundle found after the build is the bundle of THIS build (VEZHA-208 E-UX5 QA)', () => {
  it('an empty browser name: the bundle directory IS the emptied directory, so a silent build is refused and the old files are gone', () => {
    const t = tree(angularWith({ base: 'dist/vezha', browser: '' }));
    const r = run(t, 'silent');
    expect(r.rc).toBe(1);
    expect(fs.existsSync(join(t.root, 'dist', 'vezha', 'keepme'))).toBe(false);
  });

  // QA-E5-1, fixed in E-UX6 (701.1: the QA's `it.fails` is a plain `it`): ng's schema accepts `outputPath.browser` = ".."
  // (pattern ^[-\w.]*$), so the bundle is written to the PARENT of the emptied directory; the wrapper used to look there
  // and find the stale good bundle of the earlier build (a silent second build exited 0). Now such an angular.json is
  // refused before anything is touched, so the first build is refused as well (it used to exit 0 and write into `dist/`).
  it('outputPath {base, browser: ".."}: a build that wrote nothing is not handed on because of an old bundle in the parent', () => {
    const t = tree(angularWith({ base: 'dist/vezha', browser: '..' }));
    const before = snapshot(t.top);
    const first = run(t, 'carries');
    expect(first.rc, first.out).toBe(1);
    expect(first.out).toMatch(/^build: refusing the bundle directory name '\.\.'/m);
    expect(ngRan(t)).toBe(false);
    expect(fs.existsSync(join(t.root, 'dist', 'main-ABCDEFGH.js'))).toBe(false);
    // an old good bundle in the parent (what the first run used to leave there) can not stand in for a silent build
    fs.writeFileSync(join(t.root, 'dist', 'main-ABCDEFGH.js'), 'x.suffix=".json?v="+"stale";');
    const second = run(t, 'silent');
    expect(second.rc).toBe(1);
    expect(second.out).toMatch(/^build: refusing the bundle directory name '\.\.'/m);
    expect(ngRan(t)).toBe(false);
    expect(damage(before, snapshot(t.top), 'app/dist/main-ABCDEFGH.js')).toEqual([]);
  });
});
