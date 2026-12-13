import { i18nVersion } from '../../../../scripts/i18n-version.mjs';

/**
 * VEZHA-208 E-UX4: the contract of `scripts/build.mjs` that the E-UX3 QA asked for (QF-1) and the stability of the
 * translation-files version across line endings (QF-2).
 *
 * QF-1: the wrapper empties the directory the build really writes to (`--output-path`, else `outputPath` of
 * angular.json, else `dist/vezha`) BEFORE `ng`, and requires the versioned bundle in THAT directory afterwards. The
 * directory is deleted recursively, so these cases also pin what it will never delete: anything outside the project,
 * the project itself, its own source directories and files, a link that leads out.
 *
 * Every case runs the REAL wrapper (copied into a throw-away tree with `i18n-version.mjs`) against a stand-in `ng`
 * that writes whatever bundle the case needs and records its arguments. The tree sits one level inside a directory
 * of its own (`<tmp>/vezha-eux4-XXXX/app`), so a wrapper that forgot its guard and deleted `..` would delete only
 * that directory, never the machine's temp directory.
 *
 * The spec tsconfig has no Node types (the app is a browser app): the Node modules are reached by a dynamic import
 * with a minimal local type, as `build-wrapper.eux3-qa.spec.ts` does.
 */
interface Fs {
  copyFileSync(from: string, to: string): void;
  existsSync(path: string): boolean;
  mkdirSync(path: string, options?: { recursive: boolean }): void;
  mkdtempSync(prefix: string): string;
  readFileSync(path: string, encoding: 'utf8'): string;
  readdirSync(path: string): string[];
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

// A stand-in for `ng build`: records its arguments, finds its output like Angular does (the `--output-path`
// argument as the base, else `outputPath` of angular.json (string, or {base, browser}), else dist/vezha; the
// bundle goes to <base>/browser unless the object form says otherwise) and writes the bundle the mode asks for.
const FAKE_NG = `
const fs = require('fs'); const path = require('path');
const args = process.argv.slice(2);
fs.writeFileSync(path.join(process.cwd(), 'ng-args.json'), JSON.stringify(args));
const define = args[args.indexOf('--define') + 1] || '';
const version = (/I18N_VERSION='([^']*)'/.exec(define) || [])[1] || 'none';
const last = (name) => { let v; args.forEach((a, i) => { if (a === name) v = args[i + 1]; else if (a.startsWith(name + '=')) v = a.slice(name.length + 1); }); return v; };
const config = last('--configuration') || last('-c') || 'production';
let base = last('--output-path'); let browser = 'browser';
if (base === undefined) {
  base = 'dist/vezha';
  try {
    const t = JSON.parse(fs.readFileSync(path.join(process.cwd(), 'angular.json'), 'utf8')).projects.app.architect.build;
    const v = (t.configurations && t.configurations[config] && t.configurations[config].outputPath) || t.options.outputPath;
    if (typeof v === 'string') base = v; else { base = v.base; if (v.browser !== undefined) browser = v.browser; }
  } catch (e) {}
}
const dir = path.resolve(process.cwd(), base, browser);
const write = (text) => { fs.mkdirSync(dir, { recursive: true }); fs.writeFileSync(path.join(dir, 'main-ABCDEFGH.js'), text); };
switch (process.env.FAKE_NG_MODE) {
  case 'carries': write('x.suffix=".json?v="+"' + version + '";'); break;
  case 'plain': write('x.suffix=".json";'); break;
  case 'silent': break;
  case 'fail': console.error('ng: the build failed'); process.exit(3);
}
`;

interface Tree {
  /** the frontend project (the working directory of the wrapper) */
  root: string;
  /** a directory next to the project, outside it */
  outside: string;
}

function tree(angularJson?: unknown): Tree {
  const top = fs.mkdtempSync(join(os.tmpdir(), 'vezha-eux4-'));
  const root = join(top, 'app');
  const outside = join(top, 'outside');
  fs.mkdirSync(join(root, 'scripts'), { recursive: true });
  fs.mkdirSync(outside);
  fs.writeFileSync(join(outside, 'sentinel.txt'), 'keep');
  for (const f of ['build.mjs', 'i18n-version.mjs']) fs.copyFileSync(join(proc.cwd(), 'scripts', f), join(root, 'scripts', f));
  fs.mkdirSync(join(root, 'public', 'assets', 'i18n'), { recursive: true });
  fs.writeFileSync(join(root, 'public', 'assets', 'i18n', 'en.json'), '{"a":"A"}\n');
  fs.writeFileSync(join(root, 'public', 'assets', 'i18n', 'uk.json'), '{"a":"B"}\n');
  fs.mkdirSync(join(root, 'src', 'app'), { recursive: true });
  fs.writeFileSync(join(root, 'src', 'keep.txt'), 'keep');
  fs.writeFileSync(join(root, 'package.json'), '{"name":"x"}');
  if (angularJson !== undefined) fs.writeFileSync(join(root, 'angular.json'), JSON.stringify(angularJson));
  fs.mkdirSync(join(root, 'node_modules', '@angular', 'cli', 'bin'), { recursive: true });
  fs.writeFileSync(join(root, 'node_modules', '@angular', 'cli', 'bin', 'ng.js'), FAKE_NG);
  return { root, outside };
}

function angularWith(outputPath: unknown, extra: Record<string, unknown> = {}): unknown {
  return {
    projects: { app: { architect: { build: { builder: '@angular/build:application', options: { outputPath }, ...extra } } } },
  };
}

function run(root: string, mode: string, extra: string[] = []) {
  const r = cp.spawnSync(proc.execPath, [join(root, 'scripts', 'build.mjs'), ...extra], {
    cwd: root,
    env: { ...proc.env, FAKE_NG_MODE: mode },
    encoding: 'utf8',
  });
  return { rc: r.status, out: (r.stdout ?? '') + (r.stderr ?? '') };
}

const bundle = (root: string, ...dir: string[]) => join(root, ...dir, 'main-ABCDEFGH.js');
const ngRan = (root: string) => fs.existsSync(join(root, 'ng-args.json'));

/** a bundle an EARLIER good build left in `<root>/<dir>/browser`: it carries the version of this tree's files */
function oldGoodDist(root: string, dir: string[]): string {
  const browser = join(root, ...dir, 'browser');
  fs.mkdirSync(browser, { recursive: true });
  const version = i18nVersion(join(root, 'public', 'assets', 'i18n'));
  const file = join(browser, 'main-OLDOLD11.js');
  fs.writeFileSync(file, 'x.suffix=".json?v="+"' + version + '";');
  return file;
}

describe('the wrapper checks the directory the build really writes to (VEZHA-208 E-UX4, QF-1)', () => {
  it('--output-path <dir>: a versioned bundle there is handed on (rc 0), and nothing is looked for in dist/', () => {
    const { root } = tree();
    const { rc, out } = run(root, 'carries', ['--output-path', 'dist/elsewhere']);
    expect(rc, out).toBe(0);
    expect(fs.existsSync(bundle(root, 'dist', 'elsewhere', 'browser'))).toBe(true);
    expect(fs.existsSync(join(root, 'dist', 'vezha'))).toBe(false);
  });

  it('--output-path=<dir> (one argument) is read the same way', () => {
    const { root } = tree();
    const ok = run(root, 'carries', ['--output-path=dist/elsewhere']);
    expect(ok.rc, ok.out).toBe(0);
    const bad = run(tree().root, 'plain', ['--output-path=dist/elsewhere']);
    expect(bad.rc).toBe(1);
    expect(bad.out).toContain('does not carry the translation version');
  });

  it('an unversioned bundle in the --output-path directory is refused (rc 1), the message names that directory', () => {
    const { root } = tree();
    const { rc, out } = run(root, 'plain', ['--output-path', 'dist/elsewhere']);
    expect(rc).toBe(1);
    expect(out).toContain(join(root, 'dist', 'elsewhere', 'browser'));
  });

  it('the LAST --output-path wins, as it does for ng', () => {
    const { root } = tree();
    const { rc, out } = run(root, 'carries', ['--output-path', 'dist/first', '--output-path', 'dist/second']);
    expect(rc, out).toBe(0);
    expect(fs.existsSync(bundle(root, 'dist', 'second', 'browser'))).toBe(true);
  });

  it('an --output-path without a value is refused before ng runs', () => {
    const { root } = tree();
    const { rc, out } = run(root, 'carries', ['--output-path']);
    expect(rc).toBe(1);
    expect(out).toContain('has no value');
    expect(ngRan(root)).toBe(false);
  });

  it('without the argument, outputPath of angular.json (a string) is the directory', () => {
    const { root } = tree(angularWith('dist/app'));
    const ok = run(root, 'carries');
    expect(ok.rc, ok.out).toBe(0);
    expect(fs.existsSync(bundle(root, 'dist', 'app', 'browser'))).toBe(true);
    expect(fs.existsSync(join(root, 'dist', 'vezha'))).toBe(false);
  });

  it('a stale bundle in the directory of angular.json is not handed on when this build wrote nothing', () => {
    const { root } = tree(angularWith('dist/app'));
    const old = oldGoodDist(root, ['dist', 'app']);
    expect(run(root, 'silent').rc).toBe(1);
    expect(fs.existsSync(old)).toBe(false);
  });

  it('outputPath of angular.json as {base, browser}: the bundle is in <base>/<browser>, an empty browser means <base>', () => {
    const named = tree(angularWith({ base: 'dist/obj', browser: 'client' }));
    const a = run(named.root, 'carries');
    expect(a.rc, a.out).toBe(0);
    expect(fs.existsSync(bundle(named.root, 'dist', 'obj', 'client'))).toBe(true);
    const flat = tree(angularWith({ base: 'dist/flat', browser: '' }));
    const b = run(flat.root, 'carries');
    expect(b.rc, b.out).toBe(0);
    expect(fs.existsSync(bundle(flat.root, 'dist', 'flat'))).toBe(true);
  });

  it('a configuration may carry its own outputPath: --configuration development reads that one', () => {
    const dev = angularWith('dist/prod', { configurations: { development: { outputPath: 'dist/dev' } } });
    const { root } = tree(dev);
    const { rc, out } = run(root, 'carries', ['--configuration', 'development']);
    expect(rc, out).toBe(0);
    expect(fs.existsSync(bundle(root, 'dist', 'dev', 'browser'))).toBe(true);
    expect(fs.existsSync(join(root, 'dist', 'prod'))).toBe(false);
  });

  it('with no argument and no angular.json the directory is dist/vezha', () => {
    const { root } = tree();
    const { rc, out } = run(root, 'carries');
    expect(rc, out).toBe(0);
    expect(fs.existsSync(bundle(root, 'dist', 'vezha', 'browser'))).toBe(true);
  });
});

describe('the output directory is emptied before the build, so an old bundle cannot stand in for this one (QF-1)', () => {
  it('a build that writes nothing is refused (rc 1) although a good dist is standing in the default directory', () => {
    const { root } = tree();
    const old = oldGoodDist(root, ['dist', 'vezha']);
    const { rc, out } = run(root, 'silent');
    expect(rc).toBe(1);
    expect(out).toContain('wrote no bundle');
    expect(fs.existsSync(old)).toBe(false);
  });

  it('the same for a build that writes nothing into a --output-path directory with an old good bundle in it', () => {
    const { root } = tree();
    const old = oldGoodDist(root, ['dist', 'elsewhere']);
    const { rc } = run(root, 'silent', ['--output-path', 'dist/elsewhere']);
    expect(rc).toBe(1);
    expect(fs.existsSync(old)).toBe(false);
  });

  it('a successful build leaves nothing of the old output in the directory', () => {
    const { root } = tree();
    fs.mkdirSync(join(root, 'dist', 'vezha', 'browser'), { recursive: true });
    fs.writeFileSync(join(root, 'dist', 'vezha', 'browser', 'stale-chunk-OLD.js'), 'old');
    fs.writeFileSync(join(root, 'dist', 'vezha', 'stale.txt'), 'old');
    const { rc, out } = run(root, 'carries');
    expect(rc, out).toBe(0);
    expect(fs.readdirSync(join(root, 'dist', 'vezha', 'browser'))).toEqual(['main-ABCDEFGH.js']);
    expect(fs.existsSync(join(root, 'dist', 'vezha', 'stale.txt'))).toBe(false);
  });

  it('a failing ng build passes its exit code on and leaves no old bundle that a later step could pick up', () => {
    const { root } = tree();
    const old = oldGoodDist(root, ['dist', 'vezha']);
    const { rc } = run(root, 'fail');
    expect(rc).toBe(3);
    expect(fs.existsSync(old)).toBe(false);
  });
});

describe('the wrapper never deletes anything but a directory strictly inside the project (QF-1)', () => {
  const refused: [string, (t: Tree) => string][] = [
    ['the parent of the project (..)', () => '..'],
    ['the project itself (.)', () => '.'],
    ['a directory outside the project, relative', () => '../outside'],
    ['a directory outside the project, absolute', (t) => join(t.outside)],
    ['src', () => 'src'],
    ['a directory inside src', () => 'src/app'],
    ['public', () => 'public'],
    ['the translation files', () => 'public/assets/i18n'],
    ['scripts', () => 'scripts'],
    ['node_modules', () => 'node_modules'],
    ['a directory inside node_modules', () => 'node_modules/@angular'],
    ['a file of the project (package.json)', () => 'package.json'],
  ];

  for (const [what, pick] of refused) {
    it('refuses ' + what + ': rc 1, ng is not started, nothing is deleted', () => {
      const t = tree();
      const target = pick(t);
      const { rc, out } = run(t.root, 'carries', ['--output-path', target]);
      expect(rc, out).toBe(1);
      expect(out).toContain('refusing to clear');
      expect(ngRan(t.root)).toBe(false);
      expect(fs.readFileSync(join(t.outside, 'sentinel.txt'), 'utf8')).toBe('keep');
      expect(fs.readFileSync(join(t.root, 'src', 'keep.txt'), 'utf8')).toBe('keep');
      expect(fs.readFileSync(join(t.root, 'package.json'), 'utf8')).toBe('{"name":"x"}');
      expect(fs.existsSync(join(t.root, 'public', 'assets', 'i18n', 'en.json'))).toBe(true);
      expect(fs.existsSync(join(t.root, 'scripts', 'build.mjs'))).toBe(true);
    });
  }

  it('refuses an empty or blank output path with a message that says so (not a "." in disguise)', () => {
    for (const blank of ['', '  ']) {
      const t = tree();
      const { rc, out } = run(t.root, 'carries', ['--output-path', blank]);
      expect(rc, out).toBe(1);
      expect(out).toContain('refusing an empty output path');
      expect(ngRan(t.root)).toBe(false);
      expect(fs.existsSync(join(t.root, 'src', 'keep.txt'))).toBe(true);
    }
  });

  it('refuses an outputPath of angular.json that leads outside the project, the same way', () => {
    const t = tree(angularWith('../outside'));
    const { rc, out } = run(t.root, 'carries');
    expect(rc).toBe(1);
    expect(out).toContain('refusing to clear');
    expect(ngRan(t.root)).toBe(false);
    expect(fs.readFileSync(join(t.outside, 'sentinel.txt'), 'utf8')).toBe('keep');
  });

  it('refuses an output directory that is reached through a link out of the project', () => {
    const t = tree();
    fs.mkdirSync(join(t.outside, 'vezha'));
    fs.writeFileSync(join(t.outside, 'vezha', 'keep.txt'), 'keep');
    try {
      fs.symlinkSync(t.outside, join(t.root, 'dist'), 'dir');
    } catch {
      return; // a host that may not create links (Windows without the right): the Linux runs hold this case
    }
    const { rc, out } = run(t.root, 'carries');
    expect(rc).toBe(1);
    expect(out).toContain('refusing to clear');
    expect(fs.readFileSync(join(t.outside, 'vezha', 'keep.txt'), 'utf8')).toBe('keep');
    expect(ngRan(t.root)).toBe(false);
  });

  it('refuses an output path that is itself a link (the link target is never emptied)', () => {
    const t = tree();
    try {
      fs.symlinkSync(t.outside, join(t.root, 'linked'), 'dir');
    } catch {
      return;
    }
    const { rc } = run(t.root, 'carries', ['--output-path', 'linked']);
    expect(rc).toBe(1);
    expect(fs.readFileSync(join(t.outside, 'sentinel.txt'), 'utf8')).toBe('keep');
  });

  it('refuses an output path that is a link even when it leads to another directory of the project', () => {
    const t = tree();
    fs.mkdirSync(join(t.root, 'real'));
    fs.writeFileSync(join(t.root, 'real', 'keep.txt'), 'keep');
    try {
      fs.symlinkSync(join(t.root, 'real'), join(t.root, 'linked-in'), 'dir');
    } catch {
      return;
    }
    const { rc, out } = run(t.root, 'carries', ['--output-path', 'linked-in']);
    expect(rc).toBe(1);
    expect(out).toContain('not a directory');
    expect(fs.readFileSync(join(t.root, 'real', 'keep.txt'), 'utf8')).toBe('keep');
    expect(ngRan(t.root)).toBe(false);
  });

  it('a nested directory strictly under dist/ is fine (dist/a/b); the same under out/ is not (VEZHA-208 E-UX5 allow rule)', () => {
    const t = tree();
    const { rc, out } = run(t.root, 'carries', ['--output-path', 'dist/a/b']);
    expect(rc, out).toBe(0);
    expect(fs.existsSync(bundle(t.root, 'dist', 'a', 'b', 'browser'))).toBe(true);
    const u = tree();
    const refused = run(u.root, 'carries', ['--output-path', 'out/a/b']);
    expect(refused.rc, refused.out).toBe(1);
    expect(refused.out).toContain('allow rule');
    expect(ngRan(u.root)).toBe(false);
  });
});

describe('the version of the translation files does not depend on the line endings (VEZHA-208 E-UX4, QF-2)', () => {
  function dirOf(files: Record<string, string>): string {
    const dir = fs.mkdtempSync(join(os.tmpdir(), 'vezha-eux4-i18n-'));
    for (const [name, body] of Object.entries(files)) fs.writeFileSync(join(dir, name), body);
    return dir;
  }

  it('the version of the committed bytes is the one E-UX3 shipped (the fold changes nothing for LF files)', () => {
    // pinned: this is the E-UX3 algorithm's output for this fixture; a change of the hash input changes every
    // deployed version, so it must be a decision and not an accident
    expect(i18nVersion(dirOf({ 'en.json': '{"a":"A"}\n', 'uk.json': '{"a":"B"}\n' }))).toBe('50a77e3ab64c');
  });

  it('CRLF files give the version of their LF twins', () => {
    const lf = dirOf({ 'en.json': '{\n  "a": "A"\n}\n', 'uk.json': '{\n  "a": "B"\n}\n' });
    const crlf = dirOf({ 'en.json': '{\r\n  "a": "A"\r\n}\r\n', 'uk.json': '{\r\n  "a": "B"\r\n}\r\n' });
    expect(i18nVersion(crlf)).toBe(i18nVersion(lf));
  });

  it('a file with mixed endings is the same as all-LF, and a changed value is still another version', () => {
    const lf = dirOf({ 'en.json': '{\n"a":"A",\n"b":"B"\n}\n' });
    const mixed = dirOf({ 'en.json': '{\r\n"a":"A",\n"b":"B"\r\n}\n' });
    const changed = dirOf({ 'en.json': '{\r\n"a":"A",\n"b":"C"\r\n}\n' });
    expect(i18nVersion(mixed)).toBe(i18nVersion(lf));
    expect(i18nVersion(changed)).not.toBe(i18nVersion(lf));
  });

  it('only a CR LF pair is folded: a lone CR (inside a string, say) is content and changes the version', () => {
    const without = dirOf({ 'en.json': '{"a":"AB"}\n' });
    const lone = dirOf({ 'en.json': '{"a":"A\rB"}\n' });
    expect(i18nVersion(lone)).not.toBe(i18nVersion(without));
  });

  it('a name or content that moved between files is still another version (the fold did not merge the files)', () => {
    const a = dirOf({ 'en.json': '{"a":1}\r\n', 'uk.json': '{"a":2}\r\n' });
    const b = dirOf({ 'en.json': '{"a":2}\r\n', 'uk.json': '{"a":1}\r\n' });
    expect(i18nVersion(a)).not.toBe(i18nVersion(b));
  });

  it('.gitattributes pins the translation files to LF in the working tree of every platform', async ({ skip }) => {
    const path = join(proc.cwd(), '..', '.gitattributes');
    // reported as SKIPPED (visible in the summary) where only frontend/ is mounted, never as a silent pass
    if (!fs.existsSync(path)) return skip();
    const rules = fs
      .readFileSync(path, 'utf8')
      .split('\n')
      .map((l) => l.trim())
      .filter((l) => l !== '' && !l.startsWith('#'))
      .map((l) => {
        const [pattern, ...attrs] = l.split(/\s+/);
        const re = new RegExp('^' + pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[^/]*') + '$');
        return { re, attrs };
      });
    const eolOf = (file: string) => {
      let eol: string | undefined;
      for (const r of rules) if (r.re.test(file)) eol = r.attrs.find((a) => a.startsWith('eol=')) ?? eol;
      return eol;
    };
    expect(eolOf('frontend/public/assets/i18n/en.json')).toBe('eol=lf');
    expect(eolOf('frontend/public/assets/i18n/uk.json')).toBe('eol=lf');
    const withText = rules.filter((r) => r.re.test('frontend/public/assets/i18n/en.json')).some((r) => r.attrs.includes('text'));
    expect(withText).toBe(true);
    // the rule is about the translation files only: no other frontend file is renormalised by it
    expect(eolOf('frontend/src/app/app.component.ts')).toBeUndefined();
    expect(eolOf('frontend/package.json')).toBeUndefined();
    // and the files of this working tree really hold no CR
    const i18n = join(proc.cwd(), 'public', 'assets', 'i18n');
    for (const f of fs.readdirSync(i18n).filter((n) => n.endsWith('.json'))) {
      expect(fs.readFileSync(join(i18n, f), 'utf8').includes('\r'), f).toBe(false);
    }
  });
});
