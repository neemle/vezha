import { i18nVersion } from '../../../../scripts/i18n-version.mjs';

/**
 * VEZHA-208 E-UX3 QA: the build wrapper `scripts/build.mjs` (`npm run build`, `release.yml`, both Dockerfiles) is
 * the ONLY thing that stops a bundle that asks for unversioned translation files; the dev proved it once by hand
 * (plant FP14) and no test held it. These cases run the REAL wrapper (copied into a throw-away tree together with
 * `i18n-version.mjs`) against a stand-in `ng` that writes whatever bundle the case needs, so the wrapper's exit
 * code and message are pinned without a 60 s Angular build.
 *
 * `it.fails` marks QA FINDINGS: each states what a fail-closed wrapper must do and flips into a failing
 * "unexpected pass" the day the defect is fixed (then turn it into a plain `it`). VEZHA-208 E-UX4 fixed all
 * three (QF-1 twice, QF-2), so they are plain cases now; `build-wrapper.eux4.spec.ts` holds the rest of the contract.
 *
 * The spec tsconfig has no Node types (the app is a browser app), so the Node modules are reached the way
 * `core/api/testing/real-otp-answers.testing.ts` does it: a dynamic import with a minimal local type.
 */
interface Fs {
  copyFileSync(from: string, to: string): void;
  existsSync(path: string): boolean;
  mkdirSync(path: string, options?: { recursive: boolean }): void;
  mkdtempSync(prefix: string): string;
  readFileSync(path: string, encoding: 'utf8'): string;
  readdirSync(path: string): string[];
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

const FAKE_NG = `
const fs = require('fs'); const path = require('path');
const args = process.argv.slice(2);
fs.writeFileSync(path.join(process.cwd(), 'ng-args.json'), JSON.stringify(args));
const define = args[args.indexOf('--define') + 1] || '';
const version = (/I18N_VERSION='([^']*)'/.exec(define) || [])[1] || 'none';
const outIdx = args.indexOf('--output-path');
const out = outIdx >= 0 ? args[outIdx + 1] : path.join(process.cwd(), 'dist', 'vezha');
const write = (dir, text) => { fs.mkdirSync(path.join(dir, 'browser'), { recursive: true }); fs.writeFileSync(path.join(dir, 'browser', 'main-ABCDEFGH.js'), text); };
switch (process.env.FAKE_NG_MODE) {
  case 'carries': write(out, 'x.suffix=".json?v="+"' + version + '";'); break;
  case 'unversioned': write(out, 'x.suffix=".json?v=dev";'); break;
  case 'plain': write(out, 'x.suffix=".json";'); break;
  case 'silent': break;
  case 'fail': console.error('ng: the build failed'); process.exit(3);
}
`;

function tree(): string {
  const root = fs.mkdtempSync(join(os.tmpdir(), 'vezha-build-wrapper-'));
  fs.mkdirSync(join(root, 'scripts'));
  for (const f of ['build.mjs', 'i18n-version.mjs']) fs.copyFileSync(join(proc.cwd(), 'scripts', f), join(root, 'scripts', f));
  fs.mkdirSync(join(root, 'public', 'assets', 'i18n'), { recursive: true });
  fs.writeFileSync(join(root, 'public', 'assets', 'i18n', 'en.json'), '{"a":"A"}\n');
  fs.writeFileSync(join(root, 'public', 'assets', 'i18n', 'uk.json'), '{"a":"B"}\n');
  fs.mkdirSync(join(root, 'node_modules', '@angular', 'cli', 'bin'), { recursive: true });
  fs.writeFileSync(join(root, 'node_modules', '@angular', 'cli', 'bin', 'ng.js'), FAKE_NG);
  return root;
}

function i18nDir(root: string): string {
  return join(root, 'public', 'assets', 'i18n');
}

function run(root: string, mode: string, extra: string[] = []) {
  const r = cp.spawnSync(proc.execPath, [join(root, 'scripts', 'build.mjs'), ...extra], {
    cwd: root,
    env: { ...proc.env, FAKE_NG_MODE: mode },
    encoding: 'utf8',
  });
  return { rc: r.status, out: (r.stdout ?? '') + (r.stderr ?? '') };
}

describe('the build wrapper scripts/build.mjs fails closed (VEZHA-208 E-UX3, Q1)', () => {
  it('hands on a bundle that carries the version of the translation files (rc 0)', () => {
    const root = tree();
    const { rc, out } = run(root, 'carries');
    expect(rc, out).toBe(0);
    expect(out).toContain('translation files version ' + i18nVersion(i18nDir(root)));
  });

  it('asks ng for the production build with the version as the I18N_VERSION constant, and passes extra arguments on', () => {
    const root = tree();
    run(root, 'carries', ['--verbose']);
    const args: string[] = JSON.parse(fs.readFileSync(join(root, 'ng-args.json'), 'utf8'));
    const version = i18nVersion(i18nDir(root));
    expect(args.slice(0, 5)).toEqual(['build', '--configuration', 'production', '--define', "I18N_VERSION='" + version + "'"]);
    expect(args).toContain('--verbose');
  });

  it('refuses a bundle that asks for an unversioned file name (rc 1, says why)', () => {
    const { rc, out } = run(tree(), 'plain');
    expect(rc).toBe(1);
    expect(out).toContain('refusing to hand it on');
  });

  it('refuses a bundle that was built without the constant (".json?v=dev")', () => {
    const { rc, out } = run(tree(), 'unversioned');
    expect(rc).toBe(1);
    expect(out).toContain('does not carry the translation version');
  });

  it('passes the exit code of a failing ng build on, not 0 and not a fixed 1', () => {
    const { rc, out } = run(tree(), 'fail');
    expect(rc).toBe(3);
    expect(out).toContain('ng: the build failed');
  });

  it('a different set of translation files is a different version in the bundle it asks for', () => {
    const a = tree();
    const b = tree();
    fs.writeFileSync(join(i18nDir(b), 'en.json'), '{"a":"A2"}\n');
    run(a, 'carries');
    run(b, 'carries');
    const bundle = (root: string) => fs.readFileSync(join(root, 'dist', 'vezha', 'browser', 'main-ABCDEFGH.js'), 'utf8');
    expect(bundle(a)).not.toBe(bundle(b));
  });

  // QA-EUX3-1 (low): the check looks at ONE fixed directory. A build that leaves no output there is not
  // refused (rc 0 with nothing checked), and neither is one that writes its bundle elsewhere while an old good
  // `dist/vezha/browser` is still standing.
  it('refuses a build that left no bundle where the wrapper looks (nothing was checked)', () => {
    const { rc } = run(tree(), 'silent');
    expect(rc).not.toBe(0);
  });

  it('refuses an unversioned bundle written to another --output-path, with a good old dist still standing', () => {
    const root = tree();
    expect(run(root, 'carries').rc).toBe(0); // the old, good dist
    // VEZHA-208 E-UX5: the allow rule keeps every output directory under dist/, so "elsewhere" is dist/elsewhere
    const { rc } = run(root, 'plain', ['--output-path', join(root, 'dist', 'elsewhere')]);
    expect(fs.readdirSync(join(root, 'dist', 'elsewhere', 'browser')).length).toBeGreaterThan(0);
    expect(rc).not.toBe(0);
  });

  // QA-EUX3-2 (low): the version is a hash of the BYTES, so a Windows checkout with core.autocrlf=true (CRLF
  // in `public/assets/i18n/*.json`; `.gitattributes` has no rule for them) builds a different version than the
  // Linux CI from the same commit. Nothing breaks (the url and the served bytes agree inside one build) but the
  // same commit no longer gives the same bundle.
  it('the version does not depend on the line endings of the checkout', () => {
    const lf = tree();
    const crlf = tree();
    for (const f of fs.readdirSync(i18nDir(crlf))) {
      const p = join(i18nDir(crlf), f);
      fs.writeFileSync(p, fs.readFileSync(p, 'utf8').replace(/\n/g, '\r\n'));
    }
    expect(i18nVersion(i18nDir(crlf))).toBe(i18nVersion(i18nDir(lf)));
  });
});
