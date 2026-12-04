/**
 * Test-isolation guard: a spec that mocks a module the application binds ONCE must mock it with
 * the shared helper, and every spec that evaluates the same application file must agree.
 *
 * The Angular unit-test builder runs vitest with `isolate: false` (`@angular/build`,
 * `runners/vitest/plugins.js`): every spec file of one worker shares one module registry and one
 * jsdom. A production module that imports `chart.js` or `@xterm/xterm` is evaluated once per
 * worker, by the first spec that imports it, and keeps whatever that spec's `vi.mock` (or the
 * real package) gave it for the rest of the worker. A spec that mocked the package with its own
 * fake class and its own recorder, or a spec that left the package real, then fails or passes
 * depending on which spec of its worker came first: on the hosted runner (4 vCPUs) and not on a
 * small machine (CI run 46768328599: metric explorer; VEZHA-242 terminal specs: 16 of 16 red in a
 * one-worker run in path order). The two fixes are one shared helper per package, and this guard:
 *
 *   1. A `vi.mock` / `vi.doMock` of a shared module must be built from that module's helper
 *      (the factory imports `fake-chart.testing` / `fake-xterm.testing`), never from a class or a
 *      recorder of the spec's own.
 *   2. For every application file that imports a shared module for real (not `import type`),
 *      the specs that evaluate it (their static import closure reaches it) are either all mocking
 *      that module or none: one spec that leaves the package real while another mocks it is the
 *      terminal defect (`terminal.component.spec.ts` used the real xterm, so it bound the real
 *      Terminal into the component before the reconnect spec's fake could).
 *
 * To make a new package mockable: add a `testing/fake-<x>.testing.ts` with ONE fake and ONE
 * recorder (no vitest global in it: the application type-check includes it), add a row to
 * `SHARED_MODULES`, and mock it from the helper in every spec that evaluates a file importing it.
 *
 * Planted failures (each a test below): a spec with its own `vi.mock('chart.js', () => ...)`; a
 * `vi.hoisted` FakeTerminal; one spec of a pair mocking xterm and the other leaving it real; a
 * lazy `import()` is not counted (the route spec mocks the packages itself, rule 1).
 */

interface Dirent {
  name: string;
  isDirectory(): boolean;
}
interface NodeFs {
  readFileSync(path: string, encoding: 'utf8'): string;
  readdirSync(path: string, options: { withFileTypes: true }): Dirent[];
}

/** The packages the application binds once, each with the helper every spec must mock them from. */
const SHARED_MODULES: ReadonlyArray<{ module: string; helper: string }> = [
  { module: 'chart.js', helper: 'fake-chart.testing' },
  { module: '@xterm/xterm', helper: 'fake-xterm.testing' },
  { module: '@xterm/addon-fit', helper: 'fake-xterm.testing' },
];

type Files = ReadonlyMap<string, string>;

/** This file holds planted `vi.mock` texts as data; it is not scanned as a spec of the tree. */
const SELF = 'core/testing/shared-module-mocks.spec.ts';
const isSpec = (f: string): boolean => f.endsWith('.spec.ts') && f !== SELF;
const isTestingHelper = (f: string): boolean => f.includes('/testing/') || f.endsWith('.testing.ts');
const isProduction = (f: string): boolean => !f.endsWith('.spec.ts') && !isTestingHelper(f);
const escapeRe = (s: string): string => s.replace(/[.*+?^${}()|[\]\\/@-]/g, '\\$&');

/** The `vi.mock('<module>', ...)` / `vi.doMock` statements of a source, each up to its first `;`. */
function mockStatements(src: string, module: string): string[] {
  const re = new RegExp(`vi\\.(?:do)?[mM]ock\\(\\s*['"]${escapeRe(module)}['"][^;]*;?`, 'g');
  return [...src.matchAll(re)].map((m) => m[0]);
}

/** The shared modules a spec mocks without building the factory from the module's helper. */
function mocksWithoutHelper(src: string): string[] {
  return SHARED_MODULES.filter(({ module, helper }) =>
    mockStatements(src, module).some((stmt) => !stmt.includes(helper)),
  ).map(({ module }) => module);
}

/** True when the source imports the module for real (`import type` binds nothing). */
function importsForReal(src: string, module: string): boolean {
  const re = new RegExp(`(?:^|\\n)\\s*import\\s+(?!type\\b)[^;'"]*?from\\s*['"]${escapeRe(module)}['"]`);
  return re.test(src);
}

/** The relative modules a file imports statically (a lazy `import()` is evaluated on demand). */
function relativeImports(src: string): string[] {
  const re =
    /(?:^|\n)\s*(?:import|export)\s+(?!type\b)[^;'"]*?from\s*['"](\.[^'"]*)['"]|(?:^|\n)\s*import\s*['"](\.[^'"]*)['"]/g;
  return [...src.matchAll(re)].map((m) => m[1] ?? m[2]);
}

function resolve(from: string, spec: string, files: Files): string | undefined {
  const parts = from.split('/').slice(0, -1);
  for (const seg of spec.split('/')) {
    if (seg === '..') parts.pop();
    else if (seg !== '.' && seg !== '') parts.push(seg);
  }
  const base = parts.join('/');
  return [`${base}.ts`, `${base}/index.ts`, base].find((c) => files.has(c));
}

function closure(entry: string, files: Files, seen = new Set<string>()): Set<string> {
  if (seen.has(entry)) return seen;
  seen.add(entry);
  for (const rel of relativeImports(files.get(entry) ?? '')) {
    const next = resolve(entry, rel, files);
    if (next) closure(next, files, seen);
  }
  return seen;
}

/** Rule 2: files a shared module is bound into, that some specs evaluate mocked and others real. */
function mixedBindings(files: Files): string[] {
  const specs = [...files.keys()].filter(isSpec);
  const closures = new Map(specs.map((s) => [s, closure(s, files)]));
  const out: string[] = [];
  for (const { module } of SHARED_MODULES) {
    const importers = [...files.keys()].filter(
      (f) => isProduction(f) && importsForReal(files.get(f) ?? '', module),
    );
    for (const imp of importers) {
      const using = specs.filter((s) => closures.get(s)!.has(imp));
      const mocking = using.filter((s) => mockStatements(files.get(s) ?? '', module).length > 0);
      if (mocking.length > 0 && mocking.length < using.length) {
        const real = using.filter((s) => !mocking.includes(s));
        out.push(`${imp} imports ${module}: mocked by [${mocking.join(', ')}] but real in [${real.join(', ')}]`);
      }
    }
  }
  return out;
}

async function loadTree(): Promise<Map<string, string>> {
  const fs = (await import(/* @vite-ignore */ ['node', 'fs'].join(':'))) as NodeFs;
  const cwd = (globalThis as unknown as { process: { cwd(): string } }).process.cwd();
  const root = `${cwd}/src/app`;
  const files = new Map<string, string>();
  const walk = (dir: string, rel: string): void => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const relPath = rel ? `${rel}/${e.name}` : e.name;
      if (e.isDirectory()) walk(`${dir}/${e.name}`, relPath);
      else if (e.name.endsWith('.ts')) files.set(relPath, fs.readFileSync(`${dir}/${e.name}`, 'utf8'));
    }
  };
  walk(root, '');
  return files;
}

describe('shared module mocks (isolate:false guard)', () => {
  describe('on the real tree', () => {
    let files: Map<string, string>;
    // The tree is read with synchronous file reads (295 files, 2.5 MB): 25 ms on a local disk, 8 to 12 s through a bind mount
    // of a Windows checkout into a container under load (measured in the S7c-5 QA), which is longer than the default hook
    // timeout of 10 s and turned a slow disk into a red guard once. The guard is not time-sensitive: it gets its own bound.
    beforeAll(async () => {
      files = await loadTree();
    }, 120_000);

    it('every spec that mocks a shared module builds the mock from the shared helper', () => {
      const offenders = [...files]
        .filter(([f]) => isSpec(f))
        .map(([f, src]) => ({ f, modules: mocksWithoutHelper(src) }))
        .filter((o) => o.modules.length > 0)
        .map((o) => `${o.f} mocks ${o.modules.join(', ')} without its helper`);
      expect(offenders).toEqual([]);
    });

    it('no application file that binds a shared module is mocked by one spec and real in another', () => {
      expect(mixedBindings(files)).toEqual([]);
    });

    it('still sees the files and specs it is meant to guard (the scan is not vacuous)', () => {
      const importers = (m: string) =>
        [...files.keys()].filter((f) => isProduction(f) && importsForReal(files.get(f)!, m));
      expect(importers('chart.js')).toContain('features/metric-explorer/explorer-chart/explorer-chart.component.ts');
      expect(importers('@xterm/xterm')).toEqual(
        expect.arrayContaining([
          'features/terminal/terminal.component.ts',
          'features/containers/container-exec.component.ts',
        ]),
      );
      const mockers = (m: string) =>
        [...files.keys()].filter((f) => isSpec(f) && mockStatements(files.get(f)!, m).length > 0);
      expect(mockers('@xterm/xterm')).toEqual(
        expect.arrayContaining([
          'features/terminal/terminal.component.spec.ts',
          'features/terminal/terminal.reconnect.spec.ts',
          'features/containers/container-exec.reconnect.spec.ts',
        ]),
      );
      expect(mockers('chart.js').length).toBeGreaterThanOrEqual(4);
    });
  });

  describe('planted cases', () => {
    const own = "vi.mock('chart.js', () => ({ Chart: class { static register(): void {} } }));";
    const helper = "vi.mock('chart.js', async () => (await import('./testing/fake-chart.testing')).fakeChartModule);";
    const xtermOwn = "const fake = vi.hoisted(() => ({}));\nvi.mock('@xterm/xterm', () => ({ Terminal: fake.FakeTerminal }));";
    const xtermHelper =
      "vi.mock('@xterm/xterm', async () => (await import('../../core/testing/fake-xterm.testing')).fakeXtermModule);";

    it('flags a mock with its own class, accepts one built from the helper', () => {
      expect(mocksWithoutHelper(own)).toEqual(['chart.js']);
      expect(mocksWithoutHelper(helper)).toEqual([]);
      expect(mocksWithoutHelper(xtermOwn)).toEqual(['@xterm/xterm']);
      expect(mocksWithoutHelper(xtermHelper)).toEqual([]);
      expect(mocksWithoutHelper(helper.replace('vi.mock', 'vi.doMock'))).toEqual([]);
      expect(mocksWithoutHelper(own.replace('vi.mock', 'vi.doMock'))).toEqual(['chart.js']);
    });

    it('does not mistake another module, a type-only import or a comment-free spec for a mock or a binding', () => {
      expect(mocksWithoutHelper("vi.mock('rxjs', () => ({}));")).toEqual([]);
      expect(importsForReal("import type { ChartConfiguration } from 'chart.js';", 'chart.js')).toBe(false);
      expect(importsForReal("import { Chart } from 'chart.js';", 'chart.js')).toBe(true);
      expect(importsForReal("import {\n  Chart,\n  Filler,\n} from 'chart.js';", 'chart.js')).toBe(true);
      expect(importsForReal("import { Chart } from 'chart.js/auto';", 'chart.js')).toBe(false);
    });

    const tree = (specA: string, specB: string): Files =>
      new Map([
        ['features/t/t.component.ts', "import { Terminal } from '@xterm/xterm';\nexport class T {}"],
        ['features/t/t.component.spec.ts', `import { T } from './t.component';\n${specA}`],
        ['features/t/t.reconnect.spec.ts', `import { T } from './t.component';\n${specB}`],
      ]);

    it('flags one spec that leaves a shared module real while another mocks it', () => {
      const found = mixedBindings(tree('// real xterm', xtermHelper));
      expect(found).toHaveLength(1);
      expect(found[0]).toContain('features/t/t.component.ts imports @xterm/xterm');
      expect(found[0]).toContain('mocked by [features/t/t.reconnect.spec.ts]');
      expect(found[0]).toContain('real in [features/t/t.component.spec.ts]');
    });

    it('accepts all specs mocking, or none', () => {
      expect(mixedBindings(tree(xtermHelper, xtermHelper))).toEqual([]);
      expect(mixedBindings(tree('// real', '// real'))).toEqual([]);
    });

    it('follows a barrel and an indirect import, and ignores a type-only one', () => {
      const files: Files = new Map([
        ['a/leaf.ts', "import { Terminal } from '@xterm/xterm';"],
        ['a/index.ts', "export { Terminal } from './leaf';"],
        ['b/user.ts', "import { Terminal } from '../a';"],
        ['b/user.spec.ts', `import './user';\n${xtermHelper}`],
        ['b/other.spec.ts', "import './user';"],
        ['b/typed.spec.ts', "import type { Terminal } from '../a';"],
      ]);
      const found = mixedBindings(files);
      expect(found).toHaveLength(1);
      expect(found[0]).toContain('a/leaf.ts imports @xterm/xterm');
      expect(found[0]).toContain('real in [b/other.spec.ts]');
      expect(found[0]).not.toContain('typed.spec.ts');
    });
  });
});
