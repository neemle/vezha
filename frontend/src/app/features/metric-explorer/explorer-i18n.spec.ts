import en from '../../../../public/assets/i18n/en.json';

/**
 * VEZHA-208 S13a (rule 903): every user-facing string of the metric explorer is externalized.
 * Fails when a key the sources name is missing from en.json (the fallback language of the other
 * languages, which carry no explorer text yet and so fall back to it), when a text keeps a
 * `{{param}}` the sources do not pass, or when en.json holds an `explorer.*` key nothing uses.
 *
 * Planted failure: delete any `explorer.*` key from en.json and the first case goes red; add an
 * unused one and the third does.
 */

interface NodeFs {
  readFileSync(path: string, encoding: 'utf8'): string;
}

function cwd(): string {
  return (globalThis as unknown as { process: { cwd(): string } }).process.cwd();
}

async function loadFs(): Promise<NodeFs> {
  return (await import(/* @vite-ignore */ ['node', 'fs'].join(':'))) as NodeFs;
}

/** The sources that carry explorer strings (relative to `src/app`). */
const SOURCES = [
  'features/metric-explorer/metric-explorer.component.html',
  'features/metric-explorer/metric-explorer.component.ts',
  'features/metric-explorer/metric-picker/metric-picker.component.html',
  'features/metric-explorer/series-table/series-table.component.html',
  'features/metric-explorer/explorer-state.ts',
];

/** The `{{names}}` each parameterized text holds, written out here and checked against en.json. */
const PARAMS: Record<string, string[]> = {
  'explorer.resolutionMinutes': ['count'],
  'explorer.loadedInfo': ['minutes', 'points'],
  'explorer.adjusted': ['max', 'minutes'],
  'explorer.chartLabel': ['count', 'keys'],
  'explorer.selectedCount': ['count', 'max'],
  'explorer.maxReached': ['max'],
  'explorer.hideSeries': ['key'],
  'explorer.showSeries': ['key'],
  'explorer.removeSeries': ['key'],
};

function lookup(path: string): unknown {
  return path
    .split('.')
    .reduce<unknown>((node, part) => (node as Record<string, unknown> | undefined)?.[part], en);
}

function explorerLeaves(): Map<string, string> {
  const out = new Map<string, string>();
  const walk = (value: unknown, path: string): void => {
    if (typeof value === 'string') out.set(path, value);
    else if (value && typeof value === 'object') {
      for (const [k, v] of Object.entries(value)) walk(v, `${path}.${k}`);
    }
  };
  walk(lookup('explorer'), 'explorer');
  return out;
}

function params(text: string): string[] {
  return [...new Set([...text.matchAll(/\{\{\s*(\w+)\s*\}\}/g)].map((m) => m[1]))].sort();
}

describe('metric explorer strings (rule 903)', () => {
  let sources: Record<string, string> = {};

  beforeAll(async () => {
    const fs = await loadFs();
    sources = Object.fromEntries(
      SOURCES.map((file) => [file, fs.readFileSync(`${cwd()}/src/app/${file}`, 'utf8')]),
    );
  });

  const keysUsed = (): string[] => {
    const found = new Set<string>();
    for (const text of Object.values(sources)) {
      for (const m of text.matchAll(/['"`](explorer\.[A-Za-z0-9_]+)['"`]/g)) found.add(m[1]);
    }
    return [...found];
  };

  it('finds the keys in the sources (the scanner is not looking at nothing)', () => {
    const used = keysUsed();
    expect(used.length).toBeGreaterThan(50);
    expect(used).toContain('explorer.title');
    expect(used).toContain('explorer.errorForbidden');
    expect(used).toContain('explorer.range90d');
  });

  it('has every key the sources name in en.json', () => {
    const missing = keysUsed().filter((key) => typeof lookup(key) !== 'string');
    expect(missing).toEqual([]);
  });

  it('has no explorer text in en.json that no source uses', () => {
    const used = new Set(keysUsed());
    const unused = [...explorerLeaves().keys()].filter((key) => !used.has(key));
    expect(unused).toEqual([]);
  });

  it('keeps a {{param}} only where the sources pass it: the names are the ones reviewed here', () => {
    const withParams = [...explorerLeaves()].filter(([, text]) => params(text).length > 0);
    expect(withParams.map(([key]) => key).sort()).toEqual(Object.keys(PARAMS).sort());
    for (const [key, text] of withParams) expect(params(text), key).toEqual(PARAMS[key]);
  });

  it('passes each parameter name where the text is used', () => {
    const html = Object.entries(sources)
      .filter(([file]) => file.endsWith('.html'))
      .map(([, text]) => text)
      .join('\n');
    for (const [key, names] of Object.entries(PARAMS)) {
      const short = key.replace('explorer.', '');
      const at = html.indexOf(`'${key}'`);
      expect(at, `${key} is used in a template`).toBeGreaterThanOrEqual(0);
      const window = html.slice(at, at + 400);
      for (const name of names) {
        expect(window, `${short}: ${name}`).toMatch(new RegExp(`\\b${name}\\b\\s*:`));
      }
    }
  });

  it('names the page in the server menu and in the breadcrumb', () => {
    expect(lookup('servers.explorer')).toBe('Metric Explorer');
    expect(lookup('breadcrumb.tool.explorer')).toBe('Metric Explorer');
  });

  it('has no empty text', () => {
    for (const [key, text] of explorerLeaves()) expect(text.trim().length, key).toBeGreaterThan(0);
  });
});
