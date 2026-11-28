import en from '../../../../public/assets/i18n/en.json';
import uk from '../../../../public/assets/i18n/uk.json';

/**
 * VEZHA-25 A6: the strings of the MCP screens. Fails when a key the MCP sources use is missing
 * from en.json or uk.json, when the two languages drift apart (a key in one only, or different
 * `{{params}}`), or when an MCP audit action has no label. The other 58 languages fall back to
 * English (`fallbackLang`), so they are not checked here.
 *
 * Planted failure: delete any `mcp.*` key from uk.json (or en.json): the first two cases go red.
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

/** The sources that carry MCP strings (relative to `src/app`). */
const SOURCES = [
  'core/api/mcp-api.service.ts',
  'core/utils/mcp-errors.ts',
  'core/utils/mcp-validation.ts',
  'features/servers/mcp-server-card.component.ts',
  'features/servers/mcp-server-card.component.html',
  'features/clusters/mcp-tokens-card.component.ts',
  'features/clusters/mcp-tokens-card.component.html',
  'features/clusters/cluster-detail.component.html',
  'features/audit/audit-list.component.ts',
  'features/audit/audit-list.component.html',
];

/** Keys built at run time: the prefix and the values the code appends (the enums of the contract). */
const DYNAMIC: Record<string, string[]> = {
  'mcp.mode.': ['off', 'read', 'full'],
  'mcp.tokens.status.': ['active', 'expired', 'revoked'],
  'mcp.probe.state.': ['ok', 'disabled', 'unsupported_platform', 'error', 'unreadable'],
  'audit.actions.': [
    'McpCall',
    'McpTokenCreate',
    'McpTokenRevoke',
    'McpRevokeAll',
    'McpServerModeSet',
    'McpRootsSet',
  ],
  'audit.mcp.status.': ['started', 'ok', 'denied', 'error', 'limited', 'unknown'],
  'audit.mcp.mode.': ['off', 'read', 'full'],
};

function lookup(tree: unknown, path: string): unknown {
  return path
    .split('.')
    .reduce<unknown>((node, part) => (node as Record<string, unknown> | undefined)?.[part], tree);
}

function leaves(tree: unknown, prefix: string, out: Map<string, string> = new Map()): Map<string, string> {
  const node = lookup(tree, prefix);
  const walk = (value: unknown, path: string): void => {
    if (typeof value === 'string') out.set(path, value);
    else if (value && typeof value === 'object') {
      for (const [k, v] of Object.entries(value)) walk(v, `${path}.${k}`);
    }
  };
  walk(node, prefix);
  return out;
}

function params(text: string): string[] {
  // the NAMES, once each: a plural text repeats a name in every form (`one|other`), and the two
  // languages hold a different number of forms
  return [...new Set([...text.matchAll(/\{\{\s*(\w+)\s*\}\}/g)].map((m) => m[1]))].sort();
}

/** The `mcp.*`, `audit.mcp*` and `clusters.mcp*` keys written out in a source text. */
function keysIn(text: string): string[] {
  const found = new Set<string>();
  for (const m of text.matchAll(/['"`]((?:mcp|audit\.mcp|audit\.actions|clusters\.mcp)[A-Za-z0-9_.]*)['"`]/g)) {
    // a prefix that the code completes at run time ends with a dot: checked through DYNAMIC
    if (!m[1].endsWith('.')) found.add(m[1]);
  }
  return [...found];
}

describe('MCP strings (VEZHA-25 A6)', () => {
  let sources: Record<string, string> = {};

  beforeAll(async () => {
    const fs = await loadFs();
    sources = Object.fromEntries(
      SOURCES.map((file) => [file, fs.readFileSync(`${cwd()}/src/app/${file}`, 'utf8')]),
    );
  });

  it('finds keys in the sources (the scanner is not looking at nothing)', () => {
    const all = SOURCES.flatMap((f) => keysIn(sources[f]));
    expect(all.length).toBeGreaterThan(80);
    expect(all).toContain('mcp.error.tokenCap');
    expect(all).toContain('mcp.secret.warning');
    expect(all).toContain('clusters.mcpMemberNote');
  });

  it('every key a source names exists in en.json AND uk.json', () => {
    const missing: string[] = [];
    for (const file of SOURCES) {
      for (const key of keysIn(sources[file])) {
        for (const [lang, tree] of [['en', en], ['uk', uk]] as const) {
          if (typeof lookup(tree, key) !== 'string') missing.push(`${lang}: ${key} (${file})`);
        }
      }
    }
    expect(missing).toEqual([]);
  });

  it('every key built at run time has its text in both languages', () => {
    const missing: string[] = [];
    for (const [prefix, values] of Object.entries(DYNAMIC)) {
      for (const value of values) {
        for (const [lang, tree] of [['en', en], ['uk', uk]] as const) {
          if (typeof lookup(tree, prefix + value) !== 'string') missing.push(`${lang}: ${prefix}${value}`);
        }
      }
    }
    expect(missing).toEqual([]);
  });

  it('the dynamic prefixes of the sources are all listed here (a new one must be added to DYNAMIC)', () => {
    const prefixes = new Set<string>();
    for (const file of SOURCES) {
      for (const m of sources[file].matchAll(/['"`]((?:mcp|audit)\.[A-Za-z0-9_.]*\.)(?:['"`]|\$\{)/g)) {
        prefixes.add(m[1]);
      }
    }
    for (const prefix of prefixes) {
      expect(Object.keys(DYNAMIC), `prefix ${prefix}`).toContain(prefix);
    }
  });

  it('en.json and uk.json hold the same keys under mcp, audit.mcp and audit.actions', () => {
    for (const root of ['mcp', 'audit.mcp', 'audit.actions']) {
      const e = [...leaves(en, root).keys()].sort();
      const u = [...leaves(uk, root).keys()].sort();
      expect(u, root).toEqual(e);
      expect(e.length).toBeGreaterThan(0);
    }
    for (const key of ['audit.mcpTokenActor', 'audit.mcpTokenActorUnnamed', 'clusters.mcpMemberNote']) {
      expect(typeof lookup(en, key), `en ${key}`).toBe('string');
      expect(typeof lookup(uk, key), `uk ${key}`).toBe('string');
    }
  });

  it('both languages use the same {{params}} in each text', () => {
    const bad: string[] = [];
    for (const root of ['mcp', 'audit.mcp', 'audit.actions']) {
      const e = leaves(en, root);
      const u = leaves(uk, root);
      for (const [key, text] of e) {
        if (params(text).join() !== params(u.get(key) ?? '').join()) bad.push(key);
      }
    }
    for (const key of ['audit.mcpTokenActor', 'clusters.mcpMemberNote']) {
      if (params(lookup(en, key) as string).join() !== params(lookup(uk, key) as string).join()) bad.push(key);
    }
    expect(bad).toEqual([]);
  });

  it('no MCP text is empty or holds markup (toasts and confirms bind strings as HTML)', () => {
    for (const [lang, tree] of [['en', en], ['uk', uk]] as const) {
      for (const root of ['mcp', 'audit.mcp', 'audit.actions']) {
        for (const [key, text] of leaves(tree, root)) {
          expect(text.trim().length, `${lang} ${key}`).toBeGreaterThan(0);
          expect(text, `${lang} ${key}`).not.toMatch(/[<>]/);
        }
      }
    }
  });

  it('the secret warning says it is shown once and that the token reads the granted files', () => {
    expect(en.mcp.secret.warning).toMatch(/Shown once/);
    expect(en.mcp.secret.warning).toMatch(/can read the granted files/);
  });
});
