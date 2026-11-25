/**
 * VEZHA-23 QA (independent): the claim "no `innerHTML`, `bypassSecurityTrust*`, `DomSanitizer`,
 * `document.write`, `eval` or `new Function` anywhere in the SPA outside the specs" had no test: a
 * pull request could add one and nothing would fail. This spec reads the sources and fails on any
 * of them (the whitelist is empty: add a file here only with a security review of the sink), and
 * pins the other storage claim: only the profile and two UI preferences are written to
 * localStorage (never a token).
 *
 * Planted failures: add `el.innerHTML = x` or `sanitizer.bypassSecurityTrustHtml(x)` to any
 * component; add `localStorage.setItem('vezha_access_token', t)` to any non-spec source.
 */

interface NodeFs {
  readdirSync(path: string, options: { withFileTypes: true }): { name: string; isDirectory(): boolean }[];
  readFileSync(path: string, encoding: 'utf8'): string;
}

function cwd(): string {
  return (globalThis as unknown as { process: { cwd(): string } }).process.cwd();
}

async function loadFs(): Promise<NodeFs> {
  // a computed specifier: the bundler leaves it alone and vitest's node runtime resolves it
  return (await import(/* @vite-ignore */ ['node', 'fs'].join(':'))) as NodeFs;
}

function sourcesUnder(fs: NodeFs, dir: string, out: string[] = []): string[] {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = `${dir}/${entry.name}`;
    if (entry.isDirectory()) sourcesUnder(fs, full, out);
    else if (/\.(ts|html)$/.test(entry.name) && !/\.spec\.ts$/.test(entry.name)) out.push(full);
  }
  return out;
}

/** Drops comments so that the explanations of escapeHtml (which name innerHTML) do not count. */
function code(text: string, file: string): string {
  let t = text;
  if (file.endsWith('.html')) return t.replace(/<!--[\s\S]*?-->/g, '');
  t = t.replace(/\/\*[\s\S]*?\*\//g, '');
  t = t.replace(/(^|\s)\/\/.*$/gm, '$1');
  return t;
}

const FORBIDDEN: [string, RegExp][] = [
  ['innerHTML', /innerHTML/],
  ['outerHTML', /outerHTML/],
  ['bypassSecurityTrust*', /bypassSecurityTrust/],
  ['DomSanitizer', /DomSanitizer/],
  ['document.write', /document\s*\.\s*write/],
  ['insertAdjacentHTML', /insertAdjacentHTML/],
  ['srcdoc', /srcdoc/],
  ['eval(', /(^|[^\w.])eval\s*\(/],
  ['new Function', /new\s+Function\s*\(/],
];

/** file (relative to src/app) -> sinks it may use. Empty on purpose. */
const WHITELIST: Record<string, string[]> = {};

describe('VEZHA-23 QA: the SPA has no raw HTML sink of its own', () => {
  it('finds no innerHTML, bypassSecurityTrust, DomSanitizer, document.write, eval or new Function in the sources', async () => {
    const fs = await loadFs();
    const root = `${cwd()}/src/app`;
    const files = sourcesUnder(fs, root);
    // the scan must have seen the app (a wrong cwd would make it pass on nothing)
    expect(files.length).toBeGreaterThan(100);
    expect(files.some((f) => f.endsWith('core/utils/escape-html.ts'))).toBe(true);

    const hits: string[] = [];
    for (const file of files) {
      const rel = file.slice(root.length + 1);
      const text = code(fs.readFileSync(file, 'utf8'), file);
      for (const [name, re] of FORBIDDEN) {
        if (re.test(text) && !(WHITELIST[rel] ?? []).includes(name)) hits.push(`${rel}: ${name}`);
      }
    }
    expect(hits).toEqual([]);
  });

  it('the stripper sees a real sink in code and ignores one in a comment (the scanner works)', () => {
    expect(FORBIDDEN.some(([, re]) => re.test(code('el.innerHTML = x;', 'a.ts')))).toBe(true);
    expect(FORBIDDEN.some(([, re]) => re.test(code('// el.innerHTML = x;\n/* bypassSecurityTrustHtml */', 'a.ts')))).toBe(false);
    expect(FORBIDDEN.some(([, re]) => re.test(code('<div [innerHTML]="x"></div>', 'a.html')))).toBe(true);
  });

  it('writes only the profile and two UI preferences to localStorage, never a token', async () => {
    const fs = await loadFs();
    const root = `${cwd()}/src/app`;
    const writes: string[] = [];
    for (const file of sourcesUnder(fs, root)) {
      const text = code(fs.readFileSync(file, 'utf8'), file);
      for (const m of text.matchAll(/localStorage\s*\.\s*setItem\(\s*([^,)]+)/g)) {
        writes.push(`${file.slice(root.length + 1)}: ${m[1].trim()}`);
      }
      for (const m of text.matchAll(/localStorage\s*\[/g)) writes.push(`${file}: indexed write ${m[0]}`);
    }
    expect(writes.sort()).toEqual(
      [
        'core/auth/auth.service.ts: PROFILE_KEY',
        'core/auth/auth.service.ts: PROFILE_KEY',
        'core/auth/auth.service.ts: PROFILE_KEY',
        'core/services/language.service.ts: STORAGE_KEY',
        'core/services/theme.service.ts: STORAGE_KEY',
      ].sort(),
    );
  });
});
