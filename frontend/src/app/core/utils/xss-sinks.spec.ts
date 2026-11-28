/**
 * VEZHA-23 QA (independent), widened in the fix batch (F5): the claim "no raw HTML sink, no
 * dynamic code and no token in browser storage anywhere in the SPA outside the specs" had no test:
 * a pull request could add one and nothing would fail. This spec reads ALL of `src/` (the
 * components, `main.ts`, `index.html`; only the specs and the two test-runner files are left out)
 * and fails on any of the sinks below (the whitelist is empty: add a file here only with a
 * security review of the sink), and pins the storage claim: the only writes to `localStorage` and
 * `sessionStorage` are the ones of the allow-list (matched by KEY NAME and the files that may
 * write it, not by how many times), and the SPA writes no cookie (the CSRF cookie is the
 * backend's).
 *
 * Planted failures, one per class: add `el.innerHTML = x`, `sanitizer.bypassSecurityTrustHtml(x)`,
 * `el.setHTMLUnsafe(x)`, `range.createContextualFragment(x)`, `new DOMParser()`,
 * `document.createElement('script')`, `Function('return 1')()`, `el['inner' + 'HTML'] = x` or
 * `el['outerHTML'] = x` to any component or to `main.ts`; add a `<script>` with a body to
 * `index.html`; add `sessionStorage.setItem('vezha_access_token', t)`, `localStorage.setItem(
 * PROFILE_KEY, ...)` to a file outside the allow-list, `document.cookie = 'a=b'`, or
 * `const s = localStorage;` to any non-spec source. Each is covered by a sample in the scanner
 * test below, which runs the same functions over the sample.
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

/** Loaded only by the test runner (angular.json `test` options, tsconfig.spec.json), never bundled. */
const TEST_RUNNER_FILES = ['test.polyfills.ts', 'test.providers.ts'];

function sourcesUnder(fs: NodeFs, dir: string, out: string[] = []): string[] {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = `${dir}/${entry.name}`;
    if (entry.isDirectory()) sourcesUnder(fs, full, out);
    else if (
      /\.(ts|html|js|mjs)$/.test(entry.name) &&
      !/\.spec\.ts$/.test(entry.name) &&
      !(dir.endsWith('/src') && TEST_RUNNER_FILES.includes(entry.name))
    ) {
      out.push(full);
    }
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
  // computed-property access: the plain token above misses a name that is built at run time
  ['computed innerHTML/outerHTML', /\[\s*['"`]\s*(inner|outer)HTML\s*['"`]\s*\]/],
  ['computed innerHTML/outerHTML (concatenated)', /['"`](inner|outer)['"`]\s*\+\s*['"`]HTML/],
  ['computed innerHTML/outerHTML (joined)', /['"`](inner|outer)['"`]\s*,\s*['"`]HTML['"`]\s*\]\s*\.\s*join/],
  ['bypassSecurityTrust*', /bypassSecurityTrust/],
  ['DomSanitizer', /DomSanitizer/],
  ['document.write', /document\s*\.\s*write/],
  ['insertAdjacentHTML', /insertAdjacentHTML/],
  ['srcdoc', /srcdoc/],
  ['setHTMLUnsafe', /setHTMLUnsafe/],
  ['parseHTMLUnsafe', /parseHTMLUnsafe/],
  ['createContextualFragment', /createContextualFragment/],
  ['DOMParser', /DOMParser/],
  ["createElement('script')", /createElement(NS)?\s*\([^)]*['"`]script['"`]/i],
  ['eval(', /(^|[^\w.])eval\s*\(/],
  ['new Function', /new\s+Function\s*\(/],
  // a call of the Function constructor: `Function('...')`, `(0, Function)('...')`
  ['Function( without new', /(?<![\w.$])(?<!new\s+)Function\s*(\(|\)\s*\()/],
  ['string handler of setTimeout/setInterval', /\bset(Timeout|Interval)\s*\(\s*['"`]/],
];

/** Sinks of an HTML file only: an inline script (the CSP is `script-src 'self'`). */
const FORBIDDEN_HTML: [string, RegExp][] = [['inline <script>', /<script(?![^>]*\bsrc\s*=)[^>]*>/i]];

function sinksIn(text: string, file: string): string[] {
  const stripped = code(text, file);
  const found = FORBIDDEN.filter(([, re]) => re.test(stripped)).map(([name]) => name);
  if (file.endsWith('.html')) {
    found.push(...FORBIDDEN_HTML.filter(([, re]) => re.test(stripped)).map(([name]) => name));
  }
  return found;
}

/** file (relative to src/) -> sinks it may use. Empty on purpose. */
const WHITELIST: Record<string, string[]> = {};

type Store = 'localStorage' | 'sessionStorage';

/**
 * What the SPA may write to browser storage: key identifier -> the files (relative to src/) that
 * may write it. A write of any other key, or of one of these from another file, fails. The PKCE
 * verifier, the OIDC state and the cached OIDC discovery document are per-tab session data (no
 * token); the profile and the two preferences are the only localStorage writes.
 */
const STORAGE_ALLOW: Record<Store, Record<string, string[]>> = {
  localStorage: {
    PROFILE_KEY: ['app/core/auth/auth.service.ts'],
    STORAGE_KEY: ['app/core/services/language.service.ts', 'app/core/services/theme.service.ts'],
  },
  sessionStorage: {
    PKCE_VERIFIER_KEY: ['app/core/auth/auth.service.ts'],
    OIDC_STATE_KEY: ['app/core/auth/auth.service.ts'],
    OIDC_CONFIG_KEY: ['app/core/auth/auth.service.ts'],
    LOGIN_ATTEMPTS_KEY: ['app/features/auth/login.component.ts'],
  },
};

interface StorageUse {
  kind: 'write' | 'indirect' | 'cookie';
  store: string;
  key: string;
}

/** Every storage write of a source text, and every use of the storage objects that is not a plain call. */
function storageUses(text: string, file: string): StorageUse[] {
  const t = code(text, file);
  const uses: StorageUse[] = [];
  for (const m of t.matchAll(/\b(localStorage|sessionStorage)\s*\.\s*setItem\(\s*([^,)]+)/g)) {
    uses.push({ kind: 'write', store: m[1], key: m[2].trim() });
  }
  // any other mention of the objects (an alias, `[...] = `, `.clear()`, `Object.assign(...)`) could hide a write
  for (const m of t.matchAll(/\b(localStorage|sessionStorage)\b(?!\s*\.\s*(getItem|setItem|removeItem)\s*\()/g)) {
    uses.push({ kind: 'indirect', store: m[1], key: m[0] });
  }
  // cookie writes: an assignment to `.cookie`, or the cookie store API
  for (const m of t.matchAll(/\.\s*cookie\s*(\+|\|\||\?\?)?=(?!=)/g)) {
    uses.push({ kind: 'cookie', store: 'document.cookie', key: m[0] });
  }
  for (const m of t.matchAll(/\bcookieStore\b/g)) uses.push({ kind: 'cookie', store: 'cookieStore', key: m[0] });
  return uses;
}

/** The uses of one file that the allow-list does not permit. */
function disallowed(uses: StorageUse[], rel: string): string[] {
  const bad: string[] = [];
  for (const u of uses) {
    if (u.kind === 'write') {
      const files = STORAGE_ALLOW[u.store as Store]?.[u.key];
      if (!files || !files.includes(rel)) bad.push(`${rel}: ${u.store}.setItem(${u.key})`);
    } else {
      bad.push(`${rel}: ${u.kind} use ${u.store} ${u.key}`);
    }
  }
  return bad;
}

// ---------------------------------------------------------------------------------------------
// Toast / modal sinks (VEZHA-23 N-F4, QA-2). ng-zorro renders the string of `message.*`,
// `notification.*` and `modal.*` through `[innerHTML]`. Backend error text (and anything else a
// server, an agent or another user controls) must reach them through `escapeHtml(...)` or
// `escapedApiError(...)`; `getApiErrorMessage` alone is raw.
// ---------------------------------------------------------------------------------------------

/** Receivers of the three ng-zorro services (`this.message`, `this.modal`, `notification`, ...). */
const TOAST_CALL =
  /\b\w*(?:[mM]essage|[nN]otification|[mM]odal)\w*\s*\.\s*(?:error|success|info|warning|warn|loading|create|blank|confirm)\s*\(/g;
const MODAL_CALL = /\b\w*[mM]odal\w*\s*\.\s*\w+\s*\(/;
const ESCAPERS = /\b(?:escapeHtml|escapedApiError)\s*\(/g;

/** Index of the `)` that closes the `(` at `open`, or -1 when the text is unbalanced. */
function matchParen(text: string, open: number): number {
  let depth = 0;
  for (let i = open; i < text.length; i++) {
    if (text[i] === '(') depth++;
    else if (text[i] === ')' && --depth === 0) return i;
  }
  return -1;
}

/** [start, end) of every argument list of an escaper call in `text`. */
function escaperRanges(text: string): [number, number][] {
  const ranges: [number, number][] = [];
  for (const m of text.matchAll(ESCAPERS)) {
    const open = m.index + m[0].length - 1;
    const close = matchParen(text, open);
    ranges.push([open, close === -1 ? text.length : close]);
  }
  return ranges;
}

/** Text a server, an agent or another user controls: raw, none of these may reach a toast. */
const SERVER_TEXT: [string, RegExp][] = [
  ['getApiErrorMessage(', /\bgetApiErrorMessage\s*\(/g],
  ['.statusText', /\.statusText\b/g],
  ['err.error / err.message', /\b(?:err|error|e|ex)\s*\??\.\s*(?:error|message)\b/g],
  ['result.error', /\b(?:result|res|response|body)\s*\??\.\s*error\b/g],
];

/** The server-text tokens of `text` that are not inside a call of an escaper. */
function unescaped(text: string, tokens: [string, RegExp][]): string[] {
  const ranges = escaperRanges(text);
  const out: string[] = [];
  for (const [name, re] of tokens) {
    for (const m of text.matchAll(re)) {
      if (!ranges.some(([a, b]) => m.index > a && m.index < b)) out.push(name);
    }
  }
  return out;
}

/** Problems of the toast / modal calls of one source text (comments are dropped first). */
function toastProblems(text: string, file: string): string[] {
  const t = code(text, file);
  const problems: string[] = [];
  for (const m of t.matchAll(TOAST_CALL)) {
    const open = m.index + m[0].length - 1;
    const close = matchParen(t, open);
    if (close === -1) {
      problems.push(`${m[0]} has an unbalanced argument list (the scanner cannot read it)`);
      continue;
    }
    const arg = t.slice(open + 1, close);
    if (MODAL_CALL.test(m[0])) {
      // a modal's argument is an object with callbacks (whose own toasts are scanned on their own):
      // the raw `getApiErrorMessage(` is looked for in the whole argument, and the FULL list of
      // server-text tokens in the values of its HTML-rendering string properties (nzTitle, nzContent,
      // nzOkText, nzCancelText), where `err.statusText` / `err.error` used to pass (QA M12)
      for (const name of unescaped(arg, SERVER_TEXT.slice(0, 1))) {
        problems.push(`${m[0].trim()} takes raw ${name}`);
      }
      for (const value of modalStringValues(arg)) {
        for (const name of unescaped(value, SERVER_TEXT.slice(1))) {
          problems.push(`${m[0].trim()} takes raw ${name} in a title or content`);
        }
      }
    } else {
      // a message / notification takes the full list
      for (const name of unescaped(arg, SERVER_TEXT)) {
        problems.push(`${m[0].trim()} takes raw ${name}`);
      }
    }
  }
  return problems;
}

/** Index of the end of the string literal that starts at `i` (its closing quote). */
function skipString(t: string, i: number): number {
  const quote = t[i];
  for (let j = i + 1; j < t.length; j++) {
    if (t[j] === '\\') j++;
    else if (t[j] === quote) return j;
  }
  return t.length;
}

/** Index of the closing backtick of the template literal that starts at `i` (`${ }` nested). */
function skipTemplate(t: string, i: number): number {
  for (let j = i + 1; j < t.length; j++) {
    if (t[j] === '\\') j++;
    else if (t[j] === '`') return j;
    else if (t[j] === '$' && t[j + 1] === '{') j = skipBraces(t, j + 1);
  }
  return t.length;
}

/** Index of the `}` that closes the `{` at `i`, reading strings and templates whole. */
function skipBraces(t: string, i: number): number {
  let depth = 0;
  for (let j = i; j < t.length; j++) {
    const c = t[j];
    if (c === "'" || c === '"') j = skipString(t, j);
    else if (c === '`') j = skipTemplate(t, j);
    else if (c === '{') depth++;
    else if (c === '}' && --depth === 0) return j;
  }
  return t.length;
}

/** The values (source text) of the nzTitle / nzContent / nzOkText / nzCancelText properties of a modal argument. */
function modalStringValues(arg: string): string[] {
  const out: string[] = [];
  for (const m of arg.matchAll(/\bnz(?:Title|Content|OkText|CancelText)\s*:/g)) {
    const start = m.index + m[0].length;
    let depth = 0;
    let end = arg.length;
    for (let j = start; j < arg.length; j++) {
      const c = arg[j];
      if (c === "'" || c === '"') j = skipString(arg, j);
      else if (c === '`') j = skipTemplate(arg, j);
      else if (c === '(' || c === '[' || c === '{') depth++;
      else if (c === ')' || c === ']' || c === '}') {
        if (depth === 0) {
          end = j;
          break;
        }
        depth--;
      } else if (c === ',' && depth === 0) {
        end = j;
        break;
      }
    }
    out.push(arg.slice(start, end));
  }
  return out;
}

/** Number of raw (not inside an escaper) calls of `getApiErrorMessage` in a source text. */
function rawApiErrorUses(text: string, file: string): number {
  return unescaped(code(text, file), SERVER_TEXT.slice(0, 1)).length;
}

/**
 * Files that may call `getApiErrorMessage` raw, with the exact number of calls: the definition, and
 * the places that feed `{{ }}` bindings or a text signal (Angular escapes those; escaping twice
 * would show `&lt;`). A new raw call anywhere, or one more in these files, fails the suite and has
 * to be reviewed: a toast or a modal takes `escapedApiError` instead.
 */
const RAW_API_ERROR_ALLOW: Record<string, number> = {
  'app/core/utils/type-guards.ts': 1, // the definition
  'app/features/clusters/cluster-detail.component.ts': 1, // errorMessage signal, shown by {{ }}
  'app/features/audit/audit-list.component.ts': 1, // errorMessage signal, shown by {{ }}
  'app/features/containers/container-list.component.ts': 1, // logsContent signal, shown by {{ }}
  'app/features/integrity/integrity.component.ts': 1, // humanError, escaped again at messageError
  'app/features/web-stats/web-stats.component.ts': 1, // hint, escaped by escapeHtml(hint) at the toast
  // VEZHA-25 A6 (reviewed): `mcpErrorPlain` returns the backend text of an UNMAPPED MCP error for a `{{ }}`
  // binding; its three callers' toasts pass it through escapeHtml(...) (the only toast shape
  // xss-sinks-qa.spec.ts accepts for it), and a mapped code never reaches the backend text at all
  'app/core/utils/mcp-errors.ts': 1,
};

/**
 * The source tree, read ONCE per file (QA-fix batch 2): the three whole-tree scans below used to read
 * and walk all of `src/` (about 300 files) each, and timed out at the default 5 s under CPU load (3 of
 * 5 loaded runs on the branch, 0 of 3 on the base, which had two scans). They now share one listing
 * and one read; the scan tests also carry an explicit, generous timeout. No assertion was loosened.
 */
interface SourceTree {
  src: string;
  files: string[];
  read(file: string): string;
}
let tree: SourceTree;
/** Reading the tree can take tens of seconds on a loaded host; the scans themselves are CPU-bound too. */
const SCAN_TIMEOUT_MS = 60_000;

describe('VEZHA-23 QA: the SPA has no raw HTML sink of its own', () => {
  beforeAll(async () => {
    const fs = await loadFs();
    const src = `${cwd()}/src`;
    const files = sourcesUnder(fs, src);
    const texts = new Map<string, string>();
    for (const file of files) texts.set(file, fs.readFileSync(file, 'utf8'));
    tree = { src, files, read: (file: string) => texts.get(file) ?? '' };
  }, SCAN_TIMEOUT_MS);

  it('finds no HTML sink, dynamic code or inline script in any source under src/', () => {
    const { src, files } = tree;
    // the scan must have seen the whole tree (a wrong cwd would make it pass on nothing)
    expect(files.length).toBeGreaterThan(100);
    expect(files.some((f) => f.endsWith('app/core/utils/escape-html.ts'))).toBe(true);
    expect(files.some((f) => f.endsWith('/src/main.ts'))).toBe(true);
    expect(files.some((f) => f.endsWith('/src/index.html'))).toBe(true);
    expect(files.some((f) => f.endsWith('/src/styles.scss'))).toBe(false);

    const hits: string[] = [];
    for (const file of files) {
      const rel = file.slice(src.length + 1);
      for (const name of sinksIn(tree.read(file), file)) {
        if (!(WHITELIST[rel] ?? []).includes(name)) hits.push(`${rel}: ${name}`);
      }
    }
    expect(hits).toEqual([]);
  }, SCAN_TIMEOUT_MS);

  it('the scanner sees a real sink of every class in code and ignores one in a comment', () => {
    const planted: [string, string, string][] = [
      ['innerHTML', 'el.innerHTML = x;', 'a.ts'],
      ['innerHTML', '<div [innerHTML]="x"></div>', 'a.html'],
      ['outerHTML', 'el.outerHTML = x;', 'a.ts'],
      ['computed innerHTML/outerHTML', "el['outerHTML'] = x;", 'a.ts'],
      ['computed innerHTML/outerHTML', 'el[ "innerHTML" ] = x;', 'a.ts'],
      ['computed innerHTML/outerHTML (concatenated)', "el['inner' + 'HTML'] = x;", 'a.ts'],
      ['computed innerHTML/outerHTML (joined)', "el[['outer', 'HTML'].join('')] = x;", 'a.ts'],
      ['bypassSecurityTrust*', 'this.s.bypassSecurityTrustHtml(x);', 'a.ts'],
      ['DomSanitizer', 'constructor(s: DomSanitizer) {}', 'a.ts'],
      ['document.write', 'document.write(x);', 'a.ts'],
      ['insertAdjacentHTML', "el.insertAdjacentHTML('beforeend', x);", 'a.ts'],
      ['srcdoc', 'f.srcdoc = x;', 'a.ts'],
      ['setHTMLUnsafe', 'el.setHTMLUnsafe(x);', 'a.ts'],
      ['parseHTMLUnsafe', 'Document.parseHTMLUnsafe(x);', 'a.ts'],
      ['createContextualFragment', 'range.createContextualFragment(x);', 'a.ts'],
      ['DOMParser', "new DOMParser().parseFromString(x, 'text/html');", 'a.ts'],
      ["createElement('script')", "document.createElement('script');", 'a.ts'],
      ["createElement('script')", 'renderer.createElement("SCRIPT");', 'a.ts'],
      ['eval(', 'eval(x);', 'a.ts'],
      ['new Function', "new Function('return 1')();", 'a.ts'],
      ['Function( without new', "Function('return 1')();", 'a.ts'],
      ['Function( without new', "(0, Function)('return 1')();", 'a.ts'],
      ['string handler of setTimeout/setInterval', "setTimeout('alert(1)', 10);", 'a.ts'],
      ['inline <script>', '<script>window.x = 1;</script>', 'a.html'],
    ];
    for (const [name, sample, file] of planted) {
      expect(sinksIn(sample, file), `${name}: ${sample}`).toContain(name);
    }
    const harmless = [
      ['// el.innerHTML = x;\n/* bypassSecurityTrustHtml, new DOMParser() */', 'a.ts'],
      ['const f = (cb: Function) => cb; setTimeout(() => 1, 10); const x = obj.Function(1);', 'a.ts'],
      ['<script src="theme-init.js"></script><!-- <script>x</script> -->', 'a.html'],
    ];
    for (const [sample, file] of harmless) {
      expect(sinksIn(sample, file), sample).toEqual([]);
    }
  });

  it('writes to localStorage and sessionStorage only the keys of the allow-list, from the files that may, and no cookie', () => {
    const { src, files } = tree;
    expect(files.length).toBeGreaterThan(100);
    const bad: string[] = [];
    const seen = new Set<string>();
    for (const file of files) {
      const rel = file.slice(src.length + 1);
      const uses = storageUses(tree.read(file), file);
      for (const u of uses) if (u.kind === 'write') seen.add(`${u.store}.${u.key}`);
      bad.push(...disallowed(uses, rel));
    }
    expect(bad).toEqual([]);
    // the scan saw the writes it is about (it did not pass on nothing)
    expect(seen.has('localStorage.PROFILE_KEY')).toBe(true);
    expect(seen.has('sessionStorage.PKCE_VERIFIER_KEY')).toBe(true);
  }, SCAN_TIMEOUT_MS);

  it('the storage scanner flags a write of an unknown key, a write from another file, a cookie and an alias', () => {
    const flagged = (sample: string, rel: string) => disallowed(storageUses(sample, rel), rel);
    const auth = 'app/core/auth/auth.service.ts';
    // allowed: any number of writes of an allow-listed key from its files
    expect(flagged('localStorage.setItem(PROFILE_KEY, a); localStorage.setItem(PROFILE_KEY, b);', auth)).toEqual([]);
    expect(flagged('sessionStorage.setItem(OIDC_STATE_KEY, s); localStorage.getItem(PROFILE_KEY);', auth)).toEqual([]);
    expect(flagged('window.localStorage.setItem(STORAGE_KEY, c);', 'app/core/services/theme.service.ts')).toEqual([]);
    // not allowed
    expect(flagged("sessionStorage.setItem('vezha_access_token', t);", auth)).toHaveLength(1);
    expect(flagged('sessionStorage.setItem(TOKEN_KEY, t);', auth)).toHaveLength(1);
    expect(flagged('localStorage.setItem(PROFILE_KEY, p);', 'app/features/x/x.component.ts')).toHaveLength(1);
    expect(flagged('sessionStorage.setItem(PROFILE_KEY, p);', auth)).toHaveLength(1); // the key is allowed for the other store only
    expect(flagged("document.cookie = 'a=b';", auth).length).toBeGreaterThan(0);
    expect(flagged("document.cookie += ';x=y';", auth).length).toBeGreaterThan(0);
    expect(flagged("cookieStore.set('a', 'b');", auth).length).toBeGreaterThan(0);
    expect(flagged("localStorage['k'] = v;", auth).length).toBeGreaterThan(0);
    expect(flagged('const s = sessionStorage; s.setItem(k, v);', auth).length).toBeGreaterThan(0);
    expect(flagged('localStorage.clear();', auth).length).toBeGreaterThan(0);
    // reading the cookie is not a write
    expect(flagged("const c = document.cookie.split(';'); if (document.cookie === '') {}", auth)).toEqual([]);
    // a comment is not code
    expect(flagged("// sessionStorage.setItem('t', x)\n/* document.cookie = 'a' */", auth)).toEqual([]);
  });

  // Planted failures: change any `escapedApiError(` of a component to `getApiErrorMessage(` (a raw
  // message.error(getApiErrorMessage(...))), or add `this.message.error(err.error?.error)`, or a
  // new `getApiErrorMessage(` call to any component outside RAW_API_ERROR_ALLOW.
  it('no toast or modal of any source takes raw backend text, and no new raw getApiErrorMessage call exists', () => {
    const { src, files } = tree;
    expect(files.length).toBeGreaterThan(100);

    const problems: string[] = [];
    const raw: Record<string, number> = {};
    let toastCalls = 0;
    let routed = 0;
    for (const file of files.filter((f) => f.endsWith('.ts'))) {
      const rel = file.slice(src.length + 1);
      const text = tree.read(file);
      problems.push(...toastProblems(text, file).map((p) => `${rel}: ${p}`));
      toastCalls += [...code(text, file).matchAll(TOAST_CALL)].length;
      routed += [...code(text, file).matchAll(/\bescapedApiError\s*\(/g)].length;
      const n = rawApiErrorUses(text, file);
      if (n > 0) raw[rel] = n;
    }
    expect(problems).toEqual([]);
    expect(raw).toEqual(RAW_API_ERROR_ALLOW);
    // the scan saw the sites it is about (it did not pass on nothing)
    expect(toastCalls).toBeGreaterThan(100);
    expect(routed).toBeGreaterThanOrEqual(25);
  }, SCAN_TIMEOUT_MS);

  it('the toast scanner flags raw backend text in a message, a notification and a modal, and accepts the escaped forms', () => {
    const bad = [
      "this.message.error(getApiErrorMessage(err.error, 'Failed'));",
      "this.message.error(\n  getApiErrorMessage(\n    err.error,\n    'Failed',\n  ),\n);",
      "this.message.warning(`Failed: ${getApiErrorMessage(err.error, '')}`);",
      "this.message.error(this.limit(err) ?? getApiErrorMessage(err.error, 'x'));",
      "this.notification.error('Title', getApiErrorMessage(err.error, 'x'));",
      "this.modal.confirm({ nzContent: `Sure? ${getApiErrorMessage(err.error, '')}`, nzOnOk: () => 1 });",
      'this.message.error(`Failed: ${err.statusText}`);',
      'this.message.error(err.error?.error ?? "x");',
      'this.message.error(error.message);',
      "this.message.error(result.error || 'x');",
      "this.messageService.error(getApiErrorMessage(e.error, 'x'));",
      "this.message.error(escapeHtml('a') + getApiErrorMessage(err.error, 'x'));", // escaped part does not cover the raw one
      // modal string properties take the full list too (QA M12: the statusText bypass)
      'this.modal.error({ nzContent: `Failed: ${err.statusText}` });',
      "this.modal.error({ nzTitle: 'Failed', nzContent: 'Server said: ' + err.error.error });",
      "this.modal.confirm({ nzOkText: err.message, nzOnOk: () => 1 });",
      'this.modal.warning({ nzTitle: `${a}, ${err.statusText}`, nzContent: x });', // a comma inside the template does not end the value
      "this.modal.confirm({ nzContent: `Sure, ${name}? ${result.error}`, nzOnOk: () => 1 });",
      "this.modalService.error({ nzContent: body.error });",
    ];
    for (const sample of bad) {
      expect(toastProblems(sample, 'a.ts'), sample).not.toEqual([]);
    }
    const good = [
      "this.message.error(escapedApiError(err.error, 'Failed'));",
      'this.message.error(escapedApiError(err.error, `Failed: ${err.statusText}`));',
      "this.message.error(escapeHtml(getApiErrorMessage(err.error, 'Failed')));",
      "this.message.error(escapeHtml(result.error || 'Prune failed'));",
      "this.message.error(this.limit(err) ?? escapedApiError(err.error, 'x'));",
      "this.message.error('Failed to delete');",
      "this.message.success(this.translate.instant('k'));",
      'this.message.error(escapeHtml(hint), { nzDuration: 8000 });',
      "this.errorMessage.set(getApiErrorMessage(err.error, 'x'));", // not a toast: counted by the allow-list instead
      "// this.message.error(getApiErrorMessage(err.error, 'x'));",
      "this.modal.confirm({ nzContent: `<b>${escapeHtml(name)}</b>`, nzOnOk: () => this.message.error(escapedApiError(e.error, 'x')) });",
      // modal: escaped dynamic parts, and server text in a callback (a toast of its own, scanned on its own)
      "this.modal.error({ nzContent: `Failed: ${escapedApiError(err.error, err.statusText)}` });",
      "this.modal.confirm({ nzContent: `Delete <b>${escapeHtml(row.email)}</b>, sure?`, nzOnOk: () => this.svc.del().subscribe({ error: (err) => this.log.set(err.error) }) });",
      "this.modal.error({ nzTitle: this.translate.instant('k'), nzContent: 'Fixed text, with a comma' });",
    ];
    for (const sample of good) {
      expect(toastProblems(sample, 'a.ts'), sample).toEqual([]);
    }
    // an argument list the scanner cannot balance is reported, never skipped
    expect(toastProblems("this.message.error('open'", 'a.ts')).not.toEqual([]);
  });

  it('the raw-call counter sees a raw getApiErrorMessage anywhere and not an escaped one or a comment', () => {
    expect(rawApiErrorUses("this.errorMessage.set(getApiErrorMessage(err.error, 'x'));", 'a.ts')).toBe(1);
    expect(rawApiErrorUses("a = getApiErrorMessage(b, 'x'); c = getApiErrorMessage(d, 'y');", 'a.ts')).toBe(2);
    expect(rawApiErrorUses("x(escapeHtml(getApiErrorMessage(b, 'x')));", 'a.ts')).toBe(0);
    expect(rawApiErrorUses("import { getApiErrorMessage } from './t'; // getApiErrorMessage(a)", 'a.ts')).toBe(0);
  });
});
