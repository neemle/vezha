/**
 * VEZHA-23 frontend fix batch, independent QA: gaps of the toast guard in `xss-sinks.spec.ts`.
 *
 * That guard looks for raw backend text INSIDE the argument list of a `message.*` / `notification.*`
 * / `modal.*` call and counts the calls `getApiErrorMessage(`. Mutation runs showed what it does not
 * see, so this spec closes the three holes (the guard itself is untouched):
 *
 *  1. an alias: `const f = getApiErrorMessage;` or `import { getApiErrorMessage as f }` and then
 *     `message.error(f(err.error, ''))`: no `getApiErrorMessage(` token at the call site;
 *  2. a hop through a variable: `const t = err.error?.error; this.message.error(t)`: the argument
 *     holds no server-text token;
 *  3. an alias of the service: `const s = this.svc; s.error(...)`, or a field not named like the
 *     service: the receiver is not matched by the toast regex at all.
 *
 * Answers: (1) every mention of the name is an import of it, its definition or a call; (2) the
 * argument list of each toast is a literal, a translation key, an escaper call, or one of a reviewed
 * allow-list of shapes (a new shape fails and must be reviewed); (3) the three ng-zorro services are
 * injected only into a member whose name carries `message`, `notification` or `modal`, and are never
 * copied to another name.
 *
 * Planted failures (all red): see TESTING.md, "VEZHA-23 fix batch (frontend) QA (independent)".
 */

// a module (not a global script): the helpers below share names with those of xss-sinks.spec.ts
export {};

interface NodeFs {
  readdirSync(path: string, options: { withFileTypes: true }): { name: string; isDirectory(): boolean }[];
  readFileSync(path: string, encoding: 'utf8'): string;
}

function cwd(): string {
  return (globalThis as unknown as { process: { cwd(): string } }).process.cwd();
}

async function loadFs(): Promise<NodeFs> {
  return (await import(/* @vite-ignore */ ['node', 'fs'].join(':'))) as NodeFs;
}

function sourcesUnder(fs: NodeFs, dir: string, out: string[] = []): string[] {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = `${dir}/${entry.name}`;
    if (entry.isDirectory()) sourcesUnder(fs, full, out);
    else if (/\.ts$/.test(entry.name) && !/\.spec\.ts$/.test(entry.name)) out.push(full);
  }
  return out;
}

function code(text: string): string {
  return text.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|\s)\/\/.*$/gm, '$1');
}

// --- (1) every mention of getApiErrorMessage is an import, the definition or a call ----------------

/** Mentions of `getApiErrorMessage` that are neither `import { getApiErrorMessage }` (plain, no `as`), nor the definition, nor a call. */
function aliasMentions(text: string): string[] {
  const t = code(text);
  const out: string[] = [];
  for (const m of t.matchAll(/\bgetApiErrorMessage\b/g)) {
    const before = t.slice(Math.max(0, m.index - 40), m.index);
    const after = t.slice(m.index + m[0].length, m.index + m[0].length + 40);
    const call = /^\s*\(/.test(after);
    const definition = /export\s+function\s+$/.test(before);
    // inside an import clause: `import { a, getApiErrorMessage } from`, with no ` as ` after the name
    const lineStart = t.lastIndexOf('\n', m.index) + 1;
    const stmtStart = t.lastIndexOf('import', m.index);
    const inImport = stmtStart >= 0 && !/;/.test(t.slice(stmtStart, m.index)) && stmtStart >= lineStart - 400;
    const plainImport = inImport && !/^\s+as\b/.test(after);
    if (!call && !definition && !plainImport) out.push(`${before.trim().slice(-25)}${m[0]}${after.trim().slice(0, 20)}`);
  }
  return out;
}

// --- (2) the argument list of each message / notification call ------------------------------------

const TOAST = /\b\w*(?:[mM]essage|[nN]otification)\w*\s*\.\s*(?:error|success|info|warning|warn|loading|create|blank)\s*\(/g;

function matchParen(text: string, open: number): number {
  let depth = 0;
  for (let i = open; i < text.length; i++) {
    if (text[i] === '(') depth++;
    else if (text[i] === ')' && --depth === 0) return i;
  }
  return -1;
}

/** Argument lists (whitespace collapsed) of the toast calls that are NOT a literal, a plain translation key or an escaper call. */
function unusualToastArguments(text: string): string[] {
  const t = code(text);
  const out: string[] = [];
  for (const m of t.matchAll(TOAST)) {
    const open = m.index + m[0].length - 1;
    const close = matchParen(t, open);
    const arg = (close === -1 ? t.slice(open + 1) : t.slice(open + 1, close)).trim().replace(/\s+/g, ' ').replace(/,$/, '');
    const literal = /^'[^'$\\]*'(\s*,\s*\{[^}]*\})?$/.test(arg);
    const translate = /^this\.translate\.instant\('[^']*'\)$/.test(arg);
    // an escaper call that is the whole first argument; only an options object may follow it
    const escaper =
      /^(?:escapedApiError|escapeHtml)\(/.test(arg) &&
      /^\s*(?:,\s*\{[^}]*\})?\s*$/.test(arg.slice(matchParen(arg, arg.indexOf('(')) + 1));
    if (!literal && !translate && !escaper) out.push(arg);
  }
  return out;
}

/**
 * The reviewed shapes (QA review of the 101 message calls of the batch): each is text the SPA composes
 * from literals, translation keys, a constant action name or a value already escaped by
 * `escapedApiError` / `escapeHtml` / `messageError`. A new shape, or one more of an existing one, fails.
 */
const REVIEWED_TOAST_ARGUMENTS: Record<string, string[]> = {
  'app/features/alert-rules/alert-rule-list.component.ts': ['problem', 'problem'], // formProblem(): literals only
  'app/features/containers/container-list.component.ts': [
    "err instanceof HttpErrorResponse ? escapedApiError(err.error, 'Prune failed') : 'Prune failed'",
    '`Container ${action} successful`', // action: 'start' | 'stop' | 'restart'
    '`Container ${action} failed`',
  ],
  'app/features/services/service-list.component.ts': ['`Service ${action} successful`', '`Service ${action} failed`'],
  'app/features/integrity/integrity.component.ts': [
    'this.messageError(err)', // escapeHtml(humanError(err))
    'this.messageError(err)',
    'this.messageError(err)',
    'this.messageError(err)',
    'this.messageError(err)',
    '`${this.translate.instant(\'integrity.diffFailed\')}: ${hint}`, { nzDuration: 8000 }', // hint = messageError(err), escaped
    'this.messageError(err), { nzDuration: 8000 }',
  ],
  'app/features/notifications/channel-list.component.ts': [
    "this.verificationLimitText(err) ?? escapedApiError(err.error, 'Failed to create channel')", // translation keys only
    "this.verificationLimitText(err, limit) ?? this.resendGuardText(err) ?? escapedApiError(err.error, 'Failed to send code')",
    "this.verificationLimitText(err, limit) ?? (usedUp ? this.translate.instant('notifications.limit.attempts') : null) ?? escapedApiError(err.error, 'Verification failed')",
  ],
  'app/features/servers/server-list.component.ts': ["server.platformPaused ? 'Server unpaused' : 'Server paused'"],
};

// --- (3) the three services are injected into a member the toast scan can see -----------------------

/** Problems with how a source holds NzMessageService / NzNotificationService / NzModalService. */
function serviceHolding(text: string): string[] {
  const t = code(text);
  const out: string[] = [];
  for (const m of t.matchAll(/(\w+)\s*(?::\s*[\w<>]+\s*)?=\s*inject\(\s*Nz(?:Message|Notification|Modal)Service\s*\)/g)) {
    if (!/message|notification|modal/i.test(m[1])) out.push(`member "${m[1]}" holds a toast service but its name is not matched by the toast scan`);
  }
  for (const m of t.matchAll(/(?:private|public|protected|readonly)\s+(?:readonly\s+)?(\w+)\s*:\s*Nz(?:Message|Notification|Modal)Service\b/g)) {
    if (!/message|notification|modal/i.test(m[1])) out.push(`constructor member "${m[1]}" holds a toast service but its name is not matched by the toast scan`);
  }
  for (const m of t.matchAll(/(?:const|let|var)\s+(\w+)\s*=\s*this\.\w*(?:[mM]essage|[nN]otification|[mM]odal)\w*\s*(?:;|,|\n)/g)) {
    out.push(`"${m[1]}" is a copy of a toast service`);
  }
  return out;
}

describe('VEZHA-23 frontend QA: holes of the toast guard', () => {
  it('every mention of getApiErrorMessage in a source is an import, the definition or a call (no alias)', async () => {
    const fs = await loadFs();
    const src = `${cwd()}/src`;
    const bad: string[] = [];
    for (const file of sourcesUnder(fs, src)) {
      for (const m of aliasMentions(fs.readFileSync(file, 'utf8'))) bad.push(`${file.slice(src.length + 1)}: ${m}`);
    }
    expect(bad).toEqual([]);
  }, 20000);

  it('the alias scan sees an alias and a renaming import, and accepts a call, the definition and a plain import', () => {
    const bad = [
      "const gem = getApiErrorMessage;\nthis.message.error(gem(e, ''));",
      "import { getApiErrorMessage as gem } from '../t';",
      "const fns = [getApiErrorMessage];",
      "x.map(getApiErrorMessage)",
      "const { a } = { a: getApiErrorMessage };",
    ];
    for (const s of bad) expect(aliasMentions(s), s).not.toEqual([]);
    const good = [
      "import { getApiErrorMessage } from '../../core/utils/type-guards';",
      "import {\n  escapeHtml,\n  getApiErrorMessage,\n} from '../t';",
      "export function getApiErrorMessage(body: unknown, f: string): string {",
      "const a = getApiErrorMessage (e, 'x');",
      "// getApiErrorMessage is raw\n/* getApiErrorMessage */",
    ];
    for (const s of good) expect(aliasMentions(s), s).toEqual([]);
  });

  it('the argument of every message / notification call is a literal, a translation key, an escaper call or a reviewed shape', async () => {
    const fs = await loadFs();
    const src = `${cwd()}/src`;
    const found: Record<string, string[]> = {};
    for (const file of sourcesUnder(fs, src)) {
      const unusual = unusualToastArguments(fs.readFileSync(file, 'utf8'));
      if (unusual.length > 0) found[file.slice(src.length + 1)] = unusual;
    }
    expect(found).toEqual(REVIEWED_TOAST_ARGUMENTS);
  }, 20000);

  it('the shape scan flags a variable hop, a raw template and a ternary with raw text, and accepts the plain shapes', () => {
    const bad = [
      "const t = err.error.error; this.message.error(t);",
      'this.message.error(`Failed: ${msg}`);',
      "this.message.error(ok ? 'a' : err.statusText);",
      "this.message.error(this.text(err));",
      "this.message.error(escapeHtml(a) + b);",
      "this.message.error(escapeHtml(a), b);",
    ];
    for (const s of bad) expect(unusualToastArguments(s), s).not.toEqual([]);
    const good = [
      "this.message.error('Failed to delete');",
      "this.message.error(this.translate.instant('k'));",
      "this.message.error(escapedApiError(err.error, 'x'));",
      "this.message.error(escapeHtml(hint), { nzDuration: 8000 });", // an escaper first: the options are the call's own
    ];
    for (const s of good) expect(unusualToastArguments(s), s).toEqual([]);
  });

  it('the toast services are injected only into a member the scan can see, and never copied', async () => {
    const fs = await loadFs();
    const src = `${cwd()}/src`;
    const bad: string[] = [];
    let holders = 0;
    for (const file of sourcesUnder(fs, src)) {
      const text = fs.readFileSync(file, 'utf8');
      if (/Nz(?:Message|Notification|Modal)Service/.test(code(text))) holders++;
      for (const p of serviceHolding(text)) bad.push(`${file.slice(src.length + 1)}: ${p}`);
    }
    expect(bad).toEqual([]);
    expect(holders).toBeGreaterThan(15); // the scan saw the components it is about
  }, 20000);

  it('the service-holding scan flags a differently named member and a copy, and accepts the usual members', () => {
    const bad = [
      'private readonly svc = inject(NzMessageService);',
      'constructor(private toaster: NzModalService) {}',
      'private readonly message = inject(NzMessageService);\nf() { const s = this.message; s.error(x); }',
      'const x = inject(NzNotificationService);',
    ];
    for (const s of bad) expect(serviceHolding(s), s).not.toEqual([]);
    const good = [
      'private readonly message = inject(NzMessageService);',
      'private readonly modal = inject(NzModalService);',
      'private readonly notification: NzNotificationService = inject(NzNotificationService);',
      "import { NzMessageService } from 'ng-zorro-antd/message';",
      'constructor(private message: NzMessageService) {}',
    ];
    for (const s of good) expect(serviceHolding(s), s).toEqual([]);
  });
});
