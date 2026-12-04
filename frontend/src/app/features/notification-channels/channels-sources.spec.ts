import en from '../../../../public/assets/i18n/en.json';
import { TEST_CATALOG } from './testing/channel-fixtures.testing';
import { DEFAULT_KIND_ICON, KIND_ICONS } from '../../core/models/channel-kind-presentation';

/**
 * VEZHA-208 S7c: checks over the SOURCES of the cluster notification channel feature (what the
 * unit tests of one component cannot see):
 *
 *  - rule 903 (i18n): every `channels.*` key the sources name is in en.json, every `channels.*`
 *    text in en.json is used (literally, or through one of the named key families), the
 *    `{{param}}` names of the texts are the ones the sources pass, and the other languages fall
 *    back to English (`fallbackLang: 'en'`);
 *  - no sink: the feature writes no console line, no browser storage, no cookie, no raw HTML, no
 *    location change, and does not use the raw `getApiErrorMessage` (the server's text);
 *  - every external link opens with `rel="noopener noreferrer"`, every button has a `type`;
 *  - every icon the feature draws is registered in `app.config.ts` (an unregistered one is blank).
 *
 * Planted failures: delete a `channels.*` key from en.json; add an unused one; put `console.log(`
 * into any component of the feature; drop `rel=` from the docs link; use an icon type that
 * `app.config.ts` does not register.
 */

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

const APP = 'src/app';
const FEATURE_DIR = `${APP}/features/notification-channels`;

/** Other source files that carry channel texts or channel logic (relative to the project root). */
const EXTRA_SOURCES = [
  `${APP}/core/models/channel-kind-catalog.ts`,
  `${APP}/core/models/channel-kind-presentation.ts`,
  `${APP}/core/models/notification-channel.model.ts`,
  `${APP}/core/utils/channel-errors.ts`,
  `${APP}/core/utils/channel-form.ts`,
  `${APP}/core/utils/channel-roles.ts`,
  `${APP}/core/api/cluster-channel.service.ts`,
];

/** The key families built at run time, and the en.json subtree each covers. */
const DYNAMIC_FAMILIES = [
  'channels.field.', //            fieldLabelKey: channels.field.<name>
  'channels.hint.', //             fieldHintKey: channels.hint.<kind>.<name>
  'channels.kind.', //             kindHelpKey: channels.kind.<kind>.help
  'channels.outcome.', //          outcomeKey: channels.outcome.<word>
  'channels.severity.', //         severityKey: channels.severity.<word>
  'channels.log.origin_', //       originKey
];

/** `{{names}}` of each parameterised text, written out here and checked against en.json. */
const PARAMS: Record<string, string[]> = {
  'channels.limit': ['max'],
  'channels.list.logFor': ['name'],
  'channels.list.testFor': ['name'],
  'channels.list.editFor': ['name'],
  'channels.list.deleteFor': ['name'],
  'channels.delete.body': ['name'],
  'channels.test.incidentTitle': ['service'],
  'channels.test.incidentBody': ['service'],
  'channels.test.unknownBody': ['kind'],
  'channels.test.resultTitle': ['name'],
  'channels.form.docsLink': ['service'],
  'channels.form.incidentWarning': ['service'],
  'channels.form.retypeNote': ['fields'],
  'channels.form.defaultOption': ['value'],
  'channels.form.patternFormat': ['pattern'],
  'channels.error.fieldRejectedWith': ['reason'],
  'channels.error.serverDetail': ['text'],
  'channels.rule.tooShort': ['min'],
  'channels.rule.tooLong': ['max'],
  'channels.rule.host': ['hosts'],
  'channels.rule.path': ['prefix'],
  'channels.rule.range': ['min', 'max'],
  'channels.error.retryAfter': ['seconds'],
  'channels.log.retryAfter': ['seconds'],
  'channels.log.shown': ['count'],
};

function leaves(value: unknown, path: string, out: Map<string, string>): void {
  if (typeof value === 'string') out.set(path, value);
  else if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) leaves(v, `${path}.${k}`, out);
  }
}

function params(text: string): string[] {
  return [...new Set([...text.matchAll(/\{\{\s*(\w+)\s*\}\}/g)].map((m) => m[1]))].sort();
}

/** Drops comments so a sentence that names a forbidden word does not count. */
function code(text: string, file: string): string {
  if (file.endsWith('.html')) return text.replace(/<!--[\s\S]*?-->/g, '');
  return text.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|\s)\/\/.*$/gm, '$1');
}

describe('cluster notification channel sources (rule 903, no sinks, links, icons)', () => {
  let files: Record<string, string> = {};
  let appConfig = '';

  beforeAll(async () => {
    const fs = await loadFs();
    const root = cwd();
    const names = fs
      .readdirSync(`${root}/${FEATURE_DIR}`, { withFileTypes: true })
      .filter((e) => !e.isDirectory() && /\.(ts|html)$/.test(e.name) && !/\.spec\.ts$/.test(e.name))
      .map((e) => `${FEATURE_DIR}/${e.name}`);
    files = Object.fromEntries(
      [...names, ...EXTRA_SOURCES].map((f) => [f, fs.readFileSync(`${root}/${f}`, 'utf8')]),
    );
    appConfig = fs.readFileSync(`${root}/${APP}/app.config.ts`, 'utf8');
    // the other places that name a channel key
    files[`${APP}/features/clusters/cluster-detail.component.html`] = fs.readFileSync(
      `${root}/${APP}/features/clusters/cluster-detail.component.html`,
      'utf8',
    );
    files[`${APP}/core/layout/breadcrumb.component.ts`] = fs.readFileSync(
      `${root}/${APP}/core/layout/breadcrumb.component.ts`,
      'utf8',
    );
  });

  const leafMap = (): Map<string, string> => {
    const out = new Map<string, string>();
    leaves((en as { channels: unknown }).channels, 'channels', out);
    return out;
  };

  const usedKeys = (): Set<string> => {
    const found = new Set<string>();
    for (const [file, text] of Object.entries(files)) {
      for (const m of code(text, file).matchAll(/['"`](channels\.[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*)['"`]/g)) {
        found.add(m[1]);
      }
    }
    return found;
  };

  describe('i18n', () => {
    it('finds the sources and the keys (the scanner is not looking at nothing)', () => {
      expect(Object.keys(files).length).toBeGreaterThan(14);
      expect(usedKeys().size).toBeGreaterThan(80);
      expect(usedKeys().has('channels.title')).toBe(true);
      expect(leafMap().size).toBeGreaterThan(200);
    });

    it('every literal channels.* key of the sources has a text in en.json', () => {
      const texts = leafMap();
      const missing = [...usedKeys()].filter((k) => !DYNAMIC_FAMILIES.includes(`${k}`) && !texts.has(k));
      expect(missing).toEqual([]);
    });

    it('every channels.* text of en.json is used: literally, or through a named key family', () => {
      const used = usedKeys();
      const unused = [...leafMap().keys()].filter(
        (k) => !used.has(k) && !DYNAMIC_FAMILIES.some((family) => k.startsWith(family)),
      );
      expect(unused).toEqual([]);
    });

    it('each named key family is really built where this spec says (so the exemption above is not a hole)', () => {
      const catalog = files[`${APP}/core/models/channel-kind-catalog.ts`];
      expect(catalog).toContain('`channels.field.${field.name}`');
      expect(catalog).toContain('`channels.hint.${kind.kind}.${field.name}`');
      expect(catalog).toContain('`channels.kind.${kind.kind}.help`');
      expect(files[`${FEATURE_DIR}/channel-outcome.ts`]).toContain('`channels.outcome.${word}`');
      expect(files[`${FEATURE_DIR}/channel-delivery-log.component.ts`]).toContain('`channels.severity.${value}`');
      expect(files[`${FEATURE_DIR}/channel-delivery-log.component.ts`]).toContain('`channels.log.origin_${value}`');
      expect(DYNAMIC_FAMILIES.length).toBe(6);
    });

    it('has a field label for every field of the catalog and a help text for every kind', () => {
      const texts = leafMap();
      for (const kind of TEST_CATALOG.kinds) {
        expect(texts.has(`channels.kind.${kind.kind}.help`), kind.kind).toBe(true);
        for (const f of kind.fields) expect(texts.has(`channels.field.${f.name}`), f.name).toBe(true);
      }
    });

    it('keeps the {{params}} of every parameterised text', () => {
      const texts = leafMap();
      for (const [key, expected] of Object.entries(PARAMS)) {
        expect(params(texts.get(key) ?? ''), key).toEqual([...expected].sort());
      }
      // and no other text carries a parameter
      for (const [key, text] of texts) {
        if (!(key in PARAMS)) expect(params(text), `${key} has a parameter nobody passes`).toEqual([]);
      }
    });

    it('has the breadcrumb text, and the other languages fall back to English', () => {
      expect((en as { breadcrumb: Record<string, unknown> }).breadcrumb['notificationChannels']).toBe('Notification Channels');
      expect(appConfig).toContain("fallbackLang: 'en'");
    });

    it('has no empty or whitespace-only text', () => {
      for (const [key, text] of leafMap()) expect(text.trim().length, key).toBeGreaterThan(0);
    });
  });

  describe('no sink in the feature', () => {
    const FORBIDDEN: [string, RegExp][] = [
      ['console', /\bconsole\s*\./],
      ['localStorage', /localStorage/],
      ['sessionStorage', /sessionStorage/],
      ['indexedDB', /indexedDB/],
      ['cookie', /document\s*\.\s*cookie/],
      ['innerHTML', /[iI]nner[hH][tT][mM][lL]|outerHTML|insertAdjacentHTML/],
      ['DomSanitizer', /DomSanitizer|bypassSecurityTrust/],
      ['raw server text', /getApiErrorMessage|escapedApiError|err\.statusText|\.error\.error\b/],
      ['navigation', /window\s*\.\s*location|location\s*\.\s*(href|assign|replace)|history\s*\.\s*(push|replace)State/],
      ['dynamic code', /\beval\s*\(|new\s+Function\s*\(/],
      ['clipboard', /navigator\s*\.\s*clipboard/],
      ['URL with a value', /queryParams|\[queryParams\]|\?\w+=\$\{/],
      // S7c-5: the catalog's `pattern` is text; nothing of the feature builds an expression (a literal /.../ is fine) or sets a pattern attribute
      ['RegExp constructor', /\bRegExp\b/],
      ['pattern attribute', /\[attr\.pattern\]|\[pattern\]|\bpattern\s*=\s*["']/],
    ];

    it('uses none of them in the feature, the catalog, the form rules, the errors or the client', () => {
      const own = Object.entries(files).filter(
        ([file]) => !file.includes('cluster-detail') && !file.includes('breadcrumb'),
      );
      expect(own.length).toBeGreaterThan(12);
      const found: string[] = [];
      for (const [file, text] of own) {
        for (const [name, re] of FORBIDDEN) {
          if (re.test(code(text, file))) found.push(`${file}: ${name}`);
        }
      }
      expect(found).toEqual([]);
    });
  });

  describe('templates', () => {
    const templates = (): [string, string][] =>
      Object.entries(files).filter(([f]) => f.startsWith(FEATURE_DIR) && f.endsWith('.html'));

    it('opens every external link with rel="noopener noreferrer"', () => {
      let links = 0;
      for (const [file, text] of templates()) {
        for (const m of text.matchAll(/<a\b[^>]*>/g)) {
          if (/target="_blank"/.test(m[0])) {
            links++;
            expect(m[0], `${file}: ${m[0]}`).toContain('rel="noopener noreferrer"');
          }
        }
      }
      expect(links).toBeGreaterThan(0);
    });

    it('gives every <button> a type (a button in a form must not submit by accident)', () => {
      let buttons = 0;
      for (const [file, text] of templates()) {
        for (const m of text.matchAll(/<button\b[^>]*>/g)) {
          buttons++;
          expect(m[0], `${file}: ${m[0]}`).toMatch(/\btype="(button|submit)"/);
        }
      }
      expect(buttons).toBeGreaterThan(15);
    });

    it('has no positive tabindex and no autofocus attribute', () => {
      for (const [file, text] of templates()) {
        expect(/tabindex="[1-9]/.test(text), `${file} positive tabindex`).toBe(false);
        expect(/\bautofocus\b/.test(text), `${file} autofocus`).toBe(false);
      }
    });

    it('turns browser autofill off on every text-like input of the form', () => {
      const form = files[`${FEATURE_DIR}/channel-form.component.html`];
      const inputs = [...form.matchAll(/<(input|textarea|select)\b[^>]*>/g)].map((m) => m[0]);
      expect(inputs.length).toBeGreaterThan(6);
      for (const tag of inputs) {
        if (/type="(checkbox|number)"/.test(tag)) continue;
        expect(tag, tag.slice(0, 80)).toContain('autocomplete="off"');
      }
    });

    it('renders no secret input of any other type than password', () => {
      const form = files[`${FEATURE_DIR}/channel-form.component.html`];
      expect(form).toContain("f.secret ? 'password'");
    });
  });

  describe('icons', () => {
    const pascal = (type: string): string =>
      type.split('-').map((p) => p.charAt(0).toUpperCase() + p.slice(1)).join('') + 'Outline';
    const registered = (type: string): boolean => {
      const name = pascal(type);
      // once in the import list and once in provideNzIcons([...])
      return (appConfig.match(new RegExp(`\\b${name},`, 'g')) ?? []).length >= 2;
    };

    it('registers every icon a template of the feature draws, and the one of the cluster button', () => {
      const types = new Set<string>(['notification']);
      for (const [file, text] of Object.entries(files)) {
        if (!file.startsWith(FEATURE_DIR) || !file.endsWith('.html')) continue;
        // an icon is `<span nz-icon nzType="...">` (a button's nzType="primary" is not one)
        for (const m of text.matchAll(/<span\b[^>]*\bnz-icon\b[^>]*\bnzType="([a-z-]+)"/g)) types.add(m[1]);
      }
      expect(types.size).toBeGreaterThan(5);
      const unregistered = [...types].filter((t) => !registered(t));
      expect(unregistered).toEqual([]);
    });

    it('registers every icon the catalog gives a kind', () => {
      const unregistered = [...new Set([...TEST_CATALOG.kinds.map((k) => k.icon), DEFAULT_KIND_ICON, ...Object.values(KIND_ICONS)])].filter((t) => !registered(t));
      expect(unregistered).toEqual([]);
      // the page's fallback icon for a kind it does not know
      expect(registered('notification')).toBe(true);
    });
  });
});

/**
 * VEZHA-208 S7c-3: no RAW bidirectional or zero-width character in the sources of the feature. A raw right-to-left
 * override in a string, a regular expression or a comment is invisible in an editor and in a review and reorders what is
 * drawn around it ("Trojan source"); the specs that need one write it as an escape (a backslash, `u`, four hex digits).
 * The first version of this slice had them raw: the tool that wrote the files had decoded the escapes.
 *
 * Planted failures: put one raw U+202E, U+200B or U+2066 into any file of the feature, of `core/models/channel-*`, of
 * `core/utils/channel-*` or of the channel client (the scan names the file and the line); a byte order mark at the start
 * of a file is allowed (one file has it).
 */
describe('no raw bidi or zero-width character in the channel sources (S7c-3)', () => {
  /**
   * QA widening (S7c-3 QA): every FORMAT character (Unicode category Cf: the bidi controls and marks, the zero-width ones,
   * the soft hyphen, the deprecated U+206A to U+206F, the interlinear marks, the tag characters), the line and paragraph
   * separators, and the blank fillers. The first version listed six ranges and let the rest through (a raw soft hyphen, a
   * raw U+206A, a tag character and a raw U+2028 in a source all passed it).
   */
  const CATEGORY_CF = /\p{Cf}/u;
  /** The line and paragraph separators, the combining grapheme joiner and the blank fillers (not in category Cf). */
  const BLANKS = new Set([0x2028, 0x2029, 0x34f, 0x115f, 0x1160, 0x3164, 0xffa0]);
  const BOM = String.fromCodePoint(0xfeff);
  const isInvisible = (ch: string): boolean => CATEGORY_CF.test(ch) || BLANKS.has(ch.codePointAt(0) as number);

  /** The 1-based lines of `text` that hold one (a BOM as the very first character does not count). */
  function rawLines(text: string): number[] {
    const lines: number[] = [];
    let line = 1;
    let first = true;
    for (const ch of text) {
      if (ch === '\n') line += 1;
      else if (isInvisible(ch) && !(first && ch === BOM) && lines[lines.length - 1] !== line) lines.push(line);
      first = false;
    }
    return lines;
  }

  it('the scan finds each kind of character where it is, and ignores a leading byte order mark and plain text', () => {
    const at = (code: number): string => `a\nb${String.fromCodePoint(code)}c\nd`;
    for (const code of [0x61c, 0x200b, 0x200e, 0x202a, 0x202e, 0x2060, 0x2066, 0x2069, 0xfeff, 0xad, 0x180e, 0x206a, 0x206f, 0xfff9, 0x2028, 0x2029, 0x3164, 0xe0041]) {
      expect(rawLines(at(code)), code.toString(16)).toEqual([2]);
    }
    expect(rawLines(`${String.fromCharCode(0xfeff)}/** x */\nconst a = 1;`)).toEqual([]);
    expect(rawLines(`x${String.fromCharCode(0xfeff)}`)).toEqual([1]);
    expect(rawLines('plain text, an em dash — and an ellipsis … are fine')).toEqual([]);
    expect(rawLines('a\n\nb')).toEqual([]);
  });

  it('no file of the feature, of the channel models, utils and client holds one', async () => {
    const fs = await loadFs();
    const root = cwd();
    const walk = (dir: string): string[] =>
      fs.readdirSync(`${root}/${dir}`, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(`${dir}/${e.name}`) : [`${dir}/${e.name}`]));
    const files = [
      ...walk(FEATURE_DIR),
      // QA widening: `notification-channel.model.ts` is a channel source (EXTRA_SOURCES lists it) and did not match `channel-*`
      ...fs.readdirSync(`${root}/${APP}/core/models`, { withFileTypes: true }).map((e) => `${APP}/core/models/${e.name}`).filter((f) => /\/(channel-|notification-channel)[^/]*\.ts$/.test(f)),
      ...fs.readdirSync(`${root}/${APP}/core/utils`, { withFileTypes: true }).map((e) => `${APP}/core/utils/${e.name}`).filter((f) => /\/channel-[^/]*\.ts$/.test(f)),
      ...fs.readdirSync(`${root}/${APP}/core/api`, { withFileTypes: true }).map((e) => `${APP}/core/api/${e.name}`).filter((f) => /\/cluster-channel\.[^/]*\.ts$/.test(f)),
      // the two places outside the feature that name the page
      `${APP}/features/clusters/cluster-detail.component.html`,
      `${APP}/core/layout/breadcrumb.component.ts`,
      // S7c-4 QA (QA4-5): the shared dialog helper holds the confirm wiring of this page (QA3-6) and is not named channel-*
      `${APP}/core/utils/dialog-a11y.ts`,
      `${APP}/core/utils/dialog-a11y.spec.ts`,
      // S7c-5: the motion guard and its spec live next to it
      `${APP}/core/utils/dialog-motion.spec.ts`,
    ];
    expect(files.length).toBeGreaterThan(30); // the scan did walk the feature (37 at the time of writing)
    const found: string[] = [];
    for (const file of files) {
      for (const line of rawLines(fs.readFileSync(`${root}/${file}`, 'utf8'))) found.push(`${file}:${line}`);
    }
    expect(found, 'a raw bidi or zero-width character: write it as an escape').toEqual([]);
    // S7c-4: 0.5 to 1 s on a quiet host, but it reads about 40 files from a bind mount and timed out at the default 5 s in a
    // one-worker run on a host whose load average was 29: the wait is longer, the assertions are the same
  }, 30_000);

  it('no text of the channels subtree of en.json holds one (raw or written as an escape: an English text needs none)', () => {
    const texts = new Map<string, string>();
    leaves((en as { channels: unknown }).channels, 'channels', texts);
    expect(texts.size).toBeGreaterThan(200);
    const found = [...texts].filter(([, text]) => rawLines(text).length > 0).map(([key]) => key);
    expect(found).toEqual([]);
  });
});
