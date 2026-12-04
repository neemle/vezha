import { HttpErrorResponse } from '@angular/common/http';
import { MAX_SERVER_TEXT, classifyChannelError, safeServerText } from './channel-errors';

/**
 * VEZHA-208 S7c-5 QA (independent review): attacks on the screen that every server reason passes (`safeServerText`) and on
 * the reading of the field name (`classifyChannelError`, a 400 `0x00110011`). The body is untrusted JSON.
 *
 * The cases marked `it.fails` are FINDINGS (QA5-1, QA5-2): each states the property the screen should have and fails today;
 * each was proved by turning `it.fails` into `it` (it goes red on the stated assertion). When the screen is fixed they turn
 * red the other way and the marker goes.
 *
 * This file holds no raw non-ASCII character and no escape sequence for one: the characters are built from their codes
 * (the edit tooling of earlier slices decoded escapes into raw characters, and a guard scans for them).
 */
const PREFIX = 'invalid notification channel: ';
const FIELDS = ['url', 'secret', 'account_sid', 'to', 'topic', 'body_template'];
const invalid = (detail: string, status = 400, code = '0x00110011'): HttpErrorResponse =>
  new HttpErrorResponse({ status, error: { error: PREFIX + detail, code } });

/** Characters by code. */
const chr = (...codes: number[]): string => String.fromCharCode(...codes);

/** A seeded generator (mulberry32): the property cases are the same on every run and every host. */
function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

describe('QA5: the screen of the server reason, as a property over hostile strings', () => {
  const ALPHABET: string[] = [];
  for (let c = 0x20; c < 0x7f; c++) ALPHABET.push(chr(c));
  // white space, controls, no-break and line separators, bidi, zero-width, an accent, the Kelvin sign and a dotted capital I
  // (both lower-case to ASCII or to two code units), a lone surrogate, and a surrogate pair
  for (const c of [0x09, 0x0a, 0x0d, 0x0b, 0x0c, 0x00, 0x1b, 0x7f, 0x85, 0xa0, 0x2028, 0x2029, 0x202e, 0x2066, 0x200b, 0xfeff, 0xe9, 0xd800, 0x212a, 0x130]) {
    ALPHABET.push(chr(c));
  }
  ALPHABET.push(chr(0xd83d, 0xde00));

  it('whatever comes out is plain printable ASCII, at most 160 characters, free of markup characters and of every typed value (20,000 seeded strings)', () => {
    const next = rng(20261205);
    const pick = (n: number): number => Math.floor(next() * n);
    for (let i = 0; i < 20_000; i++) {
      const length = 1 + pick(i % 7 === 0 ? 400 : 60);
      let s = '';
      for (let k = 0; k < length; k++) s += ALPHABET[pick(ALPHABET.length)];
      // typed values: random pieces of the string itself (so that echoes really happen)
      const typed: string[] = [];
      for (let t = 0; t < 3; t++) {
        const from = pick(s.length);
        typed.push(s.slice(from, from + 4 + pick(12)));
      }
      const out = safeServerText(s, typed);
      if (out === null) continue;
      expect(/^[\x20-\x7e]+$/.test(out), JSON.stringify(s)).toBe(true);
      expect(out.length, JSON.stringify(s)).toBeLessThanOrEqual(MAX_SERVER_TEXT);
      expect(/[<>&"`\\]/.test(out), JSON.stringify(s)).toBe(false);
      expect(out.startsWith(' ') || out.endsWith(' ') || out.includes('  '), JSON.stringify(out)).toBe(false);
      for (const value of typed) {
        if (value.length >= 4) expect(out.toLowerCase().includes(value.toLowerCase()), `${JSON.stringify(out)} holds ${JSON.stringify(value)}`).toBe(false);
      }
      expect(safeServerText(out), 'idempotent').toBe(out);
    }
  });

  it('a string made only of what is refused never gets through, at the length bound and one over', () => {
    for (const refused of ['<', '>', '&', '"', '`', '\\', chr(0x202e), chr(0xa0), chr(0x2028), chr(0), chr(0x212a)]) {
      expect(safeServerText(refused.repeat(10)), JSON.stringify(refused)).toBeNull();
      expect(safeServerText(`a${refused}b`), JSON.stringify(refused)).toBeNull();
    }
    expect(safeServerText(`${'a'.repeat(MAX_SERVER_TEXT - 1)} `)).toBe('a'.repeat(MAX_SERVER_TEXT - 1)); // trailing space folded away first
    expect(safeServerText(`${'a'.repeat(MAX_SERVER_TEXT)}b`)).toBeNull();
    // white space is folded BEFORE the bound: 200 spaces around a short reason are fine
    expect(safeServerText(`${' '.repeat(200)}short${' '.repeat(200)}`)).toBe('short');
  });

  it('template-looking, entity-looking and URL-looking ASCII is kept as text only (it is only ever interpolated); the characters that start markup are refused', () => {
    for (const raw of ['{{constructor.constructor}}', '${alert(1)}', '%3Cscript%3E', '&#60;x', 'javascript:alert(1)', 'data:text/html,x', '{{ reason }}', '$& $1 $$ $`']) {
      const out = safeServerText(raw);
      // `&` and the backtick are refused; the rest is plain text that nothing evaluates
      expect(out === null || out === raw, raw).toBe(true);
    }
  });
});

describe('QA5: which field a 400 names (exact names only), hostile names', () => {
  const ALLOWED = new Set([...FIELDS, 'displayName', 'retry', 'config']);

  it('no detail names a field that is not a field of the form, `name`, `retry` or `config`: property names, case and spelling variants, delimiters', () => {
    const names = [
      '__proto__', 'constructor', 'toString', 'hasOwnProperty', 'valueOf', 'isPrototypeOf', 'prototype', 'then', 'length',
      'url2', 'urls', 'Url', 'URL', 'uRl', '_url', '0url', 'url-x', 'url.x', 'url/x', 'url,x', 'url;x', 'url(x', 'url=x', 'secrets', `t${chr(0x043e)}`, 'to2', 'topics', 'nam', 'names',
      'retry2', 'retries', 'config2', 'configs', 'Name', 'displayName', 'display_name', 'name2',
    ];
    const tails = [' is bad', ': bad', ':bad', ' : bad', ':', '', '  is bad', '\tis bad', `${chr(0xa0)}is bad`];
    for (const n of names) {
      for (const tail of tails) {
        const info = classifyChannelError(invalid(n + tail), FIELDS);
        for (const f of info.fields) expect(ALLOWED.has(f), `${JSON.stringify(n + tail)} -> ${f}`).toBe(true);
        for (const f of info.fieldReasons.keys()) expect(ALLOWED.has(f), `${JSON.stringify(n + tail)} reason for ${f}`).toBe(true);
      }
    }
    // the exact ones the other tests lean on
    for (const n of ['__proto__', 'constructor', 'toString', 'Url', 'URL', 'url2', '_url', 'Name', 'displayName', 'name2']) {
      expect(classifyChannelError(invalid(`${n} is bad`), FIELDS).fields, n).toEqual([]);
    }
  });

  it('`config` is the shape refusal only when a dot, a space, a colon or the end follows it (`config.name: ...`); `config-x` and `config!` name nothing', () => {
    for (const detail of ['config-x is bad', 'config! is bad', 'config/x is bad']) {
      const info = classifyChannelError(invalid(detail), FIELDS);
      expect(info.fields, detail).toEqual([]);
      expect(info.serverText, detail).toBe(detail);
    }
    expect(classifyChannelError(invalid('config.api_key: unknown field'), FIELDS).fields).toEqual(['config']);
    expect(classifyChannelError(invalid('config: too large'), FIELDS).fields).toEqual(['config']);
  });

  it('a leading space, a tab or a no-break space after the field name is not the field: the whole detail goes to the dialog (screened), no mark', () => {
    for (const detail of [' url is bad', 'url\tis bad', `url${chr(0xa0)}is bad`]) {
      const info = classifyChannelError(invalid(detail), FIELDS);
      expect(info.fields, JSON.stringify(detail)).toEqual([]);
      expect(info.fieldReasons.size).toBe(0);
    }
  });

  it('`__proto__` and `constructor` as keys of the answer, and a body that carries its own prototype, change nothing', () => {
    const polluted = JSON.parse(
      `{"error":"${PREFIX}url is bad","code":"0x00110011","__proto__":{"fieldReasons":{"url":"x"},"serverText":"pwned"},"constructor":{"prototype":{"serverText":"pwned"}}}`,
    ) as unknown;
    const info = classifyChannelError(new HttpErrorResponse({ status: 400, error: polluted }), FIELDS);
    expect(info.fields).toEqual(['url']);
    expect(info.fieldReasons.get('url')).toBe('is bad');
    expect(info.serverText).toBeNull();
    expect(({} as Record<string, unknown>)['serverText']).toBeUndefined();
    // the body's own `error` as an object whose toString answers a valid text is NOT read (only a string is)
    const sly = { error: { toString: () => PREFIX + 'url is bad', valueOf: () => PREFIX + 'url is bad' }, code: '0x00110011' };
    const none = classifyChannelError(new HttpErrorResponse({ status: 400, error: sly }), FIELDS);
    expect(none.fields).toEqual([]);
    expect(none.fieldReasons.size).toBe(0);
    expect(none.serverText).toBeNull();
    // a String object (not a primitive) is not a string either
    const boxed = { error: Object(PREFIX + 'url is bad') as unknown, code: '0x00110011' };
    expect(classifyChannelError(new HttpErrorResponse({ status: 400, error: boxed }), FIELDS).fields).toEqual([]);
  });

  it('a reason that is an array, a number, an object or nothing: the field stays marked in the page\'s words, nothing else is drawn', () => {
    for (const error of [['url is bad'], 7, { a: 1 }, null, undefined, true]) {
      const info = classifyChannelError(new HttpErrorResponse({ status: 400, error: { error, code: '0x00110011' } }), FIELDS);
      expect(info.fieldReasons.size).toBe(0);
      expect(info.serverText).toBeNull();
    }
  });

  it('a very long, a unicode, a bidi and a markup reason at a real field: marked, no reason; and 400 characters is the last body that is read at all', () => {
    const reasons = ['x'.repeat(161), `caf${chr(0xe9)} is not allowed`, `is ${chr(0x202e)}txet`, 'is <b>bold</b>', 'is "quoted"', `a${chr(0)}b`, `is ${chr(0xd83d, 0xde00)}`];
    for (const reason of reasons) {
      const info = classifyChannelError(invalid(`url ${reason}`), FIELDS);
      expect(info.fields, reason).toEqual(['url']);
      expect(info.fieldReasons.size, reason).toBe(0);
    }
    const edge = (n: number): string => `url ${'x'.repeat(n - (PREFIX.length + 4))}`;
    const at400 = classifyChannelError(invalid(edge(400)), FIELDS);
    // 400 characters in all is read, but its reason (> 160) is dropped; 401 is not read at all
    expect(at400.fields).toEqual(['url']);
    expect(at400.fieldReasons.size).toBe(0);
    expect(classifyChannelError(invalid(edge(401)), FIELDS).fields).toEqual([]);
  });

  it('the real texts of the Rust adapters (every invalid_config string of the channel crates, read from the source) are kept: nothing the server really says is lost to the screen except the placeholder refusal', () => {
    // the texts are the literals of rust-backend/crates/vezha-adapter-notify-http and vezha-application/src/channels.rs (read
    // with a script, 2026-12-03), with the field filled in where the adapter formats its name
    const real = [
      'account_sid is not an account SID (AC and 32 hex digits)',
      'api_key_sid is not an API key SID (SK and 32 hex digits)',
      'at most one of device_iden, channel_tag and email',
      'body_template does not produce valid JSON',
      'body_template is too long',
      'body_template: a placeholder is not closed',
      'config: a field name is not a plain word',
      'config: not a JSON object',
      'config: too large',
      'config: too many fields',
      'from is neither an E.164 number nor a messaging service SID',
      'name: has a control character',
      'name: too long',
      'retry: out of range',
      'room_id is not a room id (!opaque:server)',
      'routing_key is not a 32-character integration key',
      'secret cannot key a signature',
      'the service endpoint is not a URL',
      'to is not an E.164 number',
      'topic may hold letters, digits, _ and - only',
      'url cannot take a path',
      'url is not a Discord webhook (discord.com/api/webhooks/...)',
      'url is not a Slack incoming webhook (hooks.slack.com/services/...)',
      'url has a character a token does not',
      'url is longer than 2048 characters',
      'url is not a URL',
      'secret is required',
      'secret is shorter than 8 characters',
      'url must not hold a query or a fragment (a token goes in its own secret field)',
      'url: the scheme must be https',
      'url: a URL with user information is refused',
      'url: port 0',
      'url: the address is refused (loopback)',
      'url: no host',
      'topic is not one of: a, b, c',
    ];
    for (const detail of real) {
      const info = classifyChannelError(invalid(detail), FIELDS);
      const shown = info.serverText ?? [...info.fieldReasons.values()][0] ?? null;
      expect(shown, detail).not.toBeNull();
    }
    // the one Rust refusal that DOES echo user text (the unknown placeholder of a template, in backticks) is dropped by the
    // backtick rule: the field is marked in the page's words, the placeholder name never reaches the screen
    const placeholder = classifyChannelError(invalid('body_template: unknown placeholder `secret_value`'), FIELDS, ['{"a":"{{secret_value}}"}']);
    expect(placeholder.fields).toEqual(['body_template']);
    expect(placeholder.fieldReasons.size).toBe(0);
    expect(placeholder.serverText).toBeNull();
  });

  it('INFO (pinned): the reading does not look at the status, only at the code: a 500 or a 502 that carries 0x00110011 is read as a refusal of the form', () => {
    for (const status of [200, 404, 500, 502]) {
      const info = classifyChannelError(invalid('url is bad', status), FIELDS);
      expect(info.kind, String(status)).toBe('invalid');
      expect(info.fieldReasons.get('url'), String(status)).toBe('is bad');
    }
  });
});

describe('QA5-1 / QA5-2: the echo guard knows whole typed values only', () => {
  const secret = 'tok-0123456789abcdefghij';

  // The route promises "never a value" and the Rust sources keep it (read in the slice and again here), so these are
  // defence-in-depth gaps of the screen, not a leak of the real server. Each states what a screen that "never shows a
  // value the user typed" should do.
  it.fails('QA5-1: a reason that holds a long fragment of a typed secret is refused (today only the WHOLE value is looked for)', () => {
    expect(safeServerText(`url is not ${secret.slice(0, 16)}`, [secret])).toBeNull();
  });

  it.fails('QA5-1b: a reason that holds the typed value reversed is refused', () => {
    expect(safeServerText(`token ${secret.split('').reverse().join('')} is wrong`, [secret])).toBeNull();
  });

  it.fails('QA5-2: the guard compares a typed value with its inner white space as typed, the reason with it folded: a value with a double space gets through', () => {
    const typed = 'abcd  efgh ijkl';
    expect(safeServerText(`url is not ${typed}`, [typed])).toBeNull();
  });

  it('controls: a whole typed value is refused (case-folded), a fragment shorter than 4 is a word of the sentence, the value typed in ANOTHER field is guarded too', () => {
    expect(safeServerText(`url is not ${secret}`, [secret])).toBeNull();
    expect(safeServerText(`url is not ${secret.toUpperCase()}`, [secret])).toBeNull();
    expect(safeServerText('url is not a number', ['num'])).toBe('url is not a number');
    expect(safeServerText(`a ${secret} b`, ['unrelated-value', secret])).toBeNull();
    expect(safeServerText(`x ${secret} y`, [secret])).toBeNull();
  });

  it('a name the user typed that is also a word of the real reason makes the reason go (the field stays marked): a cost, not a leak', () => {
    // the display name "Slack" is typed: "url is not a Slack incoming webhook" holds it
    const info = classifyChannelError(invalid('url is not a Slack incoming webhook (hooks.slack.com/services/...)'), FIELDS, ['Slack']);
    expect(info.fields).toEqual(['url']);
    expect(info.fieldReasons.size).toBe(0);
  });
});
