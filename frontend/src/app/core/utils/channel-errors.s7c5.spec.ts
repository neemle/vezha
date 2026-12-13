import { HttpErrorResponse } from '@angular/common/http';
import { MAX_SERVER_TEXT, classifyChannelError, safeServerText } from './channel-errors';

/**
 * VEZHA-208 S7c-5: the server's reason of a 400 is shown at the field (or in the dialog), and the page decodes it as
 * UNTRUSTED JSON: a string, bounded, printable ASCII, no markup characters, nothing that holds a value the user typed.
 * The reasons below are the real texts of the Rust adapters (`rust-backend/crates/vezha-adapter-notify-http`,
 * `vezha-application/src/channels.rs`).
 *
 * Planted failures (each turns a case red): drop the length bound; drop the markup characters from the refusal; drop the
 * echo guard; compare the typed values with case sensitivity; read the reason of a field the form does not have; show the
 * detail of a retype refusal; accept a non-string `error`.
 */
const PREFIX = 'invalid notification channel: ';
const FIELDS = ['url', 'secret', 'account_sid', 'to'];
const invalid = (detail: string): HttpErrorResponse =>
  new HttpErrorResponse({ status: 400, error: { error: PREFIX + detail, code: '0x00110011' } });

describe('safeServerText (the screen every server reason passes)', () => {
  it('keeps a plain reason and folds white space', () => {
    expect(safeServerText('is not an account SID (AC and 32 hex digits)')).toBe('is not an account SID (AC and 32 hex digits)');
    expect(safeServerText('  too   long\t\n')).toBe('too long');
    expect(safeServerText('room_id is not a room id (!opaque:server)')).toBe('room_id is not a room id (!opaque:server)');
  });

  it('refuses what is not a string, is empty, or is longer than the bound', () => {
    for (const raw of [undefined, null, 7, true, {}, [], ['a'], '', '   ', '\n']) expect(safeServerText(raw), String(raw)).toBeNull();
    expect(safeServerText('a'.repeat(MAX_SERVER_TEXT))).toBe('a'.repeat(MAX_SERVER_TEXT));
    expect(safeServerText('a'.repeat(MAX_SERVER_TEXT + 1))).toBeNull();
    expect(MAX_SERVER_TEXT).toBe(160);
  });

  it('refuses markup characters and anything outside printable ASCII (no HTML, no bidi, no control)', () => {
    for (const raw of ['<b>x</b>', 'a<b', 'a>b', 'x & y', 'say "hi"', 'a`b', 'a\\b', '<img src=x onerror=alert(1)>']) {
      expect(safeServerText(raw), raw).toBeNull();
    }
    const code = (c: number): string => `ab${String.fromCharCode(c)}cd`;
    for (const c of [0, 7, 0x7f, 0x85, 0xa0, 0xe9, 0x200b, 0x202e, 0x2066, 0xfeff, 0x2028]) expect(safeServerText(code(c)), c.toString(16)).toBeNull();
  });

  it('refuses a reason that holds a value the user typed (4 characters or more), without regard to case', () => {
    expect(safeServerText('url is not hooks.example.org/in', ['hooks.example.org'])).toBeNull();
    expect(safeServerText('url is not HOOKS.EXAMPLE.ORG', ['hooks.example.org'])).toBeNull();
    expect(safeServerText('token tok-12345678 is short', ['TOK-12345678'])).toBeNull();
    // a short typed value is in every sentence and is not looked for
    expect(safeServerText('is not a phone number', ['to', 'abc'])).toBe('is not a phone number');
    expect(safeServerText('is not a phone number', ['phon'])).toBeNull();
  });
});

describe('the reason of a 400 0x00110011 (S7c-5)', () => {
  it('is kept for the field that starts the detail: "<field> is ..." and "<field>: ..."', () => {
    const info = classifyChannelError(invalid('account_sid is not an account SID (AC and 32 hex digits)'), FIELDS);
    expect(info.fields).toEqual(['account_sid']);
    expect(info.fieldReasons.get('account_sid')).toBe('is not an account SID (AC and 32 hex digits)');
    expect(info.serverText).toBeNull();
    const colon = classifyChannelError(invalid('name: too long'), FIELDS);
    expect(colon.fields).toEqual(['displayName']);
    expect(colon.fieldReasons.get('displayName')).toBe('too long');
    expect(classifyChannelError(invalid('retry: out of range'), FIELDS).fieldReasons.get('retry')).toBe('out of range');
  });

  it('with a field of the form and a refused reason: the field stays marked, the reason is dropped', () => {
    const info = classifyChannelError(invalid('url is not a <b>good</b> address'), FIELDS);
    expect(info.fields).toEqual(['url']);
    expect(info.fieldReasons.size).toBe(0);
    expect(info.serverText).toBeNull();
  });

  it('a detail that names no field of the form is the dialog\'s text', () => {
    const endpoint = classifyChannelError(invalid('the service endpoint is not a URL'), FIELDS);
    expect(endpoint.fields).toEqual([]);
    expect(endpoint.serverText).toBe('the service endpoint is not a URL');
    const unknown = classifyChannelError(invalid('config.api_key: unknown field'), FIELDS);
    expect(unknown.fields).toEqual(['config']);
    expect(unknown.serverText).toBe('config.api_key: unknown field');
    const notAField = classifyChannelError(invalid('opsgenie_key is required'), FIELDS);
    expect(notAField.fields).toEqual([]);
    expect(notAField.serverText).toBe('opsgenie_key is required');
  });

  it('a dialog text that is unsafe is dropped, and so is one that holds a typed value', () => {
    expect(classifyChannelError(invalid('<script>alert(1)</script>'), FIELDS).serverText).toBeNull();
    expect(classifyChannelError(invalid('the host evil.example.org is not allowed'), FIELDS, ['evil.example.org']).serverText).toBeNull();
    expect(classifyChannelError(invalid('the host evil.example.org is not allowed'), FIELDS, ['other']).serverText).toBe('the host evil.example.org is not allowed');
  });

  it('the echo guard sees the typed values for a field reason too', () => {
    const info = classifyChannelError(invalid('url is not https://typed.example.org/x'), FIELDS, ['https://typed.example.org/x']);
    expect(info.fields).toEqual(['url']);
    expect(info.fieldReasons.size).toBe(0);
  });

  it('the retype refusal has no reason or text of its own (the page has its own note for it)', () => {
    const info = classifyChannelError(invalid('config: the destination changed, enter again: secret, url'), FIELDS);
    expect(info.retypeFields).toEqual(['secret', 'url']);
    expect(info.fieldReasons.size).toBe(0);
    expect(info.serverText).toBeNull();
  });

  it('reads nothing from a body that is not the known shape, is too long, or whose error is not a string', () => {
    const bodies: unknown[] = [
      null, 'oops', 7, [], { code: '0x00110011' }, { error: 7, code: '0x00110011' }, { error: { text: PREFIX + 'url bad' }, code: '0x00110011' },
      { error: ['url is bad'], code: '0x00110011' }, { error: PREFIX + 'url ' + 'x'.repeat(500), code: '0x00110011' }, { error: 'url is bad', code: '0x00110011' },
    ];
    for (const body of bodies) {
      const info = classifyChannelError(new HttpErrorResponse({ status: 400, error: body }), FIELDS);
      expect(info.fieldReasons.size, JSON.stringify(body)?.slice(0, 40)).toBe(0);
      expect(info.serverText, JSON.stringify(body)?.slice(0, 40)).toBeNull();
    }
  });

  it('is never read from a status other than a 400 0x00110011 (a 500 or a 409 body is not shown)', () => {
    for (const [status, code] of [[500, '0x00110019'], [409, '0x00110013'], [503, '0x00110017'], [403, '0x00110002']] as const) {
      const info = classifyChannelError(new HttpErrorResponse({ status, error: { error: PREFIX + 'url is shown?', code } }), FIELDS);
      expect(info.fieldReasons.size).toBe(0);
      expect(info.serverText).toBeNull();
    }
  });

  it('a field named like a property of Object takes no reason from the prototype', () => {
    const info = classifyChannelError(invalid('constructor is not right'), ['constructor']);
    expect(info.fields).toEqual(['constructor']);
    expect(info.fieldReasons.get('constructor')).toBe('is not right');
    expect(classifyChannelError(invalid('toString is not right'), FIELDS).fieldReasons.size).toBe(0);
  });
});
