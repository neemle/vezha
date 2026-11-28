import { HttpErrorResponse } from '@angular/common/http';
import { mcpErrorKey } from './mcp-errors';
import { parseRoots, validateRoot, validateTokenName } from './mcp-validation';
import en from '../../../../public/assets/i18n/en.json';

/**
 * VEZHA-25 A6 QA: the pure helpers. The cases of QA-A6-11 and QA-A6-12 were expected-fail cases while
 * those findings were open and are normal cases since the QA-fix batch (the lone surrogate is
 * refused; a status with no mapped code has a text of ours).
 */
describe('MCP helpers QA (VEZHA-25 A6)', () => {
  const http = (status: number, error: unknown) => new HttpErrorResponse({ status, error });

  describe('validation mirrors, pinned', () => {
    it('QA-A6-08: byte length, not UTF-16 length: 2047 two-byte characters fit, 2048 do not', () => {
      expect(validateRoot('/' + 'é'.repeat(2047))).toBeNull();
      expect(validateRoot('/' + 'é'.repeat(2048))).toBe('mcp.validation.rootTooLong');
      expect(validateRoot('/' + 'a'.repeat(4095))).toBeNull();
      expect(validateRoot('/' + 'a'.repeat(4096))).toBe('mcp.validation.rootTooLong');
      expect(validateRoot('/' + '😀'.repeat(1023))).toBeNull(); // 1 + 4092 bytes, 2047 UTF-16 units
      expect(validateRoot('/' + '😀'.repeat(1024))).toBe('mcp.validation.rootTooLong');
    });

    it('QA-A6-09: 64 and 65 roots; 64 code points and 65 for a name (an astral name counts per code point)', () => {
      const n = (k: number) => Array.from({ length: k }, (_, i) => '/r' + i).join('\n');
      expect(parseRoots(n(64)).error).toBeNull();
      expect(parseRoots(n(65)).error?.key).toBe('mcp.validation.tooManyRoots');
      expect(validateTokenName('😀'.repeat(64))).toBeNull();
      expect(validateTokenName('😀'.repeat(65))).toBe('mcp.validation.nameInvalid');
    });

    it('QA-A6-10: NUL, backslash, "..", relative, control and bidi marks are refused in a root; unicode forms are NOT normalised', () => {
      for (const bad of ['/a\u0000b', '/a\\b', '/a/../b', 'a/b', '/a\tb', '/a‮b', '/a​b', '/a­b']) {
        expect(validateRoot(bad), JSON.stringify(bad)).not.toBeNull();
      }
      // NFC and NFD spellings are two different roots (as the backend stores them): both pass, both stay
      const parsed = parseRoots('/é\n/é');
      expect(parsed.error).toBeNull();
      expect(parsed.roots).toEqual(['/é', '/é']);
    });
  });

  describe('fixed findings', () => {
    // QA-A6-11: a lone UTF-16 surrogate passes both validators. JSON.stringify writes it as \ud800,
    // which the backend's JSON parser refuses with a generic 400 (no mcp code): the person is told
    // nothing useful, and the UI said the value was fine.
    it('QA-A6-11: a lone surrogate is refused in a token name', () => {
      expect(validateTokenName('ab\ud800')).not.toBeNull();
    });
    it('QA-A6-11b: a lone surrogate is refused in a root', () => {
      expect(validateRoot('/a\ud800')).not.toBeNull();
    });

    // QA-A6-12: a 4xx/5xx with a code the table does not know, or no code, shows the BACKEND's own
    // (English, unlocalised, possibly internal) text: `mcpErrorKey` is null for 400 / 403 / 404 / 409 /
    // 500 / 503 that carry no mapped code. The brief asks that every refusal path read in OUR text.
    for (const status of [400, 401, 403, 404, 409, 500, 503]) {
      it(`QA-A6-12: status ${status} with an unmapped code maps to a text of ours`, () => {
        expect(mcpErrorKey(http(status, { code: '0x00999999', error: 'internal detail from the backend' }))).not.toBeNull();
      });
    }
  });

  it('QA-A6-13: every status the brief lists that DOES map, maps to an en text', () => {
    for (const [status, code] of [[429, null], [502, null], [504, null], [0, null], [403, '0x00100017'], [409, '0x0010001B'], [503, '0x00100015']] as const) {
      const key = mcpErrorKey(http(status, code ? { code, error: 'x' } : {}));
      expect(key, `${status} ${code}`).not.toBeNull();
      const text = key!.split('.').reduce((o: any, k) => o?.[k], en as any);
      expect(typeof text, key!).toBe('string');
    }
  });
});
