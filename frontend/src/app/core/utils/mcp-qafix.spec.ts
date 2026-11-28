import { TranslateService } from '@ngx-translate/core';
import { NzModalRef } from 'ng-zorro-antd/modal';
import { labelDialog } from './dialog-a11y';
import { hasLoneSurrogate, parseRoots, validateRoot, validateTokenName } from './mcp-validation';
import { pickPluralForm, pluralText } from './plural-text';

/**
 * VEZHA-25 A6 QA-fix batch: the helpers added by the fixes (plural forms, dialog labelling) and the
 * surrogate rule (QA-A6-F08), apart from the cases of qa-mcp-holes.spec.ts.
 */
describe('QA-fix batch helpers (VEZHA-25 A6)', () => {
  describe('pickPluralForm / pluralText (QA-A6-F09: "token(s)" is not a plural)', () => {
    it('English: one form for 1, the other for 0 and 2+', () => {
      expect(pickPluralForm('{{count}} token|{{count}} tokens', 1, 'en')).toBe('{{count}} token');
      expect(pickPluralForm('{{count}} token|{{count}} tokens', 0, 'en')).toBe('{{count}} tokens');
      expect(pickPluralForm('{{count}} token|{{count}} tokens', 2, 'en')).toBe('{{count}} tokens');
    });

    it('Ukrainian: one, few, many by the CLDR rule (1, 2-4, 5-20, 21, 22, 25)', () => {
      const t = 'one|few|many|other';
      const pick = (n: number) => pickPluralForm(t, n, 'uk');
      expect([1, 21, 101].map(pick)).toEqual(['one', 'one', 'one']);
      expect([2, 3, 4, 22, 24].map(pick)).toEqual(['few', 'few', 'few', 'few', 'few']);
      expect([0, 5, 11, 14, 20, 25].map(pick)).toEqual(['many', 'many', 'many', 'many', 'many', 'many']);
    });

    it('a text with fewer forms than the language has uses its last form; one form is a plain text', () => {
      expect(pickPluralForm('a|b', 5, 'uk')).toBe('b');
      expect(pickPluralForm('Відкликано токенів: {{count}}', 3, 'uk')).toBe('Відкликано токенів: {{count}}');
      expect(pickPluralForm('x|y', 1, 'not a language tag!!')).toBe('x');
    });

    const translate = (text: string, lang = 'en') =>
      ({
        instant: () => text,
        getCurrentLang: () => lang,
        getFallbackLang: () => 'en',
      }) as unknown as TranslateService;

    it('fills the params AFTER choosing the form, so a value with a pipe never splits a form', () => {
      const t = translate('{{server}}: {{count}} root|{{server}}: {{count}} roots');
      expect(pluralText(t, 'k', 1, { server: 'a|b' })).toBe('a|b: 1 root');
      expect(pluralText(t, 'k', 3, { server: 'web-01' })).toBe('web-01: 3 roots');
    });

    it('leaves an unknown {{param}} as it is', () => {
      expect(pluralText(translate('{{nope}} {{count}}'), 'k', 2)).toBe('{{nope}} 2');
    });
  });

  describe('labelDialog (QA-A6-F11)', () => {
    it('names the container and marks it modal', () => {
      const el = document.createElement('div');
      labelDialog({ getElement: () => el } as unknown as NzModalRef, 'Create MCP access token');
      expect(el.getAttribute('aria-label')).toBe('Create MCP access token');
      expect(el.getAttribute('aria-modal')).toBe('true');
    });

    it('does nothing, and does not throw, with no ref or a ref without an element', () => {
      expect(() => labelDialog(undefined, 'x')).not.toThrow();
      expect(() => labelDialog(null, 'x')).not.toThrow();
      expect(() => labelDialog({} as unknown as NzModalRef, 'x')).not.toThrow();
      expect(() => labelDialog({ getElement: () => undefined } as unknown as NzModalRef, 'x')).not.toThrow();
    });
  });

  describe('lone surrogates (QA-A6-F08)', () => {
    it('detects a high one at the end or before a non-low unit, and a low one with no high before it', () => {
      expect(hasLoneSurrogate('ab\ud800')).toBe(true);
      expect(hasLoneSurrogate('\ud800x')).toBe(true);
      expect(hasLoneSurrogate('\udc00')).toBe(true);
      expect(hasLoneSurrogate('x\udc00y')).toBe(true);
      expect(hasLoneSurrogate('\ud800𐀀')).toBe(true);
    });

    it('a well-formed pair, and text without surrogates, pass', () => {
      expect(hasLoneSurrogate('😀')).toBe(false);
      expect(hasLoneSurrogate('a😀b😀')).toBe(false);
      expect(hasLoneSurrogate('plain')).toBe(false);
      expect(hasLoneSurrogate('')).toBe(false);
    });

    it('the name and the root validators refuse a lone surrogate anywhere and accept a pair', () => {
      expect(validateTokenName('😀 ok')).toBeNull();
      expect(validateTokenName('a\udc00b')).toBe('mcp.validation.nameInvalid');
      expect(validateRoot('/srv/😀')).toBeNull();
      expect(validateRoot('/srv/\ud83d')).toBe('mcp.validation.rootBadChar');
      expect(parseRoots('/ok\n/bad\ud800').error).toEqual({ key: 'mcp.validation.rootBadChar', line: 2 });
    });
  });
});
