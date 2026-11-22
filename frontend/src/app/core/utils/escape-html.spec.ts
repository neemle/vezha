import { escapeHtml } from './escape-html';

describe('escapeHtml (VEZHA-169: the one escaper for a string nzContent, which ng-zorro renders as HTML)', () => {
  it('escapes the five characters that matter, & first so nothing is escaped twice', () => {
    expect(escapeHtml('&')).toBe('&amp;');
    expect(escapeHtml('<')).toBe('&lt;');
    expect(escapeHtml('>')).toBe('&gt;');
    expect(escapeHtml('"')).toBe('&quot;');
    expect(escapeHtml("'")).toBe('&#39;');
    expect(escapeHtml('<a href="x">&amp;</a>')).toBe(
      '&lt;a href=&quot;x&quot;&gt;&amp;amp;&lt;/a&gt;',
    );
  });

  it('leaves no tag, quote or entity opener of the input in the output', () => {
    const hostile = [
      '<script>alert(1)</script>',
      '<img src=x onerror=alert(1)>',
      '"><svg/onload=alert(1)>',
      "'-alert(1)-'",
      '</b><i>',
    ];
    for (const text of hostile) {
      const out = escapeHtml(text);
      expect(out).not.toMatch(/[<>"']/);
      // every ampersand left starts one of the five entities written above
      expect(out.replace(/&(amp|lt|gt|quot|#39);/g, '')).not.toContain('&');
    }
  });

  it('returns ordinary text, other Unicode and the empty string unchanged', () => {
    for (const text of ['web-01.example.com', 'v0.9.14+build.5', 'сервер-1', '例え.jp', '', 'a b  c']) {
      expect(escapeHtml(text)).toBe(text);
    }
  });

  it('gives an empty string for null and undefined (not the word "undefined")', () => {
    expect(escapeHtml(null)).toBe('');
    expect(escapeHtml(undefined)).toBe('');
  });

  it('escapes the text of a non-string value instead of throwing', () => {
    expect(escapeHtml(42 as unknown as string)).toBe('42');
  });
});
