import { escapeHtml, escapedApiError } from './escape-html';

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

describe('escapedApiError (VEZHA-23 N-F4: backend error text on its way into a message / notification / modal)', () => {
  // Planted failures: return getApiErrorMessage(...) without escapeHtml (every hostile case fails);
  // escape the fallback only (the body cases fail); escape the body only (the fallback case fails).
  const hostile: [string, string][] = [
    ['angle brackets', '<img src=x onerror=alert(1)>'],
    ['a script tag', '<script>alert(document.cookie)</script>'],
    ['a closing-tag breakout', '</b><a href="https://evil.example">click</a>'],
    ['double quotes', '"><svg/onload=alert(1)>'],
    ['single quotes', "'-alert(1)-'"],
    ['ampersands and entities', 'a & b &lt;script&gt; &#60; &amp;'],
    ['an attribute with a javascript: URL', '<a href="javascript:alert(1)">x</a>'],
  ];

  it.each(hostile)('escapes %s from the `error` field', (_name, text) => {
    const out = escapedApiError({ error: text, code: '0x00000001' }, 'fallback');
    expect(out).not.toMatch(/[<>"']/);
    expect(out.replace(/&(amp|lt|gt|quot|#39);/g, '')).not.toContain('&');
    expect(out).toBe(escapeHtml(text));
  });

  it('escapes every message of the validation `errors` map and the `title` field', () => {
    const fromErrors = escapedApiError({ errors: { name: ['<b>a</b>', 'ok'], email: ['"x"'] } }, 'f');
    expect(fromErrors).toBe('&lt;b&gt;a&lt;/b&gt; ok &quot;x&quot;');
    expect(escapedApiError({ title: '<i>t</i>' }, 'f')).toBe('&lt;i&gt;t&lt;/i&gt;');
  });

  it('escapes the fallback too (it often carries err.statusText, which is a server string)', () => {
    expect(escapedApiError(null, 'Failed to save: <b>Bad</b>')).toBe('Failed to save: &lt;b&gt;Bad&lt;/b&gt;');
    expect(escapedApiError(undefined, "It's \"broken\"")).toBe('It&#39;s &quot;broken&quot;');
    expect(escapedApiError('a string body', '<x>')).toBe('&lt;x&gt;');
    expect(escapedApiError({ unrelated: 1 }, '&')).toBe('&amp;');
  });

  it('leaves ordinary and Unicode text readable and unchanged', () => {
    for (const text of ['Cluster name already exists', 'Сервер недоступний', '例えば失敗しました', 'emoji 🚀 ok']) {
      expect(escapedApiError({ error: text }, 'fallback')).toBe(text);
    }
    // an empty `error` string is the body's answer, as getApiErrorMessage returns it
    expect(escapedApiError({ error: '' }, 'fallback')).toBe('');
  });

  it('applies once: a second pass would double-escape, which is why it is used at the sink only', () => {
    const once = escapedApiError({ error: 'a < b' }, 'f');
    expect(once).toBe('a &lt; b');
    expect(escapeHtml(once)).toBe('a &amp;lt; b');
  });

  it('handles a very long text in linear time and escapes all of it', () => {
    const text = '<'.repeat(1_000_000) + '&' + '"'.repeat(1000);
    const started = Date.now();
    const out = escapedApiError({ error: text }, 'f');
    // wall-clock bound only to catch a quadratic blow-up (minutes), generous because the CI hosts are shared and loaded
    expect(Date.now() - started).toBeLessThan(10000);
    expect(out.length).toBe(4 * 1_000_000 + 5 + 6 * 1000);
    expect(out).not.toMatch(/[<>"']/);
  });

  it('rendered through innerHTML (what ng-zorro does) the text is inert and shows as typed', () => {
    const host = document.createElement('div');
    const hostileText = '<img src=x onerror="window.__pwned = 1"><b>bold</b> & "q"';
    // the same assignment ng-zorro performs for a message string; this spec file is not scanned
    host.innerHTML = escapedApiError({ error: hostileText }, 'f');
    expect(host.querySelector('img')).toBeNull();
    expect(host.querySelector('b')).toBeNull();
    expect(host.children).toHaveLength(0);
    expect(host.textContent).toBe(hostileText);
    expect((window as unknown as { __pwned?: number }).__pwned).toBeUndefined();
  });
});
