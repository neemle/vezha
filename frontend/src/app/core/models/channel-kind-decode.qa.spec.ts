import { ChannelKindSpec, decodeChannelCatalog, checkField, findKind } from './channel-kind-catalog';
import { hasHint, kindIcon, patternHintKey } from './channel-kind-presentation';
import { ChannelCatalogWire, ChannelFieldWire, ChannelKindWire } from './notification-channel.model';
import { initialFormValues, validateForm } from '../utils/channel-form';
import { apiChannel, catalogWire } from '../../features/notification-channels/testing/channel-fixtures.testing';
import { HOSTILE_PATTERNS, RegExpSpy, spyOnRegExp } from '../../features/notification-channels/testing/regexp-spy.testing';

/**
 * VEZHA-208 S7c-2 QA: hostile catalog documents against `decodeChannelCatalog` (prototype-named kinds and fields,
 * duplicates, wrong types, links of every scheme, regular expressions, big documents). Every case builds on the
 * recorded golden answer and changes one thing.
 */

const field = (over: Partial<ChannelFieldWire> & { name: string }): ChannelFieldWire => ({
  secret: false,
  required: false,
  input: 'text',
  ...over,
});

const kind = (id: string, fields: ChannelFieldWire[], over: Partial<ChannelKindWire> = {}): ChannelKindWire => ({
  kind: id,
  label: id.toUpperCase(),
  docsUrl: null,
  raisesIncident: false,
  fields,
  ...over,
});

const withKinds = (kinds: ChannelKindWire[]): ChannelCatalogWire => ({ ...catalogWire(), kinds });

const now = (): number => (globalThis as unknown as { performance: { now(): number } }).performance.now();

describe('QA: names that are keys of Object.prototype', () => {
  // The name rule is lower case only, so `constructor` is the one member of Object.prototype that is a valid name
  // (toString, valueOf, hasOwnProperty, ... have capitals and are refused by the NAME rule).
  const NAMES = ['constructor'];
  const CAMEL = ['toString', 'valueOf', 'hasOwnProperty', 'isPrototypeOf', 'propertyIsEnumerable', 'toLocaleString'];

  it('a KIND with such a name decodes, is found by its own id only, and the tables find nothing for it', () => {
    const cat = decodeChannelCatalog(withKinds(NAMES.map((n) => kind(n, [field({ name: 'url' })]))))!;
    expect(cat.kinds.map((k) => k.kind)).toEqual(NAMES);
    for (const n of NAMES) {
      expect(findKind(cat, n)?.kind).toBe(n);
      expect(kindIcon(n)).toBe('notification');
      expect(hasHint(n, 'url')).toBe(false);
      expect(patternHintKey(n, 'url')).toBeNull(); // no words of the page for it: the form shows the server's text (S7c-5)
    }
  });

  it('the camel-case members of Object.prototype are refused as kind and as field names by the NAME rule', () => {
    for (const n of CAMEL) {
      expect(decodeChannelCatalog(withKinds([kind(n, [field({ name: 'url' })]), kind('ok', [field({ name: 'url' })])]))!.kinds.map((k) => k.kind), n).toEqual(['ok']);
      expect(decodeChannelCatalog(withKinds([kind('ok', [field({ name: n })]), kind('two', [field({ name: 'url' })])]))!.kinds.map((k) => k.kind), n).toEqual(['two']);
    }
  });

  it('refuses the kind named __proto__ and a field named __proto__', () => {
    expect(decodeChannelCatalog(withKinds([kind('__proto__', [field({ name: 'url' })]), kind('ok', [field({ name: 'url' })])]))!.kinds.map((k) => k.kind)).toEqual(['ok']);
    expect(decodeChannelCatalog(withKinds([kind('ok', [field({ name: '__proto__' })])]))).toBeNull();
  });

  it('does not pollute Object.prototype when the document carries own __proto__ keys (JSON.parse)', () => {
    const text = JSON.stringify(withKinds([kind('ok', [field({ name: 'url' })])])).replace(
      '"catalogVersion"',
      '"__proto__":{"polluted":"yes"},"catalogVersion"',
    );
    const cat = decodeChannelCatalog(JSON.parse(text));
    expect(cat).not.toBeNull();
    expect(({} as Record<string, unknown>)['polluted']).toBeUndefined();
  });

  it('a FIELD with such a name is refused, so the form and its issue tables never read an inherited member (QA-1)', () => {
    for (const n of NAMES) {
      const cat = decodeChannelCatalog(withKinds([kind('a', [field({ name: n })]), kind('b', [field({ name: 'url' })])]));
      expect(cat?.kinds.map((k) => k.kind), n).toEqual(['b']);
    }
  });
});

describe('QA: wrong types and shapes inside an otherwise valid answer', () => {
  const bad: [string, (w: Record<string, unknown>) => void][] = [
    ['version as a string', (w) => { w['catalogVersion'] = '1'; }],
    ['version 0', (w) => { w['catalogVersion'] = 0; }],
    ['version 1.5', (w) => { w['catalogVersion'] = 1.5; }],
    ['version negative', (w) => { w['catalogVersion'] = -1; }],
    ['secretStorage a string', (w) => { w['secretStorage'] = 'true'; }],
    ['secretStorage.available a string', (w) => { w['secretStorage'] = { available: 'false' }; }],
    ['secretStorage.available a number', (w) => { w['secretStorage'] = { available: 0 }; }],
    ['secretStorage an array', (w) => { w['secretStorage'] = [true]; }],
    ['limits null', (w) => { w['limits'] = null; }],
    ['limits an array', (w) => { w['limits'] = []; }],
    ['kinds an object', (w) => { w['kinds'] = {}; }],
    ['kinds a string', (w) => { w['kinds'] = 'webhook'; }],
    ['kinds empty', (w) => { w['kinds'] = []; }],
    ['kinds all garbage', (w) => { w['kinds'] = [null, 1, 'x', [], {}]; }],
  ];
  for (const [name, edit] of bad) {
    it(`refuses: ${name}`, () => {
      const w = catalogWire() as unknown as Record<string, unknown>;
      edit(w);
      expect(decodeChannelCatalog(w)).toBeNull();
    });
  }

  it('a limits value of the wrong type refuses the whole answer (every one of them)', () => {
    const mutate = (edit: (l: Record<string, any>) => void): unknown => {
      const w = catalogWire() as unknown as Record<string, any>;
      edit(w['limits']);
      return w;
    };
    const cases: ((l: Record<string, any>) => void)[] = [
      (l) => { l['maxChannelsPerCluster'] = '50'; },
      (l) => { l['maxChannelsPerCluster'] = 0; },
      (l) => { l['maxChannelsPerCluster'] = 1.5; },
      (l) => { l['displayNameMaxLength'] = null; },
      (l) => { l['retry'] = []; },
      (l) => { l['retry'].maxAttempts = { min: 1, max: 10 }; },
      (l) => { l['retry'].maxAttempts = { min: '1', max: 10, default: 5 }; },
      (l) => { l['retry'].maxAttempts = { min: 5, max: 10, default: 1 }; },
      (l) => { l['retry'].maxAttempts = { min: 1, max: 2_000_000, default: 5 }; },
      (l) => { l['retry'].backoffSeconds = { min: 0, max: 10, default: 5 }; },
      (l) => { l['minSeverity'] = { values: 'warning', default: 'warning' }; },
      (l) => { l['minSeverity'] = { values: [], default: 'warning' }; },
      (l) => { l['minSeverity'] = { values: ['info', 'debug'], default: 'info' }; },
      (l) => { l['minSeverity'] = { values: ['warning'], default: 'critical' }; },
      (l) => { l['minSeverity'] = { values: ['warning'], default: '__proto__' }; },
    ];
    cases.forEach((edit, i) => expect(decodeChannelCatalog(mutate(edit)), `case ${i}`).toBeNull());
  });

  it('an unknown severity word is dropped and the known ones stay in the PAGE order, not the answer order', () => {
    const w = catalogWire();
    w.limits.minSeverity = { values: ['critical', 'info', 'warning'], default: 'critical' };
    const cat = decodeChannelCatalog(w)!;
    expect(cat.limits.minSeverities).toEqual(['warning', 'critical']);
    expect(cat.limits.defaultMinSeverity).toBe('critical');
  });

  it('a field of the wrong shape drops its KIND only', () => {
    const wrong: unknown[] = [
      null, 3, 'url', [], { name: 'url' }, { name: 'url', secret: 'no', required: false }, { name: 'URL', secret: false, required: false },
      { name: '1url', secret: false, required: false }, { name: 'a-b', secret: false, required: false }, { name: 'a'.repeat(65), secret: false, required: false },
      { name: 'url', secret: false, required: false, minLength: '3' }, { name: 'url', secret: false, required: false, maxLength: -1 },
      { name: 'url', secret: false, required: false, maxLength: 1.5 }, { name: 'url', secret: false, required: false, hosts: 'a.example' },
      { name: 'url', secret: false, required: false, hosts: ['a b'] }, { name: 'url', secret: false, required: false, hosts: ['<img>'] },
      { name: 'url', secret: false, required: false, hosts: ['A.EXAMPLE'] }, { name: 'url', secret: false, required: false, hosts: [1] },
      { name: 'url', secret: false, required: false, hosts: Array(33).fill('a.example') },
    ];
    for (const f of wrong) {
      const cat = decodeChannelCatalog(withKinds([kind('bad', [f as ChannelFieldWire]), kind('good', [field({ name: 'url' })])]))!;
      expect(cat.kinds.map((k) => k.kind), JSON.stringify(f)).toEqual(['good']);
    }
  });

  it('a kind of the wrong shape is dropped: bad id, bad label, no fields, fields not an array', () => {
    const good = kind('good', [field({ name: 'url' })]);
    const dropped: unknown[] = [
      kind('Bad', [field({ name: 'url' })]), kind('a b', [field({ name: 'url' })]), kind('', [field({ name: 'url' })]),
      kind('a'.repeat(65), [field({ name: 'url' })]), kind('x', [field({ name: 'url' })], { label: '' }),
      kind('x', [field({ name: 'url' })], { label: 'x'.repeat(65) }), kind('x', [field({ name: 'url' })], { label: 'a\nb' }),
      kind('x', [field({ name: 'url' })], { label: 'a\u202eb' as string }) /* bidi override is not a C0/C1 control: see below */,
      kind('x', []), { ...kind('x', []), fields: 'url' }, { ...kind('x', []), fields: {} }, { kind: 'x', label: 'X' },
    ];
    const cat = decodeChannelCatalog(withKinds([...(dropped as ChannelKindWire[]), good]))!;
    // the kind with the bidi label is kept and its label is stripped of the override (S7c-3, N-2)
    expect(cat.kinds.map((k) => k.kind)).toEqual(['x', 'good']);
    expect(cat.kinds[0].label).toBe('ab');
  });

  it('duplicate kinds: the first one wins and the later one never replaces it', () => {
    const first = kind('dup', [field({ name: 'one' })], { label: 'First' });
    const second = kind('dup', [field({ name: 'two' })], { label: 'Second' });
    const cat = decodeChannelCatalog(withKinds([first, second, kind('other', [field({ name: 'url' })])]))!;
    expect(cat.kinds.map((k) => [k.kind, k.label])).toEqual([['dup', 'First'], ['other', 'OTHER']]);
  });

  it('a duplicate field name drops the kind; the same name in two different kinds is fine', () => {
    const cat = decodeChannelCatalog(
      withKinds([kind('a', [field({ name: 'url' }), field({ name: 'url', secret: true })]), kind('b', [field({ name: 'url' })]), kind('c', [field({ name: 'url' })])]),
    )!;
    expect(cat.kinds.map((k) => k.kind)).toEqual(['b', 'c']);
  });
});

describe('QA: secret fields', () => {
  it('whatever the answer names, a secret is a password input, has no default and no select options', () => {
    for (const input of ['text', 'url', 'textarea', 'select', 'password', 'checkbox', 'file', '__proto__', 7, null]) {
      const cat = decodeChannelCatalog(
        withKinds([kind('k', [field({ name: 's', secret: true, required: true, input: input as string, defaultValue: 'LEAK-ME', options: ['a', 'b'] })])]),
      )!;
      const f = cat.kinds[0].fields[0];
      expect(f.input, String(input)).toBe('password');
      expect(f.defaultValue, String(input)).toBeUndefined();
      expect(f.options, String(input)).toBeUndefined();
    }
  });

  it('a plain field named like a secret ("secret") is never masked on its own: only the flag decides', () => {
    const f = decodeChannelCatalog(withKinds([kind('k', [field({ name: 'secret', secret: false, input: 'password' })])]))!.kinds[0].fields[0];
    expect(f.input).toBe('text');
  });

  it('secret: "true" (string), 1 or null is not a boolean, so the kind is dropped, not read as plain', () => {
    for (const secret of ['true', 1, null, undefined, {}, []]) {
      const cat = decodeChannelCatalog(withKinds([kind('k', [{ name: 's', secret, required: true, input: 'text' } as unknown as ChannelFieldWire]), kind('ok', [field({ name: 'url' })])]))!;
      expect(cat.kinds.map((k) => k.kind), String(secret)).toEqual(['ok']);
    }
  });

  it('a placeholder on a secret field is allowed (a format example), a default is not', () => {
    const f = decodeChannelCatalog(withKinds([kind('k', [field({ name: 's', secret: true, placeholder: 'xoxb-…', defaultValue: 'real' })])]))!.kinds[0].fields[0];
    expect(f.placeholder).toBe('xoxb-…');
    expect(f.defaultValue).toBeUndefined();
  });
});

describe('QA: documentation links', () => {
  const link = (docsUrl: unknown) => decodeChannelCatalog(withKinds([kind('k', [field({ name: 'url' })], { docsUrl: docsUrl as string })]))!.kinds[0].docsUrl;

  it('refuses every non-https or odd address', () => {
    const refused = [
      'javascript:alert(1)', 'JaVaScRiPt:alert(1)', ' javascript:alert(1)', 'javascript://x.example/%0aalert(1)', 'data:text/html,<script>alert(1)</script>',
      'vbscript:x', 'file:///etc/passwd', 'blob:https://x.example/uuid', 'about:blank', 'http://x.example/', 'HTTP://x.example/', 'ftp://x.example/',
      '//x.example/docs', '/docs', 'x.example/docs', 'https://', 'https://user@x.example/', 'https://user:pw@x.example/',
      'https://x.example/\n', 'https://x.example/\t', 'https://x.example/\u0000', 'https://' + 'a'.repeat(600) + '.example/', '', ' ', 3, {}, [], true, null, undefined,
    ];
    for (const r of refused) expect(link(r), String(r)).toBeNull();
  });

  it('keeps an https link as sent (the browser sanitises the href; rel and target are the template\'s)', () => {
    for (const ok of ['https://docs.example.org/x?y=1#z', 'HTTPS://DOCS.example.org/', 'https://xn--e1afmkfd.example/', 'https://[2001:db8::1]/x']) {
      expect(link(ok), ok).toBe(ok);
    }
  });
});

describe('QA: text the server controls stays a plain string (the markup guard is the sink, not the decoder)', () => {
  it('a label with markup is kept verbatim (escaping is the renderer\'s job) and a label over 64 characters is not', () => {
    const cat = decodeChannelCatalog(withKinds([kind('k', [field({ name: 'url', placeholder: '<img src=x onerror=alert(1)>' })], { label: '<img src=x onerror=alert(1)>' })]))!;
    expect(cat.kinds[0].label).toBe('<img src=x onerror=alert(1)>');
    expect(cat.kinds[0].fields[0].placeholder).toBe('<img src=x onerror=alert(1)>');
  });

  it('a placeholder or a default with a control character is dropped (the field stays)', () => {
    const f = decodeChannelCatalog(withKinds([kind('k', [field({ name: 'url', placeholder: 'a\nb', defaultValue: 'a\u0000b' })])]))!.kinds[0].fields[0];
    expect(f.placeholder).toBeUndefined();
    expect(f.defaultValue).toBeUndefined();
  });
});

describe('QA: host and path rules', () => {
  const hostField = (extra: Partial<ChannelFieldWire> = {}) =>
    decodeChannelCatalog(withKinds([kind('k', [field({ name: 'url', hosts: ['hooks.example.org'], pathPrefix: '/services/', ...extra })])]))!.kinds[0].fields[0];

  it('a host rule is an exact host name: a suffix, a prefix, a subdomain and a trailing-dot trick are refused', () => {
    const f = hostField();
    for (const url of [
      'https://evilhooks.example.org/services/x', 'https://hooks.example.org.evil.example/services/x', 'https://x.hooks.example.org/services/x',
      'https://hooks.example.org@evil.example/services/x', 'https://evil.example/https://hooks.example.org/services/x',
    ]) {
      expect(checkField(f, url)?.key, url).toMatch(/channels\.rule\.(host|https)/);
    }
    expect(checkField(f, 'https://HOOKS.example.org/services/x')).toBeNull();
    expect(checkField(f, 'https://hooks.example.org:443/services/x')).toBeNull();
  });

  it('a path prefix that does not start with a slash is ignored: the host rule stays and no path is demanded (QA: survivor Q06)', () => {
    const f = hostField({ pathPrefix: 'services/' });
    const rule = (f.rules ?? []).find((r) => r.type === 'host')!;
    expect(rule.type === 'host' && rule.pathPrefix).toBeUndefined();
    expect(checkField(f, 'https://hooks.example.org/anything')).toBeNull();
  });
});

describe('QA: regular expressions from the server are TEXT, never run (S7c-5)', () => {
  const withPattern = (pattern: unknown) =>
    decodeChannelCatalog(withKinds([kind('k', [field({ name: 'url', pattern: pattern as string })])]))!.kinds[0].fields[0];

  afterEach(() => spy?.restore());
  let spy: RegExpSpy | undefined;

  it('a non-string, empty or over-long pattern is dropped without throwing (the field stays, with no pattern text)', () => {
    for (const p of ['', 5, {}, [], null, 'a'.repeat(257)]) {
      const f = withPattern(p);
      expect(f.pattern, String(p)).toBeUndefined();
      expect(f.name).toBe('url');
    }
  });

  it('a pattern with a control or bidi character is dropped (it would be drawn), whatever else is in it', () => {
    const raw = (code: number): string => `^a${String.fromCharCode(code)}$`;
    for (const p of [raw(10), raw(0), raw(0x202e), raw(0x200b), raw(0x2066), raw(0x7f)]) {
      expect(withPattern(p).pattern, JSON.stringify(p)).toBeUndefined();
    }
  });

  it('every hostile pattern of the three review rounds (and the malformed ones) is kept as the server\'s own text and NO expression is built from it', () => {
    spy = spyOnRegExp();
    try {
      const t = now();
      for (const p of HOSTILE_PATTERNS) {
        const f = withPattern(p);
        expect(f.pattern?.text, p).toBe(p);
        expect(f.rules ?? [], p).toEqual([]);
        // the hostile values of the reviews, run through every rule of the page: no rule exists for a pattern
        for (const v of ['a'.repeat(1000), 'a'.repeat(1000) + 'b', 'a'.repeat(1000) + '!', 'a'.repeat(30) + '!', '', ' ']) {
          expect(checkField(f, v), `${p} on a ${v.length}-character value`).toBeNull();
        }
      }
      // decoding the whole recorded catalog and checking every field of every kind with a hostile value builds nothing either
      const catalog = decodeChannelCatalog(withKinds([kind('k', HOSTILE_PATTERNS.map((p, i) => field({ name: `f${i}`, pattern: p })))]))!;
      for (const f of catalog.kinds[0].fields) checkField(f, 'a'.repeat(1024));
      expect(now() - t, 'never executed: instant').toBeLessThan(1000);
      // the whole pattern, or a distinctive piece of one (an escaped or trimmed copy would still carry it)
      const pieces = ['a{1000}', 'a{0,100}', '(unclosed', '(a+)+', '(a*)*', '(?=a)', '(a)\\1', '(.*?)*', '\\S{1000}'];
      const seen = spy.sources.filter((s) => HOSTILE_PATTERNS.includes(s) || pieces.some((piece) => s.includes(piece)));
      expect(seen, 'no expression built from catalog data').toEqual([]);
    } finally {
      spy.restore();
    }
  });

  it('the spy itself sees a RegExp that is built from such a text (the instrument is not blind)', () => {
    spy = spyOnRegExp();
    try {
      const p = HOSTILE_PATTERNS[3];
      const viaNew = new RegExp(p);
      const viaCall = RegExp(p);
      expect(viaNew.source).toBe(p);
      expect(viaCall.source).toBe(p);
      expect(spy.sources.filter((s) => s === p).length).toBe(2);
      expect(viaNew instanceof RegExp).toBe(true);
    } finally {
      spy.restore();
    }
    // restored: a later expression is not recorded and is the real constructor again
    const before = spy.sources.length;
    expect(new RegExp('x').test('x')).toBe(true);
    expect(spy.sources.length).toBe(before);
  });

  it('the golden catalog\'s own patterns are text too: no expression is built from any of the 11', () => {
    spy = spyOnRegExp();
    try {
      const catalog = decodeChannelCatalog(catalogWire())!;
      let seen = 0;
      for (const k of catalog.kinds) {
        for (const f of k.fields) {
          if (f.pattern) seen++;
          checkField(f, 'AC' + '0'.repeat(32));
        }
      }
      expect(seen).toBe(11);
      const goldenPatterns = catalogWire().kinds.flatMap((k) => k.fields.flatMap((f) => (f.pattern ? [f.pattern] : [])));
      expect(spy.sources.filter((s) => goldenPatterns.includes(s))).toEqual([]);
    } finally {
      spy.restore();
    }
  });
});

describe('QA: size of the document', () => {
  it('256 distinct kinds (the bound) decode; one more refuses the whole answer before any kind is read (QA-3)', () => {
    const kinds: ChannelKindWire[] = [];
    for (let i = 0; i < 256; i++) kinds.push(kind(`k${i}`, [field({ name: 'url' }), field({ name: 'token', secret: true })]));
    expect(decodeChannelCatalog(withKinds(kinds))?.kinds.length).toBe(256);
    kinds.push(kind('k256', [field({ name: 'url' })]));
    expect(decodeChannelCatalog(withKinds(kinds))).toBeNull();
  });

  it('a kind of 64 fields (the bound) decodes; 65 drops the kind (QA-3)', () => {
    const fields = (n: number): ChannelFieldWire[] => Array.from({ length: n }, (_, i) => field({ name: `f${i}` }));
    expect(decodeChannelCatalog(withKinds([kind('a', fields(64))]))?.kinds[0].fields.length).toBe(64);
    expect(decodeChannelCatalog(withKinds([kind('a', fields(65)), kind('b', fields(1))]))?.kinds.map((k) => k.kind)).toEqual(['b']);
  });

  it('a document of 200,000 kinds and a kind of 200,000 fields are refused at once, not scanned (QA-3: the scan was quadratic, 5,000 of each took about 0.4 s)', () => {
    const kinds: ChannelKindWire[] = [];
    for (let i = 0; i < 200000; i++) kinds.push(kind(`k${i}`, [field({ name: 'url' })]));
    let t = now();
    expect(decodeChannelCatalog(withKinds(kinds))).toBeNull();
    expect(now() - t).toBeLessThan(250);
    const fields: ChannelFieldWire[] = [];
    for (let i = 0; i < 200000; i++) fields.push(field({ name: `f${i}` }));
    t = now();
    expect(decodeChannelCatalog(withKinds([kind('big', fields), kind('ok', [field({ name: 'url' })])]))?.kinds.map((k) => k.kind)).toEqual(['ok']);
    expect(now() - t).toBeLessThan(250);
  });

  it('WHY the decoder refuses the name: the form\'s tables are plain objects, so a field named constructor reads an inherited function (QA-1)', () => {
    const spec: ChannelKindSpec = {
      kind: 'a', label: 'A', icon: 'notification', docsUrl: null, help: false,
      fields: [{ name: 'constructor', secret: false, required: false, input: 'text' }],
    };
    const limits = decodeChannelCatalog(catalogWire())!.limits;
    // an edit of a channel whose stored config has no such field: the value is Object, not a string
    const edit = { ...apiChannel('slack'), kind: 'a', config: {} };
    expect(typeof initialFormValues(spec, edit, limits).values['constructor']).toBe('function');
    expect(() => validateForm(spec, edit, initialFormValues(spec, edit, limits), limits)).toThrow(TypeError);
    // and a create: the field has no issue, yet the issue table answers with a function for it
    const create = validateForm(spec, null, initialFormValues(spec, null, limits), limits);
    expect(create.blocking).toBe(false);
    expect(typeof create.fields['constructor']).toBe('function');
  });

  it('the form rules never see a field named like a member of Object.prototype: the kind is not offered (QA-1)', () => {
    const cat = decodeChannelCatalog(withKinds([kind('a', [field({ name: 'constructor' }), field({ name: 'url' })]), kind('b', [field({ name: 'url' })])]))!;
    const a = findKind(cat, 'a');
    if (a) {
      // were the kind offered, an edit of a channel whose config lacks the field would have read Object.prototype.constructor
      const form = initialFormValues(a, { ...apiChannel('slack'), kind: 'a', config: {} }, cat.limits);
      expect(typeof form.values['constructor']).toBe('string');
      expect(() => validateForm(a, { ...apiChannel('slack'), kind: 'a', config: {} }, form, cat.limits)).not.toThrow();
    }
    expect(a).toBeNull();
  });

  it('deep nesting inside an ignored member does not matter (members the decoder does not read are never walked)', () => {
    let deep: unknown = 'x';
    for (let i = 0; i < 5000; i++) deep = [deep];
    const w = catalogWire() as unknown as Record<string, unknown>;
    w['unused'] = deep;
    (w['kinds'] as Record<string, unknown>[])[0]['extra'] = deep;
    expect(decodeChannelCatalog(w)).not.toBeNull();
  });

  it('a member that is a getter-less proxy-like frozen object is read the same (frozen answer)', () => {
    const frozen = Object.freeze(JSON.parse(JSON.stringify(catalogWire())));
    expect(decodeChannelCatalog(frozen)?.kinds.length).toBe(14);
  });
});
