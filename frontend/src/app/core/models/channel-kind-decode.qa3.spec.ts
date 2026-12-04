import { decodeChannelCatalog } from './channel-kind-catalog';
import { catalogWire } from '../../features/notification-channels/testing/channel-fixtures.testing';

/**
 * VEZHA-208 S7c-3 QA: the bidi and format characters of the decoder (N-2), tried one code point at a time. Every character
 * here is built with `String.fromCodePoint`: this file holds no raw invisible character.
 */
describe('catalog decoder: format and bidi characters (VEZHA-208 S7c-3 QA)', () => {
  type Wire = ReturnType<typeof catalogWire>;

  function oneKind(field: Record<string, unknown>, kind: Record<string, unknown> = {}): Wire {
    const wire = catalogWire();
    wire.kinds = [
      { kind: 'zz', label: 'Zz', docsUrl: null, raisesIncident: false, fields: [{ name: 'f', secret: false, required: false, input: 'text', ...field }], ...kind },
    ] as unknown as Wire['kinds'];
    return wire;
  }
  const decodedField = (wire: Wire): Record<string, unknown> | undefined =>
    decodeChannelCatalog(wire)?.kinds[0]?.fields[0] as unknown as Record<string, unknown> | undefined;

  /** The characters a bidi-aware renderer treats as controls, plus the zero-width ones the page strips. */
  const STRIPPED: number[] = [];
  for (let cp = 0; cp <= 0xffff; cp++) {
    if (/\p{Bidi_Control}/u.test(String.fromCodePoint(cp))) STRIPPED.push(cp);
  }
  for (const cp of [0x200b, 0x200c, 0x200d, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xfeff]) if (!STRIPPED.includes(cp)) STRIPPED.push(cp);
  const hex = (cp: number): string => 'U+' + cp.toString(16).toUpperCase().padStart(4, '0');

  it('the set under test is the 12 Unicode bidi controls plus the 9 zero-width and invisible ones', () => {
    expect(STRIPPED.filter((cp) => /\p{Bidi_Control}/u.test(String.fromCodePoint(cp))).length).toBe(12);
    expect(STRIPPED.length).toBeGreaterThanOrEqual(20);
  });

  for (const cp of STRIPPED) {
    const ch = String.fromCodePoint(cp);
    it(`${hex(cp)} is stripped from a label, a placeholder and a default (display texts)`, () => {
      const wire = oneKind({ placeholder: `ab${ch}cd`, defaultValue: `x${ch}y` }, { label: `Sl${ch}ack` });
      const kind = decodeChannelCatalog(wire)!.kinds[0];
      expect(kind.label).toBe('Slack');
      expect(kind.fields[0].placeholder).toBe('abcd');
      expect(kind.fields[0].defaultValue).toBe('xy');
    });

    it(`${hex(cp)} makes a text that is compared or sent unusable: an option list, a host, a path prefix, a link, a kind id, a field name`, () => {
      // options: the select is not drawn as a select (the kind survives with a text input)
      const select = decodedField(oneKind({ input: 'select', options: ['a', `b${ch}`] }));
      expect(select?.['options']).toBeUndefined();
      expect(select?.['input']).toBe('text');
      // a host with the character: the field, so the kind, is dropped
      expect(decodeChannelCatalog(oneKind({ hosts: [`ho${ch}st.example.org`] }))).toBeNull();
      // a path prefix with it: no prefix is kept (never a prefix with an invisible character in it)
      const prefixed = decodedField(oneKind({ hosts: ['host.example.org'], pathPrefix: `/a${ch}b/` }));
      expect(JSON.stringify(prefixed?.['rules'] ?? [])).not.toContain('pathPrefix');
      // a link
      expect(decodeChannelCatalog(oneKind({}, { docsUrl: `https://docs.example.org/a${ch}b` }))!.kinds[0].docsUrl).toBeNull();
      // names
      expect(decodeChannelCatalog(oneKind({}, { kind: `z${ch}z` }))).toBeNull();
      expect(decodeChannelCatalog(oneKind({ name: `f${ch}f` }))).toBeNull();
    });
  }

  it('a label that is nothing but invisible characters leaves nothing, and the kind is dropped (not offered with an empty name)', () => {
    const all = STRIPPED.map((cp) => String.fromCodePoint(cp)).join('');
    expect(decodeChannelCatalog(oneKind({}, { label: all }))).toBeNull();
  });

  it('INFORMATIONAL: the format characters (category Cf) the page does NOT strip from a label; none of them reorders text', () => {
    const survivors: string[] = [];
    for (let cp = 0; cp <= 0xffff; cp++) {
      const ch = String.fromCodePoint(cp);
      if (!/\p{Cf}/u.test(ch) || STRIPPED.includes(cp)) continue;
      const label = decodeChannelCatalog(oneKind({}, { label: `a${ch}b` }))?.kinds[0]?.label;
      if (label === `a${ch}b`) survivors.push(hex(cp));
    }
    // soft hyphen, the Arabic number signs, Syriac abbreviation mark, Arabic pound mark, the Mongolian vowel separator, the
    // deprecated 206A-206F controls, the interlinear annotation marks: invisible or visible-but-harmless, none is a bidi control
    expect(survivors).toEqual([
      'U+00AD', 'U+0600', 'U+0601', 'U+0602', 'U+0603', 'U+0604', 'U+0605', 'U+06DD', 'U+070F', 'U+0890', 'U+0891', 'U+08E2', 'U+180E',
      'U+206A', 'U+206B', 'U+206C', 'U+206D', 'U+206E', 'U+206F', 'U+FFF9', 'U+FFFA', 'U+FFFB',
    ]);
  });

  it('INFORMATIONAL: a line separator (U+2028) in a label is kept as sent', () => {
    expect(decodeChannelCatalog(oneKind({}, { label: 'a' + String.fromCodePoint(0x2028) + 'b' }))!.kinds[0].label).toBe('a' + String.fromCodePoint(0x2028) + 'b');
  });
});
