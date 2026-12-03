import { decodeChannelCatalog, findKind } from './channel-kind-catalog';
import { ChannelFieldWire, ChannelKindWire } from './notification-channel.model';
import { catalogWire } from '../../features/notification-channels/testing/channel-fixtures.testing';

/**
 * VEZHA-208 S7c-3 (note N-2 of S7c-2 QA): bidirectional formatting characters in the catalog's TEXT. A label with an
 * unterminated right-to-left override reorders what is drawn after it; the DISPLAY texts (label, placeholder, default)
 * are stripped of them, and a text that is compared or sent (option, host, path prefix, field and kind names) is refused
 * when it holds one, so nothing a user would submit is ever changed behind their back.
 *
 * Planted failures: drop the strip on the label (the label case), on the placeholder or default (their cases); strip an
 * option instead of refusing it (the option case); leave one of the characters out of the class (the sweep).
 */
const RLO = '\u202e';
const BIDI_SAMPLE = [
  '\u061c', '\u200b', '\u200c', '\u200d', '\u200e', '\u200f',
  '\u202a', '\u202b', '\u202c', '\u202d', '\u202e',
  '\u2060', '\u2061', '\u2062', '\u2063', '\u2064',
  '\u2066', '\u2067', '\u2068', '\u2069', '\ufeff',
];

const field = (over: Partial<ChannelFieldWire> & { name: string }): ChannelFieldWire => ({ secret: false, required: false, input: 'text', ...over });
const kind = (id: string, fields: ChannelFieldWire[], over: Partial<ChannelKindWire> = {}): ChannelKindWire => ({
  kind: id,
  label: id.toUpperCase(),
  docsUrl: null,
  raisesIncident: false,
  fields,
  ...over,
});
const decode = (k: ChannelKindWire, other: ChannelKindWire[] = []) => decodeChannelCatalog({ ...catalogWire(), kinds: [k, ...other] });

describe('bidi controls in the catalog text (S7c-3, N-2)', () => {
  it('a label loses every one of them, whatever its place (the sweep over all 21 characters)', () => {
    for (const c of BIDI_SAMPLE) {
      const cat = decode(kind('k', [field({ name: 'url' })], { label: `Pa${c}ger${c}Duty${c}` }))!;
      expect(cat.kinds[0].label, `U+${c.codePointAt(0)!.toString(16)}`).toBe('PagerDuty');
    }
  });

  it('an unterminated override at the front of a label is gone: what is drawn is the plain name', () => {
    const cat = decode(kind('k', [field({ name: 'url' })], { label: `${RLO}Slack` }))!;
    expect(cat.kinds[0].label).toBe('Slack');
    expect(findKind(cat, 'k')!.label).not.toContain(RLO);
  });

  it('a label that is nothing but such characters is no label: the kind is not offered', () => {
    const cat = decode(kind('only', [field({ name: 'url' })], { label: `${RLO}\u200b` }), [kind('ok', [field({ name: 'url' })])])!;
    expect(cat.kinds.map((k) => k.kind)).toEqual(['ok']);
  });

  it('the length bound counts what is shown: 64 characters plus an override pass, 65 do not', () => {
    expect(decode(kind('k', [field({ name: 'url' })], { label: `${'a'.repeat(64)}${RLO}` }))!.kinds[0].label).toBe('a'.repeat(64));
    expect(decode(kind('k', [field({ name: 'url' })], { label: `${'a'.repeat(65)}${RLO}` }))).toBeNull();
  });

  it('a placeholder and a default are stripped too (they are drawn in the input)', () => {
    const cat = decode(kind('k', [field({ name: 'url', placeholder: `x${RLO}y`, defaultValue: `d${RLO}e` })]))!;
    const f = cat.kinds[0].fields[0];
    expect(f.placeholder).toBe('xy');
    expect(f.defaultValue).toBe('de');
  });

  it('the plain control-character rule is unchanged: a label with a newline is still refused whole', () => {
    expect(decode(kind('k', [field({ name: 'url' })], { label: 'a\nb' }))).toBeNull();
  });

  it('a text that is COMPARED OR SENT is refused, not stripped: an option, a host, a path prefix', () => {
    // a select whose option holds one cannot be drawn with a changed value: it becomes a plain text field, no options
    const withOption = decode(kind('k', [field({ name: 'mode', input: 'select', options: [`a${RLO}b`, 'c'] })]))!;
    expect(withOption.kinds[0].fields[0].input).toBe('text');
    expect(withOption.kinds[0].fields[0].options).toBeUndefined();
    const withHost = decode(kind('bad', [field({ name: 'url', hosts: [`hooks.example.org${RLO}`] })]), [kind('ok', [field({ name: 'url' })])])!;
    expect(withHost.kinds.map((k) => k.kind)).toEqual(['ok']);
    const withPath = decode(kind('k', [field({ name: 'url', hosts: ['hooks.example.org'], pathPrefix: `/a${RLO}b` })]))!;
    expect(withPath.kinds[0].fields[0].rules?.some((r) => r.type === 'host' && r.pathPrefix !== undefined)).toBe(false);
  });

  it('the recorded golden labels are unchanged by the strip (14 labels, none has such a character)', () => {
    const cat = decodeChannelCatalog(catalogWire())!;
    const wire = catalogWire();
    expect(cat.kinds.map((k) => k.label)).toEqual(wire.kinds.map((k) => k.label));
  });
});
