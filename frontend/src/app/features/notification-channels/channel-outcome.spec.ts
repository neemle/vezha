import en from '../../../../public/assets/i18n/en.json';
import { DELIVERY_OUTCOMES } from '../../core/models/notification-channel.model';
import {
  isKnownOutcome,
  outcomeColor,
  outcomeKey,
  outcomeRetryable,
  plainServerText,
  statusClassText,
} from './channel-outcome';

/**
 * VEZHA-208 S7c: how outcome words and server text are shown. The retryable table is the server's
 * `ChannelErrorKind::row` (rust-backend/crates/vezha-application/src/notification.rs, S7a): a test
 * send carries no `retryable`, so the page derives it from the word.
 */
describe('channel outcomes', () => {
  const SERVER_ROWS: [string, boolean][] = [
    ['invalid_config', false],
    ['blocked', false],
    ['unauthorized', false],
    ['rejected', false],
    ['redirected', false],
    ['response_too_large', false],
    ['rate_limited', true],
    ['unavailable', true],
    ['network', true],
    ['timeout', true],
    ['not_wired', false],
  ];

  it('knows the eleven failure words of the server and the four non-failure words, with the server\'s retryable flag', () => {
    for (const [word, retryable] of SERVER_ROWS) {
      expect(isKnownOutcome(word), word).toBe(true);
      expect(outcomeRetryable(word), word).toBe(retryable);
    }
    for (const word of ['delivered', 'skipped_disabled', 'skipped_severity', 'skipped_missing']) {
      expect(isKnownOutcome(word), word).toBe(true);
      expect(outcomeRetryable(word), word).toBe(false);
    }
    expect(Object.keys(DELIVERY_OUTCOMES).length).toBe(15);
  });

  it('retries exactly the four transient classes (a retry of the others cannot help)', () => {
    expect(Object.entries(DELIVERY_OUTCOMES).filter(([, v]) => v.retryable).map(([k]) => k).sort()).toEqual([
      'network', 'rate_limited', 'timeout', 'unavailable',
    ]);
  });

  it('has an en.json text for every known word and for "other"', () => {
    const texts = (en as { channels: { outcome: Record<string, string> } }).channels.outcome;
    for (const word of Object.keys(DELIVERY_OUTCOMES)) expect(texts[word], word).toBeTruthy();
    expect(texts['other']).toBeTruthy();
    expect(Object.keys(texts).sort()).toEqual([...Object.keys(DELIVERY_OUTCOMES), 'other'].sort());
  });

  it('maps a word to its key, and an unknown word (or a prototype name) to "other"', () => {
    expect(outcomeKey('timeout')).toBe('channels.outcome.timeout');
    expect(outcomeKey('something_new')).toBe('channels.outcome.other');
    expect(outcomeKey('')).toBe('channels.outcome.other');
    expect(outcomeKey('__proto__')).toBe('channels.outcome.other');
    expect(outcomeKey('constructor')).toBe('channels.outcome.other');
    expect(outcomeRetryable('toString')).toBe(false);
  });

  it('colours delivered green, skips grey, transient failures orange, permanent ones red, unknown grey', () => {
    expect(outcomeColor('delivered')).toBe('green');
    expect(outcomeColor('skipped_disabled')).toBe('default');
    expect(outcomeColor('timeout')).toBe('orange');
    expect(outcomeColor('unauthorized')).toBe('red');
    expect(outcomeColor('mystery')).toBe('default');
  });

  describe('statusClassText', () => {
    it('shows 1xx to 5xx and nothing else', () => {
      expect(statusClassText(2)).toBe('2xx');
      expect(statusClassText(5)).toBe('5xx');
      for (const v of [0, 6, -1, 2.5, null, undefined, Number.NaN]) expect(statusClassText(v), String(v)).toBeNull();
    });
  });

  describe('plainServerText', () => {
    it('blanks control characters and trims', () => {
      expect(plainServerText('a\u0000b\nc\u007fd\u0085e')).toBe('a b c d e');
      expect(plainServerText('  hi  ')).toBe('hi');
    });

    it('bounds the length by characters, not UTF-16 units', () => {
      expect(Array.from(plainServerText('x'.repeat(500))).length).toBe(200);
      expect(Array.from(plainServerText('😀'.repeat(300), 10)).length).toBe(10);
    });

    it('answers "" for anything that is not text', () => {
      for (const v of [null, undefined]) expect(plainServerText(v)).toBe('');
      expect(plainServerText(42 as unknown as string)).toBe('');
    });

    it('drops the bidirectional formatting characters: an override cannot show txt.exe as exe.txt (S7c QA)', () => {
      expect(plainServerText('evil\u202etxt.exe')).toBe('eviltxt.exe');
      expect(plainServerText('a\u202ab\u202bc\u202cd\u202ee\u2066f\u2067g\u2068h\u2069i\u200ej\u200fk\u061cl')).toBe('abcdefghijkl');
      expect(plainServerText('\u202e' + 'x'.repeat(300), 5)).toBe('xxxxx'); // the bound counts what is kept
    });

    it('does not change markup (the template escapes it; the text is shown as it is)', () => {
      expect(plainServerText('<b>x</b>')).toBe('<b>x</b>');
    });
  });
});
