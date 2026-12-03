import {
  MAX_PATTERN_SOURCE,
  MAX_PATTERN_VALUE_LENGTH,
  SLOW_PATTERN_MS,
  isSafePattern,
  isSwitchedOff,
  parseSafePattern,
  patternMatches,
} from './channel-pattern';
import { checkField, decodeChannelCatalog } from './channel-kind-catalog';
import { ChannelFieldWire, ChannelKindWire } from './notification-channel.model';
import { GOLDEN_CATALOG_WIRE, catalogWire } from '../../features/notification-channels/testing/channel-fixtures.testing';

/**
 * VEZHA-208 S7c-3 (QA-2): the page runs a catalog `pattern` only when it is in a small grammar, on a bounded value, with a
 * time breaker. The grammar is pinned here from both sides: what it accepts (the backend's golden patterns and the shapes
 * a validator would write) and what it refuses (nested quantifiers, lookaround, backreferences, flags, lazy and stacked
 * quantifiers, bounds), the two catastrophic patterns of the QA finding, and a fuzz that every accepted pattern is cheap.
 *
 * Planted failures (each turns a case red): accept `(`...`)*` (the nested-quantifier cases); accept `(?=`; accept `\1`;
 * drop the anchor test; raise the variable-quantifier bound to 3 (the "three variable" case); drop the value-length cap
 * (the long-value case); drop the time breaker (the breaker case); compile a refused pattern anyway (the hostile cases);
 * skip the golden loop.
 */

const now = (): number => (globalThis as unknown as { performance: { now(): number } }).performance.now();

describe('the safe pattern grammar (QA-2)', () => {
  describe('accepts', () => {
    const ACCEPTED = [
      '^[A-Za-z0-9_-]{1,64}$',
      '^[A-Za-z0-9]{32}$',
      '^AC[0-9a-fA-F]{32}$',
      '^abc$',
      '^a$',
      '^a*$',
      '^a+$',
      '^a?$',
      '^\\d+$',
      '^\\w+@\\w+$',
      '^\\+[1-9][0-9]{6,14}$',
      '^(\\+[1-9][0-9]{6,14}|MG[0-9a-fA-F]{32})$',
      '^![^\\s/?#\\\\]*:[^\\s/?#\\\\]*$',
      '^[a-z_]{1,100}$',
      '^(foo|bar|baz)$',
      '^x(a|b|c)y$',
      '^[^/]+$',
      '^[-a]$',
      '^[a-]$',
      '^.{3}$',
      '^a{0,3}b{2,}$',
      '^a\\.b$',
      '^a\\-b$',
      '^[\\w.-]+$',
      '^[\\]]$',
    ];
    for (const p of ACCEPTED) {
      it(`${p}`, () => {
        expect(isSafePattern(p)).toBe(true);
        expect(parseSafePattern(p)).toBeInstanceOf(RegExp);
      });
    }

    it('compiles without flags: a second test on the same expression gives the same answer (no sticky or global state)', () => {
      const re = parseSafePattern('^a$')!;
      expect(re.flags).toBe('');
      expect([re.test('a'), re.test('a'), re.test('a')]).toEqual([true, true, true]);
    });
  });

  describe('refuses', () => {
    const REFUSED: [string, string][] = [
      // the two catastrophic patterns of the QA finding, and their relatives
      ['^(a+)+$', 'nested quantifier (a quantified group)'],
      ['^(a*)*b$', 'nested quantifier'],
      ['^(a|a)*$', 'a quantified group of alternatives'],
      ['^(a|aa)+$', 'a quantified group of alternatives'],
      ['^(a+)?$', 'a quantified group'],
      ['^(a){2}$', 'a quantified group'],
      ['^([a-z]+)*$', 'nested quantifier'],
      ['^((a+))$', 'a nested group'],
      ['^(a)(b)$', 'two groups'],
      ['^((a)|b)$', 'a nested group'],
      // not in the grammar at all
      ['^(?=a)a$', 'a lookahead'],
      ['^(?!a)b$', 'a negative lookahead'],
      ['^(?<=a)b$', 'a lookbehind'],
      ['^(?:a)$', 'a non-capturing group'],
      ['^(?<n>a)$', 'a named group'],
      ['^(a)\\1$', 'a backreference'],
      ['^\\1$', 'a backreference'],
      ['^\\k<n>$', 'a named backreference'],
      ['^\\bword\\b$', 'a word boundary'],
      ['^\\x41$', 'a hex escape'],
      ['^\\u0041$', 'a unicode escape'],
      ['^\\p{L}+$', 'a property escape'],
      ['^\\0$', 'a null escape'],
      ['^a+?$', 'a lazy quantifier'],
      ['^a*?$', 'a lazy quantifier'],
      ['^a{2,3}?$', 'a lazy quantifier'],
      ['^a+*$', 'stacked quantifiers'],
      ['^a{2}{3}$', 'stacked quantifiers'],
      ['^a**$', 'stacked quantifiers'],
      ['^*a$', 'a quantifier with nothing before it'],
      ['^+$', 'a quantifier with nothing before it'],
      ['^a{$', 'a stray brace'],
      ['^a}$', 'a stray brace'],
      ['^a{,3}$', 'a quantifier with no minimum'],
      ['^a{3,2}$', 'a quantifier with min above max'],
      ['^a{1001}$', 'a repeat above the bound'],
      ['^a{1,1001}$', 'a repeat above the bound'],
      ['^a{99999}$', 'a repeat above the bound'],
      ['^a|b$', 'a top-level alternation'],
      ['^a$|^b$', 'a top-level alternation'],
      ['^(a|)$', 'an empty alternative'],
      ['^(|a)$', 'an empty alternative'],
      ['^()$', 'an empty group'],
      ['^(a$', 'an unclosed group'],
      ['^a)$', 'an unmatched parenthesis'],
      ['^[a$', 'an unclosed class'],
      ['^[]$', 'an empty class'],
      ['^[^]$', 'an empty negated class'],
      ['^[z-a]$', 'a reversed range'],
      ['^[\\s-a]$', 'a range with a class escape'],
      ['^[[a]$', 'a nested class bracket'],
      ['^a]$', 'a stray bracket'],
      ['^\\$', 'a dangling escape'],
      ['^a^b$', 'an anchor in the middle'],
      ['^a$b$', 'an anchor in the middle'],
      // anchors
      ['a$', 'no start anchor'],
      ['abc$', 'no start anchor (a longer body, so the anchors cannot be mistaken for the ends)'],
      ['xabc$', 'no start anchor'],
      ['^a', 'no end anchor'],
      ['^abc', 'no end anchor (a longer body)'],
      ['^abcx', 'no end anchor'],
      ['abc', 'no anchors'],
      ['abcde', 'no anchors (a longer body)'],
      ['^$', 'nothing between the anchors'],
      ['', 'empty'],
      ['^', 'only a caret'],
      // variable quantifiers: more than two
      ['^a*b*c*$', 'three variable quantifiers'],
      ['^a+b?c{1,2}$', 'three variable quantifiers'],
      ['^(a*|b*)c*$', 'three variable quantifiers across alternatives'],
    ];
    for (const [p, why] of REFUSED) {
      it(`${p}: ${why}`, () => {
        expect(isSafePattern(p)).toBe(false);
        expect(parseSafePattern(p)).toBeNull();
      });
    }

    it('not a string', () => {
      for (const v of [undefined, null, 5, {}, [], true, ['^a$']]) {
        expect(isSafePattern(v)).toBe(false);
        expect(parseSafePattern(v)).toBeNull();
      }
    });

    it('a pattern of exactly the source bound passes and one more atom of two characters does not (the atom count is not what stops it)', () => {
      const escaped = (n: number): string => `^${'\\.'.repeat(n)}$`; // two characters an atom
      expect(escaped(127).length).toBe(MAX_PATTERN_SOURCE);
      expect(isSafePattern(escaped(127))).toBe(true);
      expect(escaped(128).length).toBe(MAX_PATTERN_SOURCE + 2);
      expect(isSafePattern(escaped(128))).toBe(false); // 128 atoms is allowed: only the length refuses it
    });

    it('at most 128 atoms: 128 pass and 129 do not', () => {
      expect(isSafePattern(`^${'a'.repeat(128)}$`)).toBe(true);
      expect(isSafePattern(`^${'a'.repeat(129)}$`)).toBe(false);
    });

    it('at most 16 alternatives: 16 pass and 17 do not', () => {
      const alt = (n: number): string => `^(${Array.from({ length: n }, (_, i) => `a${i % 10}`).join('|')})$`;
      expect(isSafePattern(alt(16))).toBe(true);
      expect(isSafePattern(alt(17))).toBe(false);
    });

    it('the repeat bound is 1000: {1000} passes, {1001} does not', () => {
      expect(isSafePattern('^a{1000}$')).toBe(true);
      expect(isSafePattern('^a{0,1000}$')).toBe(true);
      expect(isSafePattern('^a{1001}$')).toBe(false);
    });

    it('two variable quantifiers pass, three do not; a fixed repeat is not variable', () => {
      expect(isSafePattern('^a*b*$')).toBe(true);
      expect(isSafePattern('^a*b*c*$')).toBe(false);
      expect(isSafePattern('^a{3}b{4}c{5}d*e*$')).toBe(true);
      expect(isSafePattern('^a{3,3}b{4}c{5}d*e*$')).toBe(true);
    });
  });
});

describe('the hostile patterns of the QA finding finish at once (QA-2)', () => {
  const field = (pattern: string): ChannelFieldWire => ({
    name: 'url',
    secret: false,
    required: false,
    input: 'text',
    pattern,
  });
  const decodeField = (pattern: string) => {
    const kind: ChannelKindWire = { kind: 'k', label: 'K', docsUrl: null, raisesIncident: false, fields: [field(pattern)] };
    return decodeChannelCatalog({ ...catalogWire(), kinds: [kind] })!.kinds[0].fields[0];
  };

  for (const [pattern, input] of [
    ['^(a+)+$', `${'a'.repeat(30)}!`],
    ['^(a*)*b$', 'a'.repeat(30)],
    ['^(a|a)*$', `${'a'.repeat(30)}!`],
    ['^(a|aa)+$', `${'a'.repeat(40)}!`],
    ['^([a-z]+)*$', `${'a'.repeat(40)}!`],
  ] as const) {
    it(`${pattern}: no pattern rule is built, no client error is shown, the check takes no time`, () => {
      const f = decodeField(pattern);
      expect((f.rules ?? []).some((r) => r.type === 'pattern')).toBe(false);
      const t = now();
      expect(checkField(f, input)).toBeNull(); // the server decides: nothing is said here
      expect(now() - t).toBeLessThan(50);
    });
  }

  it('an accepted pattern judges a value up to the length bound; a longer value is left to the server (the form says nothing about it)', () => {
    const f = decodeField('^[a-z]{1,5}$');
    expect(checkField(f, 'abc')).toBeNull();
    expect(checkField(f, 'abcdef')).toEqual({ key: 'channels.rule.pattern' });
    expect(checkField(f, 'a'.repeat(MAX_PATTERN_VALUE_LENGTH))).toEqual({ key: 'channels.rule.pattern' });
    expect(checkField(f, 'a'.repeat(MAX_PATTERN_VALUE_LENGTH + 1))).toBeNull();
  });

  it('a field whose only rule was a refused pattern keeps its other rules and has no rule of that kind', () => {
    const wire = catalogWire();
    const slack = wire.kinds.find((k) => k.kind === 'slack')!;
    const f = slack.fields[0];
    f.pattern = '^(a+)+$';
    const decoded = decodeChannelCatalog(wire)!.kinds.find((k) => k.kind === 'slack')!.fields[0];
    expect(decoded.rules?.some((r) => r.type === 'host' || r.type === 'https' || r.type === 'length')).toBe(true);
    expect(decoded.rules?.some((r) => r.type === 'pattern')).toBe(false);
  });
});

describe('the cost of an accepted pattern is bounded (QA-2)', () => {
  it('the golden matrix room_id (two unbounded repeats) takes well under a second on the worst 1024-character value', () => {
    const re = parseSafePattern('^![^\\s/?#\\\\]*:[^\\s/?#\\\\]*$')!;
    for (const value of [`!${':'.repeat(1022)}/`, `!${'a'.repeat(1022)}/`, `!${':'.repeat(1023)}`.slice(0, 1024) + '\\']) {
      const t = now();
      patternMatches(re, value);
      expect(now() - t).toBeLessThan(500);
    }
  });

  it('a value past the length bound is not run at all (it is left to the server) and the answer is "nothing to say"', () => {
    const re = parseSafePattern('^[a-z]{1,5}$')!;
    expect(patternMatches(re, 'a'.repeat(MAX_PATTERN_VALUE_LENGTH))).toBe(false); // at the bound it is run (and fails)
    expect(patternMatches(re, 'a'.repeat(MAX_PATTERN_VALUE_LENGTH + 1))).toBe(true); // past it it is not
  });

  it('the time breaker: an expression that took longer than the limit once is switched off and never run again', () => {
    const re = parseSafePattern('^[a-z]+$')!;
    let clock = 0;
    const slowClock = (): number => (clock += SLOW_PATTERN_MS + 1);
    expect(patternMatches(re, '12345', slowClock)).toBe(false); // this run says the truth (no match) ...
    expect(isSwitchedOff(re)).toBe(true); // ... and is the last one
    expect(patternMatches(re, '12345')).toBe(true); // switched off: nothing to say
  });

  it('a run inside the limit does not switch it off', () => {
    const re = parseSafePattern('^[a-z]+$')!;
    let clock = 0;
    const fastClock = (): number => (clock += SLOW_PATTERN_MS);
    expect(patternMatches(re, 'abc', fastClock)).toBe(true);
    expect(isSwitchedOff(re)).toBe(false);
    expect(patternMatches(re, '123')).toBe(false);
  });

  it('FUZZ: every pattern of a random mix of the grammar\'s pieces that the screen accepts is cheap on a hostile 1024-character value', () => {
    // a deterministic generator (no Math.random: a failure must be reproducible)
    let seed = 20261203;
    const rnd = (n: number): number => {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      return seed % n;
    };
    const ATOMS = ['a', 'b', '.', '\\d', '\\w', '\\s', '[a-z]', '[^a]', '[a-c0-9_]', '\\.', 'x', '[\\w-]'];
    const QUANTS = ['', '', '', '*', '+', '?', '{2}', '{1,5}', '{0,40}', '{3,}', '{1000}', '{0,1000}'];
    const HOSTILE = [`${'a'.repeat(1023)}!`, 'a'.repeat(1024), `${'ab'.repeat(511)}!`, `${'a'.repeat(512)}${'b'.repeat(511)}!`, `${'1 '.repeat(511)}!`];
    let accepted = 0;
    let refused = 0;
    let worst = 0;
    for (let n = 0; n < 4000; n++) {
      const parts: string[] = [];
      const count = 1 + rnd(5);
      for (let i = 0; i < count; i++) parts.push(ATOMS[rnd(ATOMS.length)] + QUANTS[rnd(QUANTS.length)]);
      let body = parts.join('');
      if (rnd(4) === 0) body = `(${body}|${ATOMS[rnd(ATOMS.length)]}${QUANTS[rnd(QUANTS.length)]})`;
      const source = `^${body}$`;
      const re = parseSafePattern(source);
      if (re === null) {
        refused += 1;
        continue;
      }
      accepted += 1;
      for (const value of HOSTILE) {
        const t = now();
        re.test(value);
        const spent = now() - t;
        worst = Math.max(worst, spent);
        expect(spent, `${source} on a ${value.length}-character value`).toBeLessThan(250);
      }
    }
    expect(accepted).toBeGreaterThan(500);
    expect(refused).toBeGreaterThan(100); // the fuzz does hit the refusals (three variable quantifiers)
    expect(worst).toBeLessThan(250);
  });
});

describe('the backend golden catalog fits the grammar (drift guard, QA-2)', () => {
  const golden = GOLDEN_CATALOG_WIRE as unknown as { kinds: { kind: string; fields: { name: string; pattern?: string }[] }[] };
  const patterns = golden.kinds.flatMap((k) => k.fields.filter((f) => f.pattern !== undefined).map((f) => ({ id: `${k.kind}.${f.name}`, pattern: f.pattern as string })));

  it('the recorded catalog carries patterns at all (an empty list would make the loop below vacuous)', () => {
    expect(patterns.length).toBe(11);
  });

  for (const p of ['matrix.room_id', 'ntfy.topic', 'pushover.app_token', 'pushover.user_key', 'pushover.device', 'pushover.sound', 'pagerduty.routing_key', 'twilio.account_sid', 'twilio.api_key_sid', 'twilio.from', 'twilio.to']) {
    it(`${p} has a pattern`, () => {
      expect(patterns.some((x) => x.id === p)).toBe(true);
    });
  }

  it('EVERY pattern of the golden catalog is in the safe grammar and compiles; a new backend pattern outside it fails here by name', () => {
    const outside = patterns.filter((p) => !isSafePattern(p.pattern)).map((p) => `${p.id}: ${p.pattern}`);
    expect(outside, 'a catalog pattern the page would ignore (the server still validates it, but the field loses its client hint)').toEqual([]);
    for (const p of patterns) expect(parseSafePattern(p.pattern), p.id).toBeInstanceOf(RegExp);
  });

  it('every decoded golden pattern field has its pattern rule (nothing was silently dropped)', () => {
    const decoded = decodeChannelCatalog(catalogWire())!;
    for (const p of patterns) {
      const [kind, name] = p.id.split('.');
      const f = decoded.kinds.find((k) => k.kind === kind)!.fields.find((x) => x.name === name)!;
      expect((f.rules ?? []).some((r) => r.type === 'pattern'), p.id).toBe(true);
    }
  });

  it('and each pattern keeps judging as it did: a sample that fits is accepted and one that does not is refused', () => {
    const samples: Record<string, [string, string]> = {
      'matrix.room_id': ['!abc:example.org', 'abc:example.org'],
      'ntfy.topic': ['alerts_1-x', 'has space'],
      'pushover.app_token': ['a'.repeat(30), 'a'.repeat(19)],
      'pushover.user_key': ['A'.repeat(20), 'A'.repeat(41)],
      'pushover.device': ['phone-1', 'phone 1'],
      'pushover.sound': ['cosmic', 'Cosmic'],
      'pagerduty.routing_key': ['a'.repeat(32), 'a'.repeat(31)],
      'twilio.account_sid': [`AC${'0'.repeat(32)}`, `AX${'0'.repeat(32)}`],
      'twilio.api_key_sid': [`SK${'f'.repeat(32)}`, `SK${'g'.repeat(32)}`],
      'twilio.from': ['+15551234567', '15551234567'],
      'twilio.to': ['+15551234567', 'MG' + '0'.repeat(32)],
    };
    for (const p of patterns) {
      const re = parseSafePattern(p.pattern)!;
      const [good, bad] = samples[p.id];
      expect(patternMatches(re, good), `${p.id} good`).toBe(true);
      expect(patternMatches(re, bad), `${p.id} bad`).toBe(false);
    }
  });
});
