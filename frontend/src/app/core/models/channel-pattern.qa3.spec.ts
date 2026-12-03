import { MAX_PATTERN_SOURCE, MAX_PATTERN_VALUE_LENGTH, SLOW_PATTERN_MS, isSafePattern, isSwitchedOff, parseSafePattern, patternMatches } from './channel-pattern';
import { GOLDEN_CATALOG_WIRE } from '../../features/notification-channels/testing/channel-fixtures.testing';

/**
 * VEZHA-208 S7c-3 QA: attacks on the grammar of a catalog pattern (`channel-pattern.ts`).
 *
 * The author's argument is "no nested quantifier, at most two variable quantifiers, so V8 does at most n to the power of
 * two steps, about a million on a 1024-character value". The exponent is one short: after the second variable
 * quantifier every retry of the rest of the pattern costs the length of a COUNTED repeat that follows it (`a{1000}` is a
 * loop of up to 1000 steps per attempt), so the work is n to the power of three at the worst. `^a*a*a{1000}$` is in the
 * grammar and takes over a second on 1024 characters; with sixteen alternatives of `a{300}` in the one allowed group it
 * takes seven seconds (measured on Node 24, a quiet host: 1.4 s and 7.4 s).
 *
 * The case that was marked KNOWN DEFECT (QA3-1) asserted the CORRECT behaviour (a pattern the grammar accepts is cheap)
 * and was expected to fail (`it.fails`); S7c-4 tightened the grammar with a cost model, so it is an ordinary case now.
 */
describe('channel-pattern grammar: QA attacks (VEZHA-208 S7c-3 QA)', () => {
  const HOSTILE_VALUES = (): string[] => {
    const out: string[] = [];
    for (const ch of ['a', '0', ' ', '.']) {
      out.push(ch.repeat(1024), ch.repeat(1023) + '!', ch.repeat(1000) + '!', ch.repeat(512) + '!' + ch.repeat(500));
    }
    out.push('ab'.repeat(512), 'abc'.repeat(341) + 'a');
    return out;
  };

  const worst = (src: string): number => {
    const re = parseSafePattern(src);
    if (re === null) return 0;
    let max = 0;
    for (const v of HOSTILE_VALUES()) {
      const t = performance.now();
      re.test(v);
      max = Math.max(max, performance.now() - t);
    }
    return max;
  };

  describe('cost of an accepted pattern', () => {
    it('QA3-1 (fixed in S7c-4): `^a*a*a{1000}$` cost over a second on 1024 characters; it is now outside the grammar (and anything accepted is cheap)', () => {
      const src = '^a*a*a{1000}$';
      const ms = worst(src);
      // correct behaviour: either the grammar refuses it, or it is cheap
      if (isSafePattern(src)) expect(ms, `${src} took ${Math.round(ms)} ms`).toBeLessThan(250);
      expect(isSafePattern(src), 'the cost model refuses it').toBe(false);
    });

    it('control: the same shape with ONE variable quantifier is cheap, so the cost is the second one times the counted repeat', () => {
      for (const src of ['^a*a{1000}$', '^a*a{500}b$', '^.*.{900}$', '^[ab]{0,1000}[ab]{1000}$']) {
        expect(isSafePattern(src), src).toBe(true);
        expect(worst(src), src).toBeLessThan(250);
      }
    });

    it('control: the 11 patterns of the backend catalog stay cheap on hostile values (the realistic shapes cost almost nothing)', () => {
      const patterns: string[] = [];
      for (const kind of (GOLDEN_CATALOG_WIRE as unknown as { kinds: { fields: { pattern?: string }[] }[] }).kinds) {
        for (const f of kind.fields) if (typeof f.pattern === 'string') patterns.push(f.pattern);
      }
      expect(patterns.length).toBe(11);
      for (const src of patterns) {
        expect(isSafePattern(src), src).toBe(true);
        expect(worst(src), src).toBeLessThan(50);
      }
    });
  });

  describe('what the grammar must refuse (shapes the author\'s 69 do not list)', () => {
    const REFUSED: [string, string][] = [
      ['^a{1000}{1000}$', 'two counted quantifiers stacked'],
      ['^(a|b)*$', 'a quantified group'],
      ['^(a|b){2}$', 'a counted group'],
      ['^(a)(b)$', 'two groups'],
      ['^((a))$', 'a nested group'],
      ['^[a-z]+?$', 'lazy'],
      ['^a++$', 'possessive spelling'],
      ['^a{2}?$', 'lazy counted'],
      ['^\\u0061$', 'unicode escape'],
      ['^\\x61$', 'hex escape'],
      ['^\\cJ$', 'control escape'],
      ['^\\k<n>$', 'named backreference'],
      ['^\\p{L}$', 'property escape'],
      ['^[\\b]$', 'backspace escape in a class'],
      ['^(?:a)$', 'non-capturing group'],
      ['^(?<n>a)$', 'named group'],
      ['^(?=a)a$', 'lookahead'],
      ['^(?!a)b$', 'negative lookahead'],
      ['^(?<=a)b$', 'lookbehind'],
      ['^a|b$', 'a top-level alternative'],
      ['^$', 'empty'],
      ['^()$', 'an empty group'],
      ['^(|a)$', 'an empty alternative'],
      ['^a{1001}$', 'count over the limit'],
      ['^a{1,1001}$', 'count over the limit'],
      ['^a{2,1}$', 'min over max'],
      ['^a{ 1}$', 'a space in a count'],
      ['^[z-a]$', 'a backwards range'],
      ['^[a-\\d]$', 'a class escape as a range end'],
      ['^[[a]]$', 'a nested class'],
      ['^[]$', 'an empty class'],
      ['^[^]$', 'an empty negated class'],
      ['^a\\$', 'an escaped end anchor is no anchor'],
      ['^a$$', 'a second end anchor'],
      ['^^a$', 'a second start anchor'],
      ['^\\0$', 'null escape'],
      ['^(a)\\1$', 'backreference'],
      ['^a{1}{2}$', 'stacked counts'],
      ['^a*+$', 'stacked'],
      ['^a?*$', 'stacked'],
    ];
    for (const [src, why] of REFUSED) {
      it(`refuses ${src} (${why})`, () => {
        expect(isSafePattern(src)).toBe(false);
        expect(parseSafePattern(src)).toBeNull();
      });
    }

    it('refuses a source over the limit by one character and accepts one at the limit', () => {
      // one class holds the length (a run of plain literals would meet the limit of 128 atoms first)
      const atLimit = '^[' + 'a'.repeat(MAX_PATTERN_SOURCE - 4) + ']$';
      expect(atLimit.length).toBe(MAX_PATTERN_SOURCE);
      expect(isSafePattern(atLimit)).toBe(true);
      expect(isSafePattern('^[' + 'a'.repeat(MAX_PATTERN_SOURCE - 3) + ']$')).toBe(false);
      // and the atom limit: 128 atoms pass, 129 do not
      expect(isSafePattern('^' + 'a'.repeat(128) + '$')).toBe(true);
      expect(isSafePattern('^' + 'a'.repeat(129) + '$')).toBe(false);
    });
  });

  describe('exhaustive and random search for a bypass of the structural rules', () => {
    /**
     * An INDEPENDENT structural reading of an accepted source: escapes and classes are blanked first, then what is left must
     * hold no group that is quantified, no quantifier after a quantifier, at most one group, no `(?`.
     */
    function structuralProblems(src: string): string[] {
      const body = src.slice(1, -1).replace(/\\[\s\S]/g, 'E').replace(/\[[^\]]*\]/g, 'C');
      const problems: string[] = [];
      if (/\)[*+?{]/.test(body)) problems.push('quantified group');
      if (/[*+?}][*+?{]/.test(body)) problems.push('stacked quantifier');
      if (/\(\?/.test(body)) problems.push('(? construct');
      if ((body.match(/\(/g) ?? []).length > 1) problems.push('more than one group');
      if ((body.match(/\(/g) ?? []).length !== (body.match(/\)/g) ?? []).length) problems.push('unbalanced');
      return problems;
    }

    it('every string of up to 6 characters over a 12-character alphabet that the grammar accepts passes the independent reading and compiles', () => {
      const alphabet = ['a', '+', '*', '?', '(', ')', '|', '{', '}', '2', '[', ']'];
      let accepted = 0;
      const bad: string[] = [];
      const walk = (prefix: string, depth: number): void => {
        for (const c of alphabet) {
          const body = prefix + c;
          const src = `^${body}$`;
          if (isSafePattern(src)) {
            accepted += 1;
            const problems = structuralProblems(src);
            if (problems.length > 0 || parseSafePattern(src) === null) bad.push(`${src}: ${problems.join(', ') || 'does not compile'}`);
          }
          if (depth > 1) walk(body, depth - 1);
        }
      };
      walk('', 6);
      expect(accepted).toBeGreaterThan(1000);
      expect(bad.slice(0, 5)).toEqual([]);
    }, 120000);

    it('20000 random sources over a richer alphabet (escapes, classes, counts, punctuation): the same two properties', () => {
      let seed = 20261204;
      const rnd = (): number => {
        seed = (seed * 1664525 + 1013904223) >>> 0;
        return seed / 4294967296;
      };
      const pieces = ['a', 'b', '0', '.', '\\.', '\\w', '\\d', '\\s', '\\-', '\\\\', '[a-z]', '[^b]', '[a\\]]', '[-a]', '[a-]', '[&&]', '[~~]', '*', '+', '?', '{2}', '{2,}', '{1,5}', '{0}', '(', ')', '|', '-', '/', ':', '!', '&', '~', '<', '>', '=', ',', '\\', '[', ']', '{', '}', '$', '^'];
      let accepted = 0;
      const bad: string[] = [];
      for (let i = 0; i < 20000; i++) {
        let body = '';
        const n = 1 + Math.floor(rnd() * 9);
        for (let j = 0; j < n; j++) body += pieces[Math.floor(rnd() * pieces.length)];
        const src = `^${body}$`;
        if (!isSafePattern(src)) continue;
        accepted += 1;
        const problems = structuralProblems(src);
        if (problems.length > 0 || parseSafePattern(src) === null) bad.push(`${src}: ${problems.join(', ') || 'does not compile'}`);
      }
      expect(accepted).toBeGreaterThan(500);
      expect(bad.slice(0, 5)).toEqual([]);
    });
  });

  describe('the value cap and the breaker', () => {
    it('a value of exactly 1024 characters is run and one of 1025 is not (nothing to say)', () => {
      const re = parseSafePattern('^a$')!;
      expect(patternMatches(re, 'b'.repeat(MAX_PATTERN_VALUE_LENGTH))).toBe(false);
      expect(patternMatches(re, 'b'.repeat(MAX_PATTERN_VALUE_LENGTH + 1))).toBe(true);
    });

    it('the breaker is per expression object: a second compile of the same source starts afresh (a catalog read re-arms it)', () => {
      const clock = [0, SLOW_PATTERN_MS + 1];
      const first = parseSafePattern('^a$')!;
      expect(patternMatches(first, 'a', () => clock.shift() ?? 0)).toBe(true);
      expect(isSwitchedOff(first)).toBe(true);
      const second = parseSafePattern('^a$')!;
      expect(isSwitchedOff(second)).toBe(false);
      // the switched-off one answers "nothing to say" even for a value that does not match
      expect(patternMatches(first, 'zzz')).toBe(true);
      expect(patternMatches(second, 'zzz')).toBe(false);
    });

    it('a run of exactly the limit does not switch the expression off; one millisecond more does', () => {
      const a = parseSafePattern('^a$')!;
      const atLimit = [0, SLOW_PATTERN_MS];
      patternMatches(a, 'a', () => atLimit.shift() ?? 0);
      expect(isSwitchedOff(a)).toBe(false);
      const b = parseSafePattern('^a$')!;
      const ticks = [0, SLOW_PATTERN_MS + 0.001];
      patternMatches(b, 'a', () => ticks.shift() ?? 0);
      expect(isSwitchedOff(b)).toBe(true);
    });

    it('a failure of the first compile is swallowed: an invalid expression in the accepted grammar cannot throw into the decoder', () => {
      // `[a-\\-]` style ranges are refused by the grammar; a source the engine rejects must still give null, not an exception
      expect(() => parseSafePattern('^[\\--a]$')).not.toThrow();
      expect(() => parseSafePattern(undefined)).not.toThrow();
      expect(() => parseSafePattern({ toString: () => '^a$' })).not.toThrow();
      expect(parseSafePattern({ toString: () => '^a$' })).toBeNull();
    });
  });
});
