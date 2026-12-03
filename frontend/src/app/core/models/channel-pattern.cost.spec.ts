import {
  MAX_PATTERN_COST,
  MAX_PATTERN_VALUE_LENGTH,
  isSafePattern,
  parseSafePattern,
  patternCost,
  patternMatches,
} from './channel-pattern';
import { GOLDEN_CATALOG_WIRE } from '../../features/notification-channels/testing/channel-fixtures.testing';

/**
 * VEZHA-208 S7c-4 (QA3-1): the grammar of a catalog pattern now carries a COST MODEL. The S7c-3 argument ("two variable
 * quantifiers, so n squared steps") was one exponent short: after the last variable quantifier every retry of the REST of
 * the pattern costs the width of what follows, so `^a*a*a{1000}$` (0.5 to 1.4 s on 1024 characters) and sixteen
 * alternatives of `a{300}` behind two stars (7 s) were accepted. A pattern is accepted only when its modelled cost is at
 * most `MAX_PATTERN_COST`; the model is checked here three ways: its arithmetic on known shapes, the QA counterexamples (they
 * are refused), and a seeded hill-climb over patterns that tries to find an ACCEPTED pattern that is slow in V8.
 *
 * Planted failures (each turns a case red): the budget raised or removed (the boundary, the counterexample and the
 * model-arithmetic cases); the fixed width left out of the cost (`pending` not added: the counterexamples); the alternatives
 * of the group not walked (the 16-alternative case); a variable quantifier not multiplying `paths` (the arithmetic);
 * the minimum of a variable quantifier not counted (`a{500,}` family); the end of the pattern not counted as a last choice.
 */

const CATALOG = GOLDEN_CATALOG_WIRE as unknown as { kinds: { kind: string; fields: { name: string; pattern?: string }[] }[] };
const GOLDEN = CATALOG.kinds.flatMap((k) => k.fields.filter((f) => f.pattern !== undefined).map((f) => ({ id: `${k.kind}.${f.name}`, pattern: f.pattern as string })));

const L = MAX_PATTERN_VALUE_LENGTH;
const CHOICES = L + 1; // the counts a star can take on a value of L characters

/** Values that make a backtracking matcher work hardest: every letter the patterns below use, failing at the very end. */
const hostileValues = (): string[] => {
  const out: string[] = [];
  for (const ch of ['a', 'b', '0', ' ', '.', ':']) {
    out.push(ch.repeat(1024), ch.repeat(1023) + '!', ch.repeat(1000) + '!', ch.repeat(512) + '!' + ch.repeat(500), '!' + ch.repeat(1022) + '/');
  }
  out.push('ab'.repeat(512), 'abc'.repeat(341) + 'a', 'a'.repeat(512) + 'b'.repeat(511) + '!', '!' + ':'.repeat(1022) + '/');
  return out;
};

/** The slowest run of a screened pattern over the hostile values; each run is the best of three (a scheduler hiccup is not a slow pattern). */
const worstMs = (source: string, values: string[] = hostileValues()): number => {
  const re = parseSafePattern(source);
  if (re === null) return 0;
  let worst = 0;
  for (const v of values) {
    let best = Infinity;
    for (let k = 0; k < 3; k++) {
      const t = performance.now();
      re.test(v);
      best = Math.min(best, performance.now() - t);
    }
    worst = Math.max(worst, best);
  }
  return worst;
};

/** The ceiling of the "cheap" assertions (milliseconds): 5 times the 5 ms the budget is meant for, so a loaded host does not flake and a seconds-long pattern cannot hide. */
const CHEAP_MS = 25;

describe('the cost model of a catalog pattern (QA3-1)', () => {
  describe('the arithmetic', () => {
    it('a pattern with no variable quantifier costs one step plus its width', () => {
      expect(patternCost('^a$')).toBe(2);
      expect(patternCost('^abc$')).toBe(4);
      expect(patternCost('^a{3}$')).toBe(4);
      expect(patternCost('^[A-Za-z0-9]{32}$')).toBe(33);
    });

    it('a variable quantifier is a choice: its counts multiply what follows', () => {
      // one star: the choice (1), then the end reached by L + 1 different counts with the width after it (1)
      expect(patternCost('^a*$')).toBe(1 + CHOICES);
      expect(patternCost('^a*b$')).toBe(1 + CHOICES * 2);
      expect(patternCost('^a?$')).toBe(1 + 2);
      expect(patternCost('^a+$')).toBe(2 + L); // the minimum (1) is walked first, then L choices
      expect(patternCost('^a{2,5}$')).toBe(3 + 4);
    });

    it('a counted repeat after the last choice is paid for every way of reaching it (the QA3-1 term)', () => {
      expect(patternCost('^a*a*a{1000}$')).toBe(1 + CHOICES + CHOICES * CHOICES * 1001);
      expect(patternCost('^a*a{1000}$')).toBe(1 + CHOICES * 1001);
    });

    it('the golden Matrix room_id (two stars with a literal between) is the costliest real pattern: about a million, inside the budget', () => {
      const matrix = '^![^\\s/?#\\\\]*:[^\\s/?#\\\\]*$';
      expect(patternCost(matrix)).toBe(2 + CHOICES * 2 + CHOICES * CHOICES);
      expect(patternCost(matrix)!).toBeLessThan(MAX_PATTERN_COST);
      expect(patternCost(matrix)!).toBeGreaterThan(MAX_PATTERN_COST / 2); // the budget is not sized with room to spare for nothing
    });

    it('the minimum of a variable repeat is walked before it chooses: `a{500,}` is 500 steps and then up to L - 500 + 1 choices', () => {
      const counts = L - 500 + 1;
      expect(patternCost('^a{500,}$')).toBe(501 + counts);
      expect(patternCost('^b{500,}a*$')).toBe(501 + counts + counts * CHOICES);
    });

    it('the alternatives of the group are walked as one sequence: every alternative adds its width', () => {
      expect(patternCost('^(ab|cd|ef)$')).toBe(1 + 6);
      expect(patternCost('^a*(a{300}|b)b$')).toBe(1 + CHOICES * (1 + 300 + 1 + 1));
    });

    it('a structural refusal is null, not a cost (the cost is only defined inside the grammar)', () => {
      for (const p of ['^(a+)+$', '^a*b*c*$', 'abc', '^a{1001}$', '^(a|b)*$']) expect(patternCost(p), p).toBeNull();
      for (const v of [undefined, null, 5, {}]) expect(patternCost(v)).toBeNull();
    });

    it('the budget decides exactly: with two hundred-way choices and a counted tail, tail 116 fits and 117 does not', () => {
      const family = (tail: number): string => `^a{0,100}a{0,100}a{${tail}}$`;
      let fits = -1;
      for (let tail = 0; tail <= 1000; tail++) {
        if (isSafePattern(family(tail))) fits = tail;
        else break;
      }
      // cost = 1 + 101 + 101 * 101 * (1 + tail): 116 is the last tail at or under MAX_PATTERN_COST
      expect(patternCost(family(116))).toBe(102 + 10201 * 117);
      expect(fits).toBe(116);
      expect(patternCost(family(116))!).toBeLessThanOrEqual(MAX_PATTERN_COST);
      expect(patternCost(family(117))!).toBeGreaterThan(MAX_PATTERN_COST);
      expect(MAX_PATTERN_COST).toBe(1_200_000);
    });

    it('a pattern at EXACTLY the budget is accepted, one step more is refused (the comparison is "at most")', () => {
      // cost = (1 + 2) + 453 + 453 * 662 * (1 + 3) = 1,200,000 exactly
      const exact = '^a{2}a{0,452}a{0,661}a{3}$';
      expect(patternCost(exact)).toBe(MAX_PATTERN_COST);
      expect(isSafePattern(exact)).toBe(true);
      const oneMore = '^a{3}a{0,452}a{0,661}a{3}$'; // one more step of fixed width in front: 1,200,001
      expect(patternCost(oneMore)).toBe(MAX_PATTERN_COST + 1);
      expect(isSafePattern(oneMore)).toBe(false);
      expect(isSafePattern('^a{2}a{0,452}a{0,661}a{4}$')).toBe(false);
    });

    it('a plus walks its minimum before it chooses (`a+b` is not `a*b`: one step apart, and a single `a+` alone hides it)', () => {
      expect(patternCost('^a+b$')).toBe(2 + L * 2);
      expect(patternCost('^a*b$')).toBe(1 + CHOICES * 2);
      expect(patternCost('^a+b$')).not.toBe(patternCost('^a*b$'));
    });

    it('the model is coarse and says so: `^a*a*b$` takes 0.7 ms in V8 and is refused (two unbounded repeats and a tail cost twice the golden Matrix pattern)', () => {
      expect(patternCost('^a*a*b$')).toBe(1 + CHOICES + CHOICES * CHOICES * 2);
      expect(isSafePattern('^a*a*b$')).toBe(false);
      expect(isSafePattern('^a*a*$')).toBe(true); // the tail is what makes it dear
    });

    it('the grammar keeps its structural bound of two variable quantifiers on top of the cost', () => {
      expect(patternCost('^a*b*c*$')).toBeNull();
      expect(isSafePattern('^a?b?c?$')).toBe(false); // three variable quantifiers: cheap, and still refused
    });
  });

  describe('the QA counterexamples are refused (and so never run)', () => {
    const sixteen = `^a*a*(${Array.from({ length: 16 }, () => 'a{300}').join('|')})b$`;

    it('`^a*a*a{1000}$`: accepted before, 0.5 to 1.4 s on 1024 characters', () => {
      expect(isSafePattern('^a*a*a{1000}$')).toBe(false);
      expect(patternCost('^a*a*a{1000}$')!).toBeGreaterThan(MAX_PATTERN_COST * 500);
    });

    it('sixteen alternatives of `a{300}` in the one allowed group behind two stars: accepted before, 7 s', () => {
      expect(sixteen.length).toBeLessThanOrEqual(256);
      expect(patternCost(sixteen), 'it is inside the structural grammar').not.toBeNull();
      expect(isSafePattern(sixteen)).toBe(false);
      expect(patternCost(sixteen)!).toBeGreaterThan(MAX_PATTERN_COST * 1000);
    });

    it('the hill-climb worst of the QA review, `^a{0,1000}.{0,1000}a{10}a{1000}$` (1.3 s), and its relatives', () => {
      for (const p of [
        '^a{0,1000}.{0,1000}a{10}a{1000}$',
        '^a*a*a{10}b$', // 32 ms in V8 on 1024 characters: far under a second and still over the budget
        '^.*.*a{10}$', // 38 ms
        '^a*a*a{100}b$', // 160 ms
        '^a*a*(a{300}|b)b$', // 670 ms
        '^[ab]*[ab]*[ab]{20}c$',
        '^\\w*\\w*\\w{50}$',
      ]) {
        expect(patternCost(p), p).not.toBeNull();
        expect(isSafePattern(p), p).toBe(false);
      }
    });

    it('their cheap relatives stay in: one variable quantifier and a counted tail, and the same shape with a short tail', () => {
      for (const p of ['^a*a{1000}$', '^a*a{500}b$', '^.*.{900}$', '^[ab]{0,1000}[ab]{1000}$', '^a*a*$', '^![^\\s/?#\\\\]*:[^\\s/?#\\\\]*$']) {
        expect(isSafePattern(p), p).toBe(true);
      }
    });

    it('the group is not a loophole: one star in front of sixteen wide alternatives is refused when the sum of their widths is large', () => {
      const wide = `^.*(${Array.from({ length: 16 }, (_, i) => `${String.fromCharCode(97 + i)}{300}`).join('|')})$`;
      expect(isSafePattern(wide)).toBe(false);
      const narrow = `^.*(${Array.from({ length: 16 }, (_, i) => `${String.fromCharCode(97 + i)}{20}`).join('|')})$`;
      expect(isSafePattern(narrow)).toBe(true);
      expect(worstMs(narrow)).toBeLessThan(CHEAP_MS);
    });
  });

  describe('every accepted pattern is cheap in V8 (measured)', () => {
    it('the 11 patterns of the backend catalog, on hostile 1024-character values', () => {
      expect(GOLDEN.length).toBe(11);
      for (const { id, pattern } of GOLDEN) {
        expect(isSafePattern(pattern), id).toBe(true);
        expect(patternCost(pattern)!, id).toBeLessThanOrEqual(MAX_PATTERN_COST);
        expect(worstMs(pattern), id).toBeLessThan(CHEAP_MS);
      }
    });

    it('the patterns AT the budget (the costliest the model lets in) take milliseconds, not seconds', () => {
      const atBudget = [
        '^a{0,100}a{0,100}a{116}$', // exactly the boundary of the family above
        '^a{0,500}a{0,500}a{3}$', // a bounded repeat in the loop is the dearer per step in V8
        '^a{0,300}a{0,300}a{10}$',
        '^a*a{1000}$',
        '^[ab]{0,1000}[ab]{1000}$',
        '^a{0,1000}b{0,1000}$',
        '^![^\\s/?#\\\\]*:[^\\s/?#\\\\]*$',
        '^.*.*$',
        '^\\w*\\w*$',
        '^a{0,500}a{0,500}a{1}$',
      ];
      for (const p of atBudget) {
        expect(isSafePattern(p), p).toBe(true);
        expect(worstMs(p), p).toBeLessThan(CHEAP_MS);
      }
    });

    it('the value cap and the 50 ms breaker are unchanged (the model is the third layer, not a replacement)', () => {
      const re = parseSafePattern('^[a-z]{1,5}$')!;
      expect(patternMatches(re, 'a'.repeat(L + 1))).toBe(true); // past the cap: nothing to say
      expect(patternMatches(re, 'a'.repeat(L))).toBe(false); // at the cap: run
    });
  });

  describe('HILL-CLIMB: a seeded search for an accepted pattern that is slow in V8 (the method of the S7c-3 QA review)', () => {
    // a deterministic generator (no Math.random: a failure must be reproducible)
    let seed = 20261204;
    const rnd = (n: number): number => {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      return seed % n;
    };
    const pick = <T>(list: readonly T[]): T => list[rnd(list.length)];

    const ATOMS = ['a', 'b', '.', '[ab]', '\\w', '[^b]', '\\d', 'x', '[a-c]'];
    const QUANTS = ['', '', '*', '+', '?', '{0,1000}', '{1,1000}', '{500,}', '{10}', '{300}', '{1000}', '{0,100}', '{2,50}', '{100,200}', '{3}', '{40}'];

    const piece = (): string => pick(ATOMS) + pick(QUANTS);
    const group = (): string => `(${Array.from({ length: 1 + rnd(16) }, () => pick(ATOMS) + pick(['', '{20}', '{60}', '{300}', '{0,50}'])).join('|')})`;
    const fresh = (): string[] => {
      const parts = Array.from({ length: 2 + rnd(5) }, piece);
      if (rnd(3) === 0) parts.splice(rnd(parts.length + 1), 0, group());
      return parts;
    };
    const mutate = (parts: readonly string[]): string[] => {
      const next = [...parts];
      switch (rnd(4)) {
        case 0:
          next[rnd(next.length)] = piece();
          break;
        case 1:
          if (next.length < 8) next.splice(rnd(next.length + 1), 0, piece());
          break;
        case 2:
          if (next.length > 2) next.splice(rnd(next.length), 1);
          break;
        default: {
          const i = rnd(next.length);
          next[i] = next[i].replace(/[*+?]$|\{[0-9,]*\}$/, '') + pick(QUANTS);
        }
      }
      return next;
    };

    it('finds nothing that the screen accepts and V8 runs slowly; the climb does reach the refusals (the search is not vacuous)', () => {
      const values = hostileValues().filter((_, i) => i % 3 !== 1); // a third fewer values: the climb makes thousands of runs
      const started = performance.now();
      let best = { parts: fresh(), ms: 0, source: '' };
      let candidates = 0;
      let accepted = 0;
      let refusedByCost = 0;
      let refusedByShape = 0;
      let slowest = { source: '', ms: 0 };
      while (candidates < 4000 && performance.now() - started < 3500) {
        candidates += 1;
        const parts = rnd(4) === 0 ? fresh() : mutate(best.parts);
        const source = `^${parts.join('')}$`;
        const cost = patternCost(source);
        if (cost === null) {
          refusedByShape += 1;
          // a shape the structural grammar refuses is of no use as a start: the climb restarts from a fresh one when it keeps hitting this
          if (rnd(3) === 0) best = { ...best, parts: fresh() };
          continue;
        }
        if (cost > MAX_PATTERN_COST) {
          refusedByCost += 1;
          continue; // the model refused it: it is NOT run (it may take seconds: that is what it is for)
        }
        expect(isSafePattern(source)).toBe(true);
        accepted += 1;
        const ms = worstMs(source, values);
        if (ms > slowest.ms) slowest = { source, ms };
        if (ms >= best.ms) best = { parts, ms, source };
      }
      console.info(`hill-climb: ${candidates} candidates, ${accepted} accepted, ${refusedByCost} refused by the cost model, ${refusedByShape} refused by shape, slowest accepted ${slowest.ms.toFixed(2)} ms (${slowest.source}), ${Math.round(performance.now() - started)} ms of search`);
      // the climb found accepted patterns, and refused many only for their cost (it went where the old grammar let seconds through)
      expect(accepted, 'accepted candidates').toBeGreaterThan(150);
      expect(refusedByCost, 'candidates refused by the cost model alone').toBeGreaterThan(150);
      expect(refusedByShape, 'candidates the structural grammar refused').toBeGreaterThan(0);
      expect(slowest.ms, `the slowest accepted pattern was ${slowest.source} at ${slowest.ms.toFixed(1)} ms`).toBeLessThan(CHEAP_MS);
      expect(performance.now() - started, 'the search is bounded').toBeLessThan(5000);
    }, 20_000);
  });
});
