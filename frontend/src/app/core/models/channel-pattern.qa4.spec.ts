import { MAX_PATTERN_COST, isSafePattern, parseSafePattern, patternCost } from './channel-pattern';
import { GOLDEN_CATALOG_WIRE } from '../../features/notification-channels/testing/channel-fixtures.testing';

/**
 * VEZHA-208 S7c-4 QA: attacks on the COST MODEL of a catalog pattern (`patternCost`, `MAX_PATTERN_COST`).
 *
 * Two defects, each an expected-fail case (`it.fails`: it asserts the CORRECT behaviour and is red the day the defect is
 * fixed, which is the signal to remove the marker):
 *
 * QA4-1 (medium): the model walks the group's alternatives as ONE sequence and adds their widths once, but every
 * alternative that MATCHES runs the whole REST of the pattern again, so the rest is paid once per matching alternative
 * (sixteen at most). `^a*(a|a|...x16)a{1000}b$` is cost 1,043,451 (accepted) and takes 20 to 35 ms on a 1024-character
 * value in V8 (Node 24, best of five, a loaded shared host); `^[^!]*(\w|...x16)\S{1000}!!$` takes 50 to 65 ms. The author's
 * hill-climb has no pattern of this shape (its group is not followed by a counted tail the alternatives share) and its
 * target was "under 10 ms". Proposed: a group is a CHOICE of `alternatives` ways, so after the group's own width is paid,
 * `paths` is multiplied by the number of alternatives (the 11 backend patterns are unchanged: the only group, Twilio's two
 * alternatives, goes from 324 to 342).
 *
 * QA4-2 (low-medium): V8 INTERPRETS the first run of an expression it has not compiled before when the value is shorter
 * than about 1000 characters (it is compiled to native code from the second run), and the interpreter is 7 to 15 times
 * slower. The budget was calibrated on best-of-three runs, which hide that run: `^.{2,50}a{20}[^!]{0,100}[a-c]{200}a{40}$`
 * (cost 1.19e6, accepted) takes 7 ms warm and 90 to 140 ms on its first run on an 800-character value; the worst accepted
 * pattern found by a cold-run climb took 645 ms. Proposed: one run of the new expression on the empty string in
 * `parseSafePattern` (measured: the first long run then takes the warm time, 5 to 9 ms).
 *
 * The cold cases need a source this process has never compiled (V8 caches compiled expressions by source): every case builds
 * one with a random count. Nothing here mocks a module or sets `isolate`.
 */
describe('channel-pattern cost model: QA attacks (VEZHA-208 S7c-4 QA)', () => {
  const alts = (w: string, n = 16): string => Array.from({ length: n }, () => w).join('|');

  const GROUP_TIMES_TAIL = [
    `^a*(${alts('a')})a{1000}b$`,
    `^a{0,400}(${alts('a')})a{1000}b$`,
    `^[^!]*(${alts('\\w')})\\S{1000}!!$`,
    `^[^!]*(${alts('a{3}')})\\w{1000}b$`,
    `^.{0,900}(${alts('[a-z]')})\\S{1000}!!$`,
  ];

  const realPatterns = (): string[] => {
    const out = new Set<string>();
    for (const kind of (GOLDEN_CATALOG_WIRE as unknown as { kinds: { fields: { pattern?: string }[] }[] }).kinds) {
      for (const f of kind.fields) if (typeof f.pattern === 'string') out.add(f.pattern);
    }
    return [...out];
  };

  describe('QA4-1: a group is a choice, and the rest of the pattern is run once per alternative that matches', () => {
    for (const src of GROUP_TIMES_TAIL) {
      it.fails(`KNOWN DEFECT QA4-1: ${src.length > 60 ? src.slice(0, 28) + '...' + src.slice(-24) : src} (cost ${patternCost(src)}) is refused`, () => {
        expect(isSafePattern(src), `the model says ${patternCost(src)} steps, the budget is ${MAX_PATTERN_COST}`).toBe(false);
      });
    }

    it('control: the shapes are inside the structural grammar (the defect is the cost, not the shape)', () => {
      for (const src of GROUP_TIMES_TAIL) expect(patternCost(src), src).not.toBeNull();
    });

    it('control: the group of the real catalog (Twilio, two alternatives) and every other real pattern are accepted and cheap on hostile values', () => {
      const real = realPatterns();
      expect(real.length).toBe(10); // 11 `pattern` members, one of them repeated
      const values = ['a'.repeat(1023) + '!', '1'.repeat(1024), ' '.repeat(1024), '!a:'.repeat(341) + '!', '+'.repeat(1024)];
      for (const src of real) {
        expect(isSafePattern(src), src).toBe(true);
        const re = parseSafePattern(src)!;
        for (const v of values) {
          const t = performance.now();
          re.test(v);
          expect(performance.now() - t, src).toBeLessThan(100); // 0.1 to 0.6 ms measured; the bound only has to stay far from a hang and from a scheduler hiccup
        }
      }
    });

    it('control: a small group with a short tail stays accepted (the fix would not refuse the realistic shapes)', () => {
      for (const src of ['^(http|https)://[a-z.]{1,100}$', '^(a|b|c)[0-9]{3}$', '^(\\+[1-9][0-9]{6,14}|MG[0-9a-fA-F]{32})$', '^x(a|b)y$']) {
        expect(isSafePattern(src), src).toBe(true);
      }
    });
  });

  describe('QA4-2: the first run of an expression V8 has not compiled yet is interpreted (short value), 7 to 15 times slower', () => {
    /** A fresh source of the same shape and cost every time: V8 keeps a compiled expression per source. */
    const fresh = (): string => `^.{2,50}a{${20 + Math.floor(Math.random() * 9)}}[^!]{0,100}[a-c]{${190 + Math.floor(Math.random() * 10)}}a{${30 + Math.floor(Math.random() * 8)}}$`;
    const value = 'a'.repeat(799) + '!';

    /** The first run and the best of the next three, in milliseconds (the ratio does not depend on the speed of the host). */
    const firstAndWarm = (re: RegExp): { first: number; warm: number } => {
      let t = performance.now();
      re.test(value); // the raw expression: `patternMatches` would switch it off after a first run over 50 ms
      const first = performance.now() - t;
      let warm = Infinity;
      for (let i = 0; i < 3; i++) {
        t = performance.now();
        re.test(value);
        warm = Math.min(warm, performance.now() - t);
      }
      return { first, warm };
    };

    it('control: the pattern is accepted for EVERY count the generator can draw (so the cost model lets a slow first run through)', () => {
      for (let a = 20; a <= 28; a++) {
        for (let m = 190; m <= 199; m++) {
          for (let j = 30; j <= 37; j++) {
            const src = `^.{2,50}a{${a}}[^!]{0,100}[a-c]{${m}}a{${j}}$`;
            expect(isSafePattern(src), `${src} costs ${patternCost(src)}`).toBe(true);
          }
        }
      }
    });

    it.fails('KNOWN DEFECT QA4-2: the FIRST run of a fresh accepted expression on an 800-character value costs no more than 3 warm runs and 8 ms', () => {
      const { first, warm } = firstAndWarm(parseSafePattern(fresh())!);
      expect(first, `first run ${first.toFixed(1)} ms, warm run ${warm.toFixed(1)} ms`).toBeLessThan(3 * warm + 8);
    });

    it('control (the proposed fix works): one run on the empty string first, then the first long run is as fast as a warm one', () => {
      const re = parseSafePattern(fresh())!;
      re.test(''); // what `parseSafePattern` would do
      const { first, warm } = firstAndWarm(re);
      expect(first, `first run ${first.toFixed(1)} ms, warm run ${warm.toFixed(1)} ms`).toBeLessThan(3 * warm + 8);
    });
  });
});
