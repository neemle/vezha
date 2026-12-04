/**
 * VEZHA-208 S7c-5: records every regular expression the page BUILDS (`new RegExp(x)` and `RegExp(x)`), so a spec can
 * prove that nothing of the catalog's `pattern` text is ever compiled. No vitest global here (the application type-check
 * includes every non-spec file).
 *
 * The unit-test builder shares one jsdom and one global object between the spec files of a worker (`isolate: false`):
 * the replacement MUST be undone, so `spyOnRegExp` returns the undo and the specs call it in a `finally` and in
 * `afterEach`. The constructor is replaced by a Proxy of the real one (`instanceof`, `.prototype`, statics and the
 * results are the real ones), so code that runs while it is in place behaves as before.
 *
 * What it cannot see: a regular expression that the engine itself builds from a string (`'abc'.match('a.c')`,
 * `search(string)`, `replace` with a string pattern). The static guard of `channels-sources.spec.ts` and the absence
 * of a `pattern` attribute (checked by the form specs) cover the other routes.
 */
export interface RegExpSpy {
  /** The source text of every expression built since the spy was put in place. */
  readonly sources: string[];
  /** Puts the real constructor back. Safe to call twice. */
  restore(): void;
}

export function spyOnRegExp(): RegExpSpy {
  const g = globalThis as unknown as { RegExp: RegExpConstructor };
  const Original = g.RegExp;
  const sources: string[] = [];
  const note = (args: readonly unknown[]): void => {
    const first = args[0];
    sources.push(first instanceof Original ? first.source : String(first));
  };
  const Spy: RegExpConstructor = new Proxy(Original, {
    construct(target, args, newTarget) {
      note(args);
      return Reflect.construct(target, args, newTarget === Spy ? target : newTarget);
    },
    apply(target, thisArg, args) {
      note(args);
      return Reflect.apply(target, thisArg, args);
    },
  });
  g.RegExp = Spy;
  let restored = false;
  return {
    sources,
    restore() {
      if (restored) return;
      restored = true;
      if (g.RegExp === Spy) g.RegExp = Original;
    },
  };
}

/** The catalog patterns the QA reviews used against the page: three rounds of catastrophic-backtracking shapes. */
export const HOSTILE_PATTERNS: readonly string[] = [
  // S7c-3 QA-2: nested quantifiers
  '^(a+)+$',
  '^(a*)*b$',
  // S7c-3 QA3-1: three variable quantifiers
  '^a*a*a{1000}$',
  // S7c-4 QA4-1: sixteen equal alternatives multiply the tail by sixteen
  `^a*(${Array.from({ length: 16 }, () => 'a').join('|')})a{1000}b$`,
  `^a{0,400}(${Array.from({ length: 16 }, () => 'a').join('|')})a{1000}b$`,
  `^[^!]*(${Array.from({ length: 16 }, () => '\\w').join('|')})\\S{1000}!!$`,
  // S7c-4 QA4-2: a bounded repeat after a prefix, slow on its first (interpreted) run
  '^a{0,100}a{0,100}a{100}$',
  // outside any grammar: lookaround, backreference, a lazy quantifier, a broken expression
  '^(?=a)a$',
  '^(a)\\1$',
  '^(.*?)*b$',
  '^(unclosed',
];
