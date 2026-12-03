/**
 * VEZHA-208 S7c-3 (QA-2): which `pattern` of the channel catalog the page may run, and how.
 *
 * The catalog is the server's document, and a `pattern` in it is a regular expression written for the Rust `regex`
 * crate, which is linear. V8 backtracks: `^(a+)+$` on 30 characters and a `!` took 12.5 s, `^(a*)*b$` 30 s, and the
 * page would have run it on EVERY keystroke (the form's issues are a computed). A pattern that is safe in Rust and
 * catastrophic in V8 is the realistic failure (a backend author, not an attacker), so the page never hands the
 * server's text to `new RegExp` unscreened.
 *
 * `parseSafePattern` accepts only this grammar (every other pattern is IGNORED client-side: the field keeps its other
 * rules, the page shows no regular-expression error, and the server, which validates every field anyway, decides):
 *
 *     pattern     = "^" sequence "$"            at most 256 characters, nothing after the `$`
 *     sequence    = (atom quantifier?)+          at most 128 atoms in all; a group counts as one atom
 *     atom        = literal | "." | escape | class | group
 *     literal     = any character except  ^ $ * + ? { } ( ) [ ] | \
 *     escape      = "\" ( s S d D w W  |  one ASCII punctuation character )    (no \1, \b, \k, \p, \x, \u, ...)
 *     class       = "[" "^"? item+ "]"           item = a character, an escape, or a range of two single characters
 *     group       = "(" sequence ("|" sequence)* ")"   ONE capturing group, not nested, not quantified, at most 16
 *                                                       alternatives, none empty
 *     quantifier  = "*" | "+" | "?" | "{n}" | "{n,}" | "{n,m}"   n, m up to 1000 and n <= m; never lazy, never stacked
 *
 * and at most TWO quantifiers that can vary (`*`, `+`, `?`, `{n,}`, `{n,m}` with n < m). No nested quantifier, no
 * lookaround, no backreference, no flag: the work of V8's backtracking is then at most n to the power of the number
 * of variable quantifiers (two), and `checkField` runs the expression only on a value of at most
 * `MAX_PATTERN_VALUE_LENGTH` characters, so a keystroke costs about a million steps at the very worst.
 * `patternMatches` adds a time breaker on top: a pattern that took longer than `SLOW_PATTERN_MS` once is skipped from
 * then on.
 *
 * Every pattern of the backend's golden catalog fits (a test reads the recorded document and fails with the field's
 * name when a new pattern does not), so a backend author who writes one outside the grammar learns it on the first
 * run of the frontend suite, not from a hung tab.
 */

/** The longest pattern source the page screens (the golden catalog's longest is 41 characters). */
export const MAX_PATTERN_SOURCE = 256;
/** The longest value a pattern is run on; a longer value is left to the server (it validates every field). */
export const MAX_PATTERN_VALUE_LENGTH = 1024;
/** A run longer than this (milliseconds) switches the pattern off for good. */
export const SLOW_PATTERN_MS = 50;

const MAX_ATOMS = 128;
const MAX_ALTERNATIVES = 16;
const MAX_REPEAT = 1000;
const MAX_VARIABLE_QUANTIFIERS = 2;

const SPECIAL = '^$*+?{}()[]|\\';
const CLASS_ESCAPES = 'sSdDwW';
const isPunctuation = (c: string): boolean => /^[!-/:-@[-`{-~]$/.test(c);

interface Cursor {
  /** The pattern between the anchors. */
  readonly s: string;
  i: number;
  atoms: number;
  variable: number;
  groups: number;
}

/** One escape at the cursor (the `\` included); false when it is not in the grammar. */
function escape(cur: Cursor): { cls: boolean; code: number } | null {
  const n = cur.s[cur.i + 1];
  if (n === undefined) return null;
  if (CLASS_ESCAPES.includes(n)) {
    cur.i += 2;
    return { cls: true, code: -1 };
  }
  if (isPunctuation(n)) {
    cur.i += 2;
    return { cls: false, code: n.charCodeAt(0) };
  }
  return null;
}

/** One character or escape inside a class. */
function classAtom(cur: Cursor): { cls: boolean; code: number } | null {
  const c = cur.s[cur.i];
  if (c === undefined || c === '[' || c === ']') return null;
  if (c === '\\') return escape(cur);
  cur.i += 1;
  return { cls: false, code: c.charCodeAt(0) };
}

function charClass(cur: Cursor): boolean {
  cur.i += 1; // [
  if (cur.s[cur.i] === '^') cur.i += 1;
  let items = 0;
  while (cur.i < cur.s.length && cur.s[cur.i] !== ']') {
    const first = classAtom(cur);
    if (first === null) return false;
    // a range, unless the hyphen is the last thing in the class (then it is a letter of its own)
    if (cur.s[cur.i] === '-' && cur.i + 1 < cur.s.length && cur.s[cur.i + 1] !== ']') {
      cur.i += 1;
      const last = classAtom(cur);
      if (last === null || first.cls || last.cls || last.code < first.code) return false;
    }
    items += 1;
  }
  if (cur.s[cur.i] !== ']' || items === 0) return false;
  cur.i += 1;
  return true;
}

/** An optional quantifier after an atom; false when there is one that the grammar refuses. */
function quantifier(cur: Cursor): boolean {
  const c = cur.s[cur.i];
  if (c === '*' || c === '+' || c === '?') {
    cur.i += 1;
    cur.variable += 1;
  } else if (c === '{') {
    const m = /^\{(\d{1,4})(,(\d{0,4}))?\}/.exec(cur.s.slice(cur.i, cur.i + 12));
    if (m === null) return false;
    const min = Number(m[1]);
    const max = m[2] === undefined ? min : m[3] === '' ? Infinity : Number(m[3]);
    if (min > MAX_REPEAT || (max !== Infinity && max > MAX_REPEAT) || max < min) return false;
    if (max > min) cur.variable += 1;
    cur.i += m[0].length;
  } else {
    return true;
  }
  // a lazy `?` or a stacked quantifier (`a+*`, `a{2}{3}`) is not looked for here: the next round of `sequence` reads that
  // character, finds a quantifier character with no atom before it (they are all in SPECIAL) and refuses the pattern
  return true;
}

/** One sequence; inside the group it stops at `|` or `)` (not consumed). */
function sequence(cur: Cursor, inGroup: boolean): boolean {
  let count = 0;
  while (cur.i < cur.s.length) {
    const c = cur.s[cur.i];
    if (inGroup && (c === '|' || c === ')')) break;
    if (c === '(') {
      // ONE group, never nested: a second `(` inside the group sees `groups` already at 1
      if (cur.groups > 0) return false;
      cur.groups += 1;
      cur.i += 1;
      // `(?:`, `(?=`, `(?<` need no check of their own: the `?` is the first character of the group's sequence and is in SPECIAL
      let alternatives = 1;
      while (true) {
        if (!sequence(cur, true)) return false;
        const d = cur.s[cur.i];
        if (d === '|') {
          alternatives += 1;
          cur.i += 1;
          if (alternatives > MAX_ALTERNATIVES) return false;
        } else if (d === ')') {
          cur.i += 1;
          break;
        } else {
          return false;
        }
      }
      // a quantifier after the group (`(a+)+`, `(a|b)*`) is not looked for here either: it is read next, with no atom before it, and refused
    } else if (c === '[') {
      if (!charClass(cur) || !quantifier(cur)) return false;
    } else if (c === '\\') {
      if (escape(cur) === null || !quantifier(cur)) return false;
    } else if (SPECIAL.includes(c)) {
      return false; // ^ $ in the middle, `)` `|` outside a group, a quantifier with nothing before it, { } ]
    } else {
      cur.i += 1;
      if (!quantifier(cur)) return false;
    }
    count += 1;
    cur.atoms += 1;
    if (cur.atoms > MAX_ATOMS) return false;
  }
  return count > 0;
}

/** Whether `source` is in the grammar above. */
export function isSafePattern(source: unknown): source is string {
  if (typeof source !== 'string' || source.length < 3 || source.length > MAX_PATTERN_SOURCE) return false;
  if (source[0] !== '^' || source[source.length - 1] !== '$') return false;
  const cur: Cursor = { s: source.slice(1, -1), i: 0, atoms: 0, variable: 0, groups: 0 };
  return sequence(cur, false) && cur.i === cur.s.length && cur.variable <= MAX_VARIABLE_QUANTIFIERS;
}

/**
 * The expression of a screened pattern (compiled WITHOUT flags: no sticky or global state between two checks), or null
 * when the pattern is outside the grammar or this engine cannot build it. The page then has no client-side rule for the
 * field and the server decides.
 */
export function parseSafePattern(source: unknown): RegExp | null {
  if (!isSafePattern(source)) return null;
  try {
    return new RegExp(source);
  } catch {
    return null;
  }
}

/** Expressions that ran too long once; they are not run again (the server still validates). */
const switchedOff = new WeakSet<RegExp>();

/**
 * Whether `value` matches the screened expression. True ("nothing to say") for a value longer than
 * `MAX_PATTERN_VALUE_LENGTH` and for an expression that was switched off; an expression that takes longer than
 * `SLOW_PATTERN_MS` on one run is switched off after it (cheap insurance on top of the grammar). `now` is injectable.
 */
export function patternMatches(expression: RegExp, value: string, now: () => number = () => performance.now()): boolean {
  if (value.length > MAX_PATTERN_VALUE_LENGTH || switchedOff.has(expression)) return true;
  const started = now();
  const ok = expression.test(value);
  if (now() - started > SLOW_PATTERN_MS) switchedOff.add(expression);
  return ok;
}

/** Whether an expression was switched off by the time breaker (for tests). */
export function isSwitchedOff(expression: RegExp): boolean {
  return switchedOff.has(expression);
}
