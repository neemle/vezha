/**
 * VEZHA-25 A6 QA-fix batch, QA-A6-F02: the muted and error text of the two MCP cards takes the app's
 * theme tokens (`--vzh-*` in `styles.scss`) and keeps at least 4.5:1 (WCAG AA) on the page and on the
 * card surface in BOTH themes. jsdom has no cascade for `color-mix()` or custom properties, so this
 * spec reads the token values and the mix percentages from the SCSS sources and does the arithmetic
 * (sRGB, premultiplied mix, the result composited over the surface). The rendered pages were also
 * measured in a browser (TESTING.md, the QA-fix section).
 *
 * Planted failures: change `72%` or `70%` in a card's SCSS to `30%` (too faint), put back the fixed
 * `rgba(0, 0, 0, 0.55)` or `var(--ant-text-color-secondary, ...)`, or change a token in `styles.scss`.
 */

export {}; // a module: the helper names below would collide with other specs' globals

interface NodeFs {
  readFileSync(path: string, encoding: 'utf8'): string;
}
const cwd = (): string => (globalThis as unknown as { process: { cwd(): string } }).process.cwd();
async function loadFs(): Promise<NodeFs> {
  return (await import(/* @vite-ignore */ ['node', 'fs'].join(':'))) as NodeFs;
}

type Rgba = [number, number, number, number];

function parseColor(text: string): Rgba {
  const t = text.trim();
  const hex = /^#([0-9a-f]{6})$/i.exec(t);
  if (hex) {
    const n = parseInt(hex[1], 16);
    return [(n >> 16) & 255, (n >> 8) & 255, n & 255, 1];
  }
  const rgba = /^rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*(?:,\s*([\d.]+)\s*)?\)$/.exec(t);
  if (rgba) return [+rgba[1], +rgba[2], +rgba[3], rgba[4] === undefined ? 1 : +rgba[4]];
  throw new Error(`unparsed colour: ${text}`);
}

/** `color-mix(in srgb, a p%, b)`: premultiplied sRGB, as the browser does it. */
function mix(a: Rgba, pct: number, b: Rgba): Rgba {
  const wa = pct / 100;
  const wb = 1 - wa;
  const alpha = a[3] * wa + b[3] * wb;
  const ch = (i: number): number => (a[i] * a[3] * wa + b[i] * b[3] * wb) / alpha;
  return [ch(0), ch(1), ch(2), alpha];
}

function over(fg: Rgba, bg: Rgba): [number, number, number] {
  return [0, 1, 2].map((i) => fg[i] * fg[3] + bg[i] * (1 - fg[3])) as [number, number, number];
}

function luminance([r, g, b]: [number, number, number]): number {
  const lin = (c: number): number => {
    const s = c / 255;
    return s <= 0.04045 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
  };
  return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
}

function contrast(fg: Rgba, bg: Rgba): number {
  const a = luminance(over(fg, bg));
  const b = luminance(over(bg, [0, 0, 0, 1]));
  return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
}

describe('MCP card colours on both themes (VEZHA-25 A6, QA-A6-F02)', () => {
  const read: Record<string, string> = {};

  beforeAll(async () => {
    const fs = await loadFs();
    for (const file of [
      'styles.scss',
      'app/features/clusters/mcp-tokens-card.component.scss',
      'app/features/servers/mcp-server-card.component.scss',
    ]) {
      read[file] = fs.readFileSync(`${cwd()}/src/${file}`, 'utf8');
    }
  });

  function tokens(theme: 'dark' | 'light'): Record<string, Rgba> {
    const block = new RegExp(`html\\[data-theme='${theme}'\\]\\s*\\{([^}]*)\\}`).exec(read['styles.scss'])![1];
    const out: Record<string, Rgba> = {};
    for (const m of block.matchAll(/(--vzh-[a-z-]+):\s*([^;]+);/g)) {
      if (/^(#|rgba?\()/.test(m[2].trim())) out[m[1]] = parseColor(m[2]);
    }
    return out;
  }

  const CARDS = [
    'app/features/clusters/mcp-tokens-card.component.scss',
    'app/features/servers/mcp-server-card.component.scss',
  ];

  for (const card of CARDS) {
    it(`${card.split('/').pop()}: no fixed colour and no variable that the theme does not define`, () => {
      const css = read[card];
      expect(css).not.toContain('--ant-text-color-secondary');
      expect(css).not.toMatch(/color:\s*rgba\(0,\s*0,\s*0/);
      expect(css).not.toMatch(/color:\s*#cf1322;\s*\n\s*\}/); // the bare fixed red as the only colour
      expect(css).toMatch(/color-mix\(in srgb, var\(--vzh-text\) \d+%, transparent\)/);
      expect(css).toMatch(/color-mix\(in srgb, var\(--vzh-error\) \d+%, var\(--vzh-text\)\)/);
    });

    for (const theme of ['dark', 'light'] as const) {
      it(`${card.split('/').pop()}: muted and error text are at least 4.5:1 on the ${theme} page and card`, () => {
        const t = tokens(theme);
        const css = read[card];
        const mutedPct = +/color-mix\(in srgb, var\(--vzh-text\) (\d+)%, transparent\)/.exec(css)![1];
        const errorPct = +/color-mix\(in srgb, var\(--vzh-error\) (\d+)%, var\(--vzh-text\)\)/.exec(css)![1];
        const muted = mix(t['--vzh-text'], mutedPct, [0, 0, 0, 0]);
        const error = mix(t['--vzh-error'], errorPct, t['--vzh-text']);
        for (const surface of ['--vzh-bg-body', '--vzh-bg-component']) {
          expect(contrast(muted, t[surface]), `muted on ${surface}`).toBeGreaterThanOrEqual(4.5);
          expect(contrast(error, t[surface]), `error on ${surface}`).toBeGreaterThanOrEqual(4.5);
          expect(contrast(t['--vzh-text'], t[surface]), `text on ${surface}`).toBeGreaterThanOrEqual(7);
        }
      });
    }
  }

  // The layout rules of the same SCSS that no jsdom spec can see (it has no layout): checked in the
  // source, and in a real browser by the rendering pass of the QA-fix section of TESTING.md.
  describe('layout rules (QA-A6-F01, F11)', () => {
    const rule = (css: string, selector: string): string => {
      const start = css.indexOf(selector);
      expect(start, `${selector} exists`).toBeGreaterThanOrEqual(0);
      return css.slice(start, css.indexOf('\n}', start));
    };

    it('the token table scrolls inside a box (overflow-x: auto, max-width 100 %) and keeps a minimum width', () => {
      const css = read[CARDS[0]];
      expect(rule(css, '.mcp-table-scroll')).toMatch(/overflow-x:\s*auto/);
      expect(rule(css, '.mcp-table-scroll')).toMatch(/max-width:\s*100%/);
      expect(rule(css, '.mcp-table {')).toMatch(/min-width:\s*\d{3,4}px/);
    });

    it('the legends of both cards are the 14 px label size, not the browser default 21 px', () => {
      for (const card of CARDS) {
        expect(rule(read[card], 'legend {'), card).toMatch(/font-size:\s*14px/);
      }
    });

    it('the secret box takes the whole row and may shrink; the example breaks at spaces first', () => {
      const css = read[CARDS[0]];
      expect(rule(css, '.mcp-secret-row')).toMatch(/flex-wrap:\s*wrap/);
      expect(rule(css, 'input {')).toMatch(/flex:\s*1 1 100%/);
      expect(rule(css, 'input {')).toMatch(/min-width:\s*0/);
      expect(rule(css, '.mcp-example')).toMatch(/overflow-wrap:\s*anywhere/);
      expect(rule(css, '.mcp-example')).not.toMatch(/word-break:\s*break-all/);
    });
  });

  it('the arithmetic itself: black on white is 21:1, white on #141414 is about 18:1, the old muted text on the dark page was about 1.1:1', () => {
    expect(contrast([0, 0, 0, 1], [255, 255, 255, 1])).toBeCloseTo(21, 0);
    expect(contrast([255, 255, 255, 1], parseColor('#141414'))).toBeGreaterThan(17);
    expect(contrast([0, 0, 0, 0.55], parseColor('#141414'))).toBeLessThan(1.5);
  });
});
