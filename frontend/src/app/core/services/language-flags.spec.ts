import { LANGUAGES } from './language.service';

/**
 * VEZHA-23 F-H3: the flag icons of the language switcher are bundled, not loaded from a CDN.
 *
 * `index.html` used to link `https://cdn.jsdelivr.net/gh/lipis/flag-icons@7.2.3/css/flag-icons.min.css`
 * (no SRI, the whole CDN host in the backend's CSP `style-src`, and the flag images blocked by
 * `img-src 'self' data: blob:`). The stylesheet is now `src/flags.scss`, built from
 * `node_modules/flag-icons` with only the flags the language list uses, and listed in the `styles` of
 * `angular.json`; the SVGs come out of the build as same-origin files (`media/*.svg`).
 *
 * Planted failures: put the CDN `<link>` (or any external stylesheet / script) back in `index.html`;
 * drop `src/flags.scss` from `angular.json` `styles`; add a language whose flag is not in
 * `flags.scss`; add `$flag-icons-use-square: true` or point `$flag-icons-path` at a URL.
 */

interface NodeFs {
  readFileSync(path: string, encoding: 'utf8'): string;
}

async function read(rel: string): Promise<string> {
  const fs = (await import(/* @vite-ignore */ ['node', 'fs'].join(':'))) as NodeFs;
  const cwd = (globalThis as unknown as { process: { cwd(): string } }).process.cwd();
  return fs.readFileSync(`${cwd}/${rel}`, 'utf8');
}

describe('flag icons are bundled (VEZHA-23 F-H3)', () => {
  it('index.html loads no stylesheet or script from another host', async () => {
    const html = (await read('src/index.html')).replace(/<!--[\s\S]*?-->/g, '');
    expect(html).not.toMatch(/jsdelivr/i);
    const external = [...html.matchAll(/<(?:link|script|img|iframe)\b[^>]*\b(?:href|src)\s*=\s*["']?(?:https?:)?\/\/[^"'\s>]+/gi)].map((m) => m[0]);
    expect(external).toEqual([]);
  });

  it('angular.json bundles src/flags.scss into the styles', async () => {
    const json = JSON.parse(await read('angular.json')) as {
      projects: Record<string, { architect: { build: { options: { styles: string[] } } } }>;
    };
    const styles = json.projects['vezha-frontend'].architect.build.options.styles;
    expect(styles).toContain('src/flags.scss');
  });

  it('flags.scss takes the flags from node_modules, same-origin, and lists every flag the language list uses', async () => {
    const scss = (await read('src/flags.scss')).replace(/\/\/.*$/gm, '');
    expect(scss).toContain("@use 'flag-icons/sass/flag-icons'");
    expect(scss).not.toMatch(/https?:\/\//);
    expect(scss).not.toMatch(/flag-icons-path/); // the default `../flags` is rebased by the build
    expect(scss).toMatch(/\$flag-icons-use-square:\s*false/);

    const listed = new Set([...scss.matchAll(/'([a-z]{2})'/g)].map((m) => m[1]));
    const missing = [...new Set(LANGUAGES.map((l) => l.flag))].filter((f) => !listed.has(f));
    expect(missing).toEqual([]);
    // and nothing else: an unused flag is an SVG shipped for nothing
    const used = new Set(LANGUAGES.map((l) => l.flag));
    expect([...listed].filter((f) => !used.has(f))).toEqual([]);
  });
});
