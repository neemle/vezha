import en from '../../../../public/assets/i18n/en.json';
import uk from '../../../../public/assets/i18n/uk.json';

/**
 * VEZHA-208 E-CONT-4, QA finding F-8: the accessible name of the dash of a container without statistics
 * (`containers.noStats`) is in both languages the project keeps in full, English and Ukrainian. The other 58 locale
 * files are partial (about a quarter of the English keys) and fall back to English (`fallbackLang`), as they do for
 * every other key of the page, so they are not checked here (the repo has no completeness guard for them, as
 * `mcp-i18n.spec.ts` and `explorer-i18n.spec.ts` say about their own keys).
 *
 * Planted failure: delete `containers.noStats` from uk.json (or give it the English text): the first two cases go red.
 */
interface Tree {
  [key: string]: string | Tree;
}

function noStats(tree: unknown): unknown {
  const containers = (tree as Tree)['containers'];
  return typeof containers === 'object' ? containers['noStats'] : undefined;
}

describe('containers.noStats in the locale files', () => {
  it('is a text in en.json and in uk.json', () => {
    expect(typeof noStats(en)).toBe('string');
    expect(typeof noStats(uk)).toBe('string');
    expect((noStats(en) as string).trim()).not.toBe('');
    expect((noStats(uk) as string).trim()).not.toBe('');
  });

  it('is translated in uk.json, not the English text under a Ukrainian key', () => {
    expect(noStats(uk)).not.toBe(noStats(en));
    expect(noStats(uk)).toMatch(/[Ѐ-ӿ]/);
  });

  it('holds no markup and no {{params}} (the cell binds it into attributes)', () => {
    for (const text of [noStats(en), noStats(uk)] as string[]) {
      expect(text).not.toMatch(/[<>&{}]/);
    }
  });
});
