import { TranslateService } from '@ngx-translate/core';

/**
 * The plural categories in CLDR order. A plural text of the language files holds ONE FORM PER
 * CATEGORY OF THE LANGUAGE, in this order, separated by `|`: English `one|other`, Ukrainian
 * `one|few|many|other`. A text with fewer forms than the language has categories uses its last
 * form for the rest (a language whose wording needs no plural, such as the Ukrainian "tokens: N",
 * holds one form). The repo has no ICU / MessageFormat dependency, so this is the whole mechanism.
 */
const CATEGORY_ORDER = ['zero', 'one', 'two', 'few', 'many', 'other'] as const;

/** The form of a `|`-separated plural text for `count`, in the language `lang`. */
export function pickPluralForm(text: string, count: number, lang: string): string {
  const forms = text.split('|');
  if (forms.length === 1) return text;
  let categories: readonly string[];
  let category: string;
  try {
    const rules = new Intl.PluralRules(lang);
    categories = CATEGORY_ORDER.filter((c) => rules.resolvedOptions().pluralCategories.includes(c));
    category = rules.select(count);
  } catch {
    // an unknown language tag: the English rule
    categories = ['one', 'other'];
    category = count === 1 ? 'one' : 'other';
  }
  const index = Math.max(0, categories.indexOf(category));
  return forms[Math.min(index, forms.length - 1)];
}

/**
 * The text of `key` for `count`, with `{{params}}` filled in (`count` is added to the params). The
 * values are inserted verbatim and only AFTER the form is chosen, so a value that holds a `|` (a
 * server name) never splits a form. A text without `|` is a plain text and is returned as it is.
 */
export function pluralText(
  translate: TranslateService,
  key: string,
  count: number,
  params: Record<string, unknown> = {},
): string {
  const lang = translate.getCurrentLang() || translate.getFallbackLang() || 'en';
  const form = pickPluralForm(translate.instant(key), count, lang);
  const all: Record<string, unknown> = { ...params, count };
  return form.replace(/\{\{\s*(\w+)\s*\}\}/g, (whole, name: string) =>
    all[name] === undefined ? whole : String(all[name]),
  );
}
