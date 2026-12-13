/**
 * VEZHA-208 E-UX3 (Q1): the translation loader asks for a VERSIONED url,
 * `./assets/i18n/<lang>.json?v=<version of the build's translation files>`.
 *
 * The F-5 headers of E-UX2 (`no-cache` + ETag on `assets/i18n/*`) protect every later release, but they cannot
 * reach a browser that already holds the OLD `en.json` stored as fresh for a day: that copy is answered
 * from the cache without a request, and after the upgrade the page draws raw keys (`servers.ingestState.*`).
 * A url that changes with the files always misses such a copy. The version is a hash of the content of the
 * translation files, computed by `scripts/i18n-version.mjs` and injected by `scripts/build.mjs` as the
 * build-time constant `I18N_VERSION`.
 */

/** Replaced at build time (esbuild `define`) by `npm run build`; absent in `ng serve` and in the tests. */
declare const I18N_VERSION: string | undefined;

/** What a build without the constant (`ng serve`, the unit tests) uses; `npm run build` refuses to ship it. */
export const UNVERSIONED = 'dev';

export const TRANSLATION_PREFIX = './assets/i18n/';

/** The version of this build's translation files. */
export function translationVersion(): string {
  return typeof I18N_VERSION === 'string' && I18N_VERSION !== '' ? I18N_VERSION : UNVERSIONED;
}

/** The config of `provideTranslateHttpLoader`: the version rides in the suffix, after the language. */
export function translationLoaderConfig(version: string = translationVersion()): { prefix: string; suffix: string } {
  return { prefix: TRANSLATION_PREFIX, suffix: '.json?v=' + encodeURIComponent(version) };
}
