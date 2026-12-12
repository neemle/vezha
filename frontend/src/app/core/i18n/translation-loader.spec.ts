import { TestBed } from '@angular/core/testing';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TranslateLoader } from '@ngx-translate/core';
import { appConfig } from '../../app.config';
import { TRANSLATION_PREFIX, UNVERSIONED, translationLoaderConfig, translationVersion } from './translation-loader';
import { i18nVersion } from '../../../../scripts/i18n-version.mjs';

/**
 * VEZHA-208 E-UX3 (Q1): the translation files are asked for by a VERSIONED url, so a browser that holds an
 * old copy of `en.json` (stored as fresh for a day by an older release) never answers the new page from it.
 * Measured in the built-in browser: with the old url the page drew raw keys after an upgrade, also after a
 * normal reload; see `rust-backend/TESTING.md`, `## VEZHA-208 E-UX3`.
 */
describe('the translation loader url (VEZHA-208 E-UX3, Q1)', () => {
  it('carries the version of the build after the language: ./assets/i18n/<lang>.json?v=<version>', () => {
    const { prefix, suffix } = translationLoaderConfig('abc123def456');
    expect(prefix).toBe('./assets/i18n/');
    expect(prefix + 'en' + suffix).toBe('./assets/i18n/en.json?v=abc123def456');
    expect(prefix + 'uk' + suffix).toBe('./assets/i18n/uk.json?v=abc123def456');
  });

  it('two builds with different versions ask for different urls (so an old cached copy is never hit)', () => {
    const a = translationLoaderConfig('aaaaaaaaaaaa');
    const b = translationLoaderConfig('bbbbbbbbbbbb');
    expect(a.prefix + 'en' + a.suffix).not.toBe(b.prefix + 'en' + b.suffix);
  });

  it('encodes the version, so it can never end the query or start another part of the url', () => {
    expect(translationLoaderConfig('a&b#c').suffix).toBe('.json?v=a%26b%23c');
  });

  it('a build without the constant (the unit tests, ng serve) says "dev", not an empty version', () => {
    expect(translationVersion()).toBe(UNVERSIONED);
    expect(TRANSLATION_PREFIX).toBe('./assets/i18n/');
    expect(translationLoaderConfig().suffix).toBe('.json?v=dev');
  });

  it('the application config uses it: the request the REAL provider of the app sends is the versioned url', () => {
    TestBed.configureTestingModule({ providers: [...appConfig.providers, provideHttpClientTesting()] });
    const loader = TestBed.inject(TranslateLoader);
    const http = TestBed.inject(HttpTestingController);
    loader.getTranslation('en').subscribe();
    loader.getTranslation('uk').subscribe();
    http.expectOne('./assets/i18n/en.json?v=' + translationVersion());
    http.expectOne('./assets/i18n/uk.json?v=' + translationVersion());
    http.verify();
  });
});

describe('the version of the translation files (scripts/i18n-version.mjs, used by npm run build)', () => {
  async function scratch(files: Record<string, string>): Promise<string> {
    const fs = (await import(/* @vite-ignore */ ['node', 'fs'].join(':'))) as {
      mkdtempSync(prefix: string): string;
      writeFileSync(path: string, body: string): void;
    };
    const os = (await import(/* @vite-ignore */ ['node', 'os'].join(':'))) as { tmpdir(): string };
    const dir = fs.mkdtempSync(os.tmpdir() + '/i18n-version-');
    for (const [name, body] of Object.entries(files)) fs.writeFileSync(dir + '/' + name, body);
    return dir;
  }

  it('is the same for the same files and changes when the content of one file changes', async () => {
    const a = await scratch({ 'en.json': '{"a":"1"}', 'uk.json': '{"a":"2"}' });
    const same = await scratch({ 'uk.json': '{"a":"2"}', 'en.json': '{"a":"1"}' });
    const changed = await scratch({ 'en.json': '{"a":"1 "}', 'uk.json': '{"a":"2"}' });
    expect(i18nVersion(a)).toMatch(/^[0-9a-f]{12}$/);
    expect(i18nVersion(same)).toBe(i18nVersion(a));
    expect(i18nVersion(changed)).not.toBe(i18nVersion(a));
  });

  it('changes when a file is renamed or when content moves from one file to another', async () => {
    const a = await scratch({ 'en.json': 'XY', 'uk.json': 'Z' });
    const renamed = await scratch({ 'en.json': 'XY', 'ua.json': 'Z' });
    const moved = await scratch({ 'en.json': 'X', 'uk.json': 'YZ' });
    expect(i18nVersion(renamed)).not.toBe(i18nVersion(a));
    expect(i18nVersion(moved)).not.toBe(i18nVersion(a));
  });

  it('ignores a file that is not a translation file', async () => {
    const a = await scratch({ 'en.json': '{}' });
    const withNote = await scratch({ 'en.json': '{}', 'README.txt': 'x' });
    expect(i18nVersion(withNote)).toBe(i18nVersion(a));
  });

  it('is computed over the real directory of this project (non-empty, a hash)', () => {
    const cwd = (globalThis as unknown as { process: { cwd(): string } }).process.cwd();
    expect(i18nVersion(cwd + '/public/assets/i18n')).toMatch(/^[0-9a-f]{12}$/);
  });
});
