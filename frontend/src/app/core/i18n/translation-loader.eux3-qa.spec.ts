import { translationLoaderConfig, translationVersion, UNVERSIONED } from './translation-loader';

/**
 * VEZHA-208 E-UX3 QA: the dev's specs only ever see a build WITHOUT the constant (`I18N_VERSION` is absent in the
 * unit tests), so the branch that `npm run build` relies on (the injected version is the one asked for) was
 * proven only by the build wrapper's own string search. `vi.stubGlobal` stands in for the esbuild `define`.
 */
describe('translationVersion() reads the constant that npm run build injects (VEZHA-208 E-UX3 QA)', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('is the injected version when the build carries one', () => {
    vi.stubGlobal('I18N_VERSION', '291de88fa304');
    expect(translationVersion()).toBe('291de88fa304');
    const { prefix, suffix } = translationLoaderConfig();
    expect(prefix + 'en' + suffix).toBe('./assets/i18n/en.json?v=291de88fa304');
  });

  it('is "dev" when the injected constant is the empty string (an empty ?v= would be one shared, unversioned url)', () => {
    vi.stubGlobal('I18N_VERSION', '');
    expect(translationVersion()).toBe(UNVERSIONED);
    expect(translationLoaderConfig().suffix).toBe('.json?v=dev');
  });

  it('is "dev" when the injected constant is not a string', () => {
    vi.stubGlobal('I18N_VERSION', 42);
    expect(translationVersion()).toBe(UNVERSIONED);
  });
});
