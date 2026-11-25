import { TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { provideRouter } from '@angular/router';
import { AuthService } from './auth.service';

/**
 * VEZHA-23 QA (independent): pins for the claims of the frontend half of the security review
 * (TASK-040 K and N, the XSS sinks) that had no test.
 */

const ACCESS_JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1In0.access-signature';
const REFRESH_JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1In0.refresh-signature';
const USER = { id: 'u-1', email: 'a@b.test', name: 'A', isPlatformAdmin: false };

describe('VEZHA-23 QA: token storage (finding K) and the OIDC config (finding N)', () => {
  let service: AuthService;
  let httpTesting: HttpTestingController;

  beforeEach(() => {
    localStorage.clear();
    sessionStorage.clear();
    TestBed.configureTestingModule({
      providers: [
        provideZonelessChangeDetection(),
        provideHttpClient(),
        provideHttpClientTesting(),
        provideRouter([]),
        AuthService,
      ],
    });
    service = TestBed.inject(AuthService);
    httpTesting = TestBed.inject(HttpTestingController);
  });

  afterEach(() => {
    httpTesting.verify();
    vi.restoreAllMocks();
    localStorage.clear();
    sessionStorage.clear();
  });

  function fakeExchange(body: unknown) {
    return vi.spyOn(globalThis, 'fetch').mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => body,
    } as unknown as Response);
  }

  // Planted failure: make handleCallback call `localStorage.setItem('vezha_access_token', ...)` (or
  // `storeTokens`) with the tokens of the body.
  it('handleCallback writes no token to either storage, even when the backend body carries tokens', async () => {
    sessionStorage.setItem('vezha_oidc_state', 's1');
    sessionStorage.setItem('vezha_pkce_verifier', 'v1');
    const fetchSpy = fakeExchange({
      user: USER,
      accessToken: ACCESS_JWT,
      refreshToken: REFRESH_JWT,
      access_token: ACCESS_JWT,
      refresh_token: REFRESH_JWT,
      id_token: ACCESS_JWT,
    });

    expect(await service.handleCallback('the-code', 's1')).toBe(true);

    expect(fetchSpy).toHaveBeenCalledTimes(1);
    const [url, init] = fetchSpy.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('/api/auth/oidc-exchange');
    expect(init.credentials).toBe('include');

    // the only thing kept is the profile
    expect(Object.keys(localStorage).sort()).toEqual(['vezha_user_profile']);
    const everything = JSON.stringify({ ...localStorage }) + JSON.stringify({ ...sessionStorage });
    expect(everything).not.toContain('signature');
    expect(everything).not.toContain(ACCESS_JWT);
    expect(everything).not.toContain(REFRESH_JWT);
    // the one-shot values are gone after the exchange
    expect(sessionStorage.getItem('vezha_pkce_verifier')).toBeNull();
    expect(sessionStorage.getItem('vezha_oidc_state')).toBeNull();
    expect(localStorage.getItem('vezha_access_token')).toBeNull();
    expect(localStorage.getItem('vezha_refresh_token')).toBeNull();
  });

  // FLIPPED (VEZHA-23 N-F9, fixed in the run-8 frontend batch). Before this was
  // `pinned defect: a callback without a state parameter still goes on to the exchange`
  // (`handleCallback('planted-code', null)` returned true and the exchange fetch ran), because the
  // comparison was skipped when either side was missing. After: a missing or mismatching state on
  // either side refuses the callback before any request. The PKCE verifier is present in every case
  // below, so it is the state check alone that refuses.
  // Planted failures: restore `if (state && savedState && state !== savedState)`; and a variant that
  // only checks the returned state (`!state || state !== savedState`).
  it.each([
    ['no state parameter (null)', 'expected', null],
    ['an empty state parameter', 'expected', ''],
    ['a state parameter and NO stored state', null, 'attacker-chosen'],
    ['an empty state parameter and an empty stored state', '', ''],
    ['no state parameter and no stored state', null, null],
    ['a WRONG state', 'expected', 'other'],
    ['a state that differs only in case', 'Expected', 'expected'],
    ['a state that has the stored one as a prefix', 'expected', 'expected-and-more'],
  ])('a callback with %s is refused before any request', async (_name, stored, returned) => {
    if (stored !== null) sessionStorage.setItem('vezha_oidc_state', stored);
    sessionStorage.setItem('vezha_pkce_verifier', 'v1');
    const fetchSpy = fakeExchange({ user: USER });
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);

    expect(await service.handleCallback('planted-code', returned)).toBe(false);

    expect(fetchSpy).not.toHaveBeenCalled();
    expect(warn).toHaveBeenCalledWith('AUTH_STATE_MISMATCH');
    expect(service.currentUser()).toBeNull();
    expect(localStorage.getItem('vezha_user_profile')).toBeNull();
  });

  it('a callback whose state equals the stored one goes on to the exchange', async () => {
    sessionStorage.setItem('vezha_oidc_state', 'expected');
    sessionStorage.setItem('vezha_pkce_verifier', 'v1');
    const fetchSpy = fakeExchange({ user: USER });
    expect(await service.handleCallback('real-code', 'expected')).toBe(true);
    expect(fetchSpy).toHaveBeenCalledTimes(1);
  });

  // Planted failure: delete the `isPlausibleOidcConfig` call on the freshly fetched value.
  it.each([
    ['plain http to a foreign host', 'http://evil.example/realms/x'],
    ['an https URL with user info', 'https://victim.example@evil.example/realms/x'],
    ['a javascript: URL', 'javascript:alert(1)'],
    ['a data: URL', 'data:text/html,<script>1</script>'],
    ['not a URL', 'not a url'],
    ['an empty issuer', ''],
    ['http on a look-alike of localhost', 'http://localhost.evil.example/realms/x'],
  ])('a fetched OIDC config with %s is rejected and not cached', async (_name, issuerUrl) => {
    const promise = service.loadOidcConfig();
    httpTesting.expectOne('/api/auth/oidc-config').flush({ issuerUrl, clientId: 'vezha-api' });
    await expect(promise).rejects.toThrow('OIDC config rejected');
    expect(sessionStorage.getItem('vezha_oidc_config')).toBeNull();
  });

  it.each(['http://localhost:8080/realms/vezha', 'http://127.0.0.1/realms/vezha', 'https://kk.example.io/realms/vezha'])(
    'a fetched OIDC config for %s is accepted and cached in sessionStorage only',
    async (issuerUrl) => {
      const promise = service.loadOidcConfig();
      httpTesting.expectOne('/api/auth/oidc-config').flush({ issuerUrl, clientId: 'vezha-api' });
      expect((await promise).issuerUrl).toBe(issuerUrl);
      expect(sessionStorage.getItem('vezha_oidc_config')).toContain(issuerUrl);
      expect(localStorage.getItem('vezha_oidc_config')).toBeNull();
    },
  );

  it('a tampered cached config is dropped and fetched again; a stale localStorage copy is removed', async () => {
    sessionStorage.setItem(
      'vezha_oidc_config',
      JSON.stringify({ issuerUrl: 'https://attacker@evil.example', clientId: 'x' }),
    );
    localStorage.setItem('vezha_oidc_config', JSON.stringify({ issuerUrl: 'https://old.example', clientId: 'x' }));
    const promise = service.loadOidcConfig();
    httpTesting
      .expectOne('/api/auth/oidc-config')
      .flush({ issuerUrl: 'https://kk.example.io/realms/vezha', clientId: 'vezha-api' });
    expect((await promise).issuerUrl).toBe('https://kk.example.io/realms/vezha');
    expect(localStorage.getItem('vezha_oidc_config')).toBeNull();
  });
});
