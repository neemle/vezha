import { TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { HttpClient, provideHttpClient, withInterceptors } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { Component } from '@angular/core';
import { provideRouter } from '@angular/router';
import { TranslateModule } from '@ngx-translate/core';
import { authInterceptor } from './auth.interceptor';
import { AuthService, RefreshOutcome } from './auth.service';

/** The legacy localStorage access token a pre-cutover SPA left behind; it must never be sent. */
const TOKEN_KEY = 'vezha_access_token';

@Component({ standalone: true, template: '' })
class DummyComponent {}

describe('authInterceptor', () => {
  let httpClient: HttpClient;
  let httpTesting: HttpTestingController;
  let authServiceSpy: {
    getRefreshToken: ReturnType<typeof vi.fn>;
    refreshSession: ReturnType<typeof vi.fn>;
    login: ReturnType<typeof vi.fn>;
  };

  beforeEach(() => {
    localStorage.clear();

    authServiceSpy = {
      getRefreshToken: vi.fn().mockReturnValue(null),
      refreshSession: vi.fn().mockResolvedValue('denied' as RefreshOutcome),
      login: vi.fn().mockResolvedValue(undefined),
    };

    TestBed.configureTestingModule({
      imports: [TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideHttpClient(withInterceptors([authInterceptor])),
        provideHttpClientTesting(),
        provideRouter([{ path: 'auth/login', component: DummyComponent }]),
        { provide: AuthService, useValue: authServiceSpy },
      ],
    });

    httpClient = TestBed.inject(HttpClient);
    httpTesting = TestBed.inject(HttpTestingController);
  });

  afterEach(() => {
    httpTesting.verify();
    localStorage.clear();
  });

  it('should not add Authorization header to oidc-config requests', () => {
    localStorage.setItem(TOKEN_KEY, 'some-token');

    httpClient.get('/api/auth/oidc-config').subscribe();

    const req = httpTesting.expectOne('/api/auth/oidc-config');
    expect(req.request.headers.has('Authorization')).toBe(false);
    req.flush({});
  });

  // FLIPPED (VEZHA-23 N-F1). Before: 'should add Authorization header when token is present' expected
  // `Bearer my-access-token`, i.e. a leftover localStorage token was sent on every request.
  // After: it is never sent, whatever the URL or method, and the cookie path is untouched.
  // Planted failure: re-add `Authorization: Bearer ${localStorage.getItem('vezha_access_token')}` to decorate().
  it.each([
    ['GET', '/api/clusters'],
    ['POST', '/api/clusters'],
    ['GET', '/api/auth/me'],
    ['GET', 'https://third-party.example/data.json'],
    ['GET', '/assets/i18n/en.json'],
  ])('never sends a leftover localStorage token as a Bearer: %s %s', (method, url) => {
    localStorage.setItem(TOKEN_KEY, 'my-access-token');

    httpClient.request(method, url, { body: method === 'POST' ? {} : undefined }).subscribe();

    const req = httpTesting.expectOne(url);
    expect(req.request.headers.has('Authorization')).toBe(false);
    expect(JSON.stringify(req.request.headers.keys())).not.toContain('my-access-token');
    expect(req.request.urlWithParams).not.toContain('my-access-token');
    // cookie auth still attaches: credentials go with /api requests only
    expect(req.request.withCredentials).toBe(url.startsWith('/api'));
    req.flush({});
  });

  it('does not overwrite an Authorization header the caller set itself', () => {
    localStorage.setItem(TOKEN_KEY, 'my-access-token');

    httpClient.get('/api/clusters', { headers: { Authorization: 'Bearer caller-own' } }).subscribe();

    const req = httpTesting.expectOne('/api/clusters');
    expect(req.request.headers.get('Authorization')).toBe('Bearer caller-own');
    req.flush([]);
  });

  it('should not add Authorization header when no token is present', () => {
    localStorage.removeItem(TOKEN_KEY);

    httpClient.get('/api/clusters').subscribe();

    const req = httpTesting.expectOne('/api/clusters');
    expect(req.request.headers.has('Authorization')).toBe(false);
    req.flush([]);
  });

  it('should pass through non-401 errors', () => {
    localStorage.setItem(TOKEN_KEY, 'my-token');
    let errorCaught = false;

    httpClient.get('/api/clusters').subscribe({
      error: () => {
        errorCaught = true;
      },
    });

    const req = httpTesting.expectOne('/api/clusters');
    req.flush({}, { status: 500, statusText: 'Server Error' });

    expect(errorCaught).toBe(true);
    expect(authServiceSpy.refreshSession).not.toHaveBeenCalled();
  });

  it.each([500, 503, 403])('a %i on /api/auth/me is passed through without refresh or login', async (status) => {
    let caught: { status: number } | null = null;
    httpClient.get('/api/auth/me').subscribe({ error: (e) => { caught = e; } });

    httpTesting.expectOne('/api/auth/me').flush({}, { status, statusText: 'x' });
    await Promise.resolve();

    expect(caught).not.toBeNull();
    expect((caught as unknown as { status: number }).status).toBe(status);
    expect(authServiceSpy.refreshSession).not.toHaveBeenCalled();
    expect(authServiceSpy.login).not.toHaveBeenCalled();
  });

  it('on 401 refreshes, then retries the original request and delivers its response', async () => {
    localStorage.setItem(TOKEN_KEY, 'expired-token');
    authServiceSpy.refreshSession.mockResolvedValue('ok' as RefreshOutcome);
    const results: unknown[] = [];

    httpClient.get('/api/clusters').subscribe({ next: (v) => results.push(v) });

    httpTesting.expectOne('/api/clusters').flush({}, { status: 401, statusText: 'Unauthorized' });
    await vi.waitFor(() => expect(authServiceSpy.refreshSession).toHaveBeenCalledTimes(1));

    const retry = await vi.waitFor(() => {
      const [r] = httpTesting.match('/api/clusters');
      expect(r).toBeDefined();
      return r;
    });
    retry.flush([{ id: '1' }]);

    expect(results).toEqual([[{ id: '1' }]]);
    expect(authServiceSpy.login).not.toHaveBeenCalled();
  });

  it('calls login and surfaces the 401 when the refresh is denied (401/403)', async () => {
    localStorage.setItem(TOKEN_KEY, 'expired-token');
    authServiceSpy.refreshSession.mockResolvedValue('denied' as RefreshOutcome);
    let status = 0;

    httpClient.get('/api/clusters').subscribe({ error: (e) => { status = e.status; } });
    httpTesting.expectOne('/api/clusters').flush({}, { status: 401, statusText: 'Unauthorized' });

    await vi.waitFor(() => expect(authServiceSpy.login).toHaveBeenCalledTimes(1));
    expect(status).toBe(401);
  });

  it('keeps the session (no login redirect) and surfaces the 401 when the refresh is unavailable (5xx/network)', async () => {
    localStorage.setItem(TOKEN_KEY, 'expired-token');
    authServiceSpy.refreshSession.mockResolvedValue('unavailable' as RefreshOutcome);
    let status = 0;

    httpClient.get('/api/clusters').subscribe({ error: (e) => { status = e.status; } });
    httpTesting.expectOne('/api/clusters').flush({}, { status: 401, statusText: 'Unauthorized' });

    await vi.waitFor(() => expect(status).toBe(401));
    expect(authServiceSpy.login).not.toHaveBeenCalled();
    httpTesting.expectNone('/api/clusters'); // and no retry of the original request
  });

  it('concurrent 401s all wait on the shared refresh and are all retried', async () => {
    let release!: (o: RefreshOutcome) => void;
    const shared = new Promise<RefreshOutcome>((resolve) => { release = resolve; });
    authServiceSpy.refreshSession.mockReturnValue(shared);
    const results: string[] = [];

    httpClient.get('/api/a').subscribe({ next: () => results.push('a') });
    httpClient.get('/api/b').subscribe({ next: () => results.push('b') });
    httpTesting.expectOne('/api/a').flush({}, { status: 401, statusText: 'Unauthorized' });
    httpTesting.expectOne('/api/b').flush({}, { status: 401, statusText: 'Unauthorized' });

    expect(authServiceSpy.refreshSession).toHaveBeenCalledTimes(2); // both join; the service dedupes
    httpTesting.expectNone('/api/a');
    httpTesting.expectNone('/api/b');

    release('ok');
    await vi.waitFor(() => {
      expect(httpTesting.match('/api/a').map((r) => r.flush({}))).toHaveLength(1);
    });
    await vi.waitFor(() => {
      expect(httpTesting.match('/api/b').map((r) => r.flush({}))).toHaveLength(1);
    });
    expect(results.sort()).toEqual(['a', 'b']);
  });

  it('a request cancelled mid-refresh does not wedge later 401 handling', async () => {
    let release!: (o: RefreshOutcome) => void;
    authServiceSpy.refreshSession.mockReturnValueOnce(
      new Promise<RefreshOutcome>((resolve) => { release = resolve; }),
    );
    const first = httpClient.get('/api/clusters').subscribe();
    httpTesting.expectOne('/api/clusters').flush({}, { status: 401, statusText: 'Unauthorized' });
    first.unsubscribe(); // component destroyed while the refresh is pending
    release('unavailable');

    authServiceSpy.refreshSession.mockResolvedValue('ok' as RefreshOutcome);
    httpClient.get('/api/other').subscribe();
    httpTesting.expectOne('/api/other').flush({}, { status: 401, statusText: 'Unauthorized' });

    await vi.waitFor(() => expect(authServiceSpy.refreshSession).toHaveBeenCalledTimes(2));
    await vi.waitFor(() => expect(httpTesting.match('/api/other')).toHaveLength(1));
  });

  it('does not loop on the refresh endpoint own 401', () => {
    let status = 0;
    httpClient.post('/api/auth/refresh-cookie', {}).subscribe({ error: (e) => { status = e.status; } });

    httpTesting.expectOne('/api/auth/refresh-cookie').flush({}, { status: 401, statusText: 'Unauthorized' });

    expect(status).toBe(401);
    expect(authServiceSpy.refreshSession).not.toHaveBeenCalled();
    expect(authServiceSpy.login).not.toHaveBeenCalled();
  });

  it('a retried request that 401s again is not refreshed a second time (no loop)', async () => {
    authServiceSpy.refreshSession.mockResolvedValue('ok' as RefreshOutcome);
    let status = 0;

    httpClient.get('/api/clusters').subscribe({ error: (e) => { status = e.status; } });
    httpTesting.expectOne('/api/clusters').flush({}, { status: 401, statusText: 'Unauthorized' });
    const retry = await vi.waitFor(() => {
      const [r] = httpTesting.match('/api/clusters');
      expect(r).toBeDefined();
      return r;
    });
    retry.flush({}, { status: 401, statusText: 'Unauthorized' });

    expect(status).toBe(401);
    expect(authServiceSpy.refreshSession).toHaveBeenCalledTimes(1);
  });

  // --- VEZHA-212 QA additions ---------------------------------------------

  describe('CSRF token rotation across the refresh (backend mints a new csrf_token on every refresh-cookie)', () => {
    const clearCsrf = () => { document.cookie = 'csrf_token=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/'; };
    beforeEach(clearCsrf);
    afterEach(clearCsrf);

    it('the retried POST carries the NEW X-CSRF-Token, not the one captured before the refresh', async () => {
      document.cookie = 'csrf_token=old-token; path=/';
      authServiceSpy.refreshSession.mockImplementation(async () => {
        document.cookie = 'csrf_token=new-token; path=/';
        return 'ok' as RefreshOutcome;
      });
      const results: unknown[] = [];

      httpClient.post('/api/things', { a: 1 }).subscribe({ next: (v) => results.push(v) });
      const first = httpTesting.expectOne('/api/things');
      expect(first.request.headers.get('X-CSRF-Token')).toBe('old-token');
      first.flush({}, { status: 401, statusText: 'Unauthorized' });

      const retry = await vi.waitFor(() => {
        const [r] = httpTesting.match('/api/things');
        expect(r).toBeDefined();
        return r;
      });
      expect(retry.request.headers.get('X-CSRF-Token')).toBe('new-token');
      retry.flush({ ok: true });
      expect(results).toEqual([{ ok: true }]);
    });

    it('a csrf cookie that vanished with the refresh leaves no stale header on the retry', async () => {
      document.cookie = 'csrf_token=old-token; path=/';
      authServiceSpy.refreshSession.mockImplementation(async () => {
        clearCsrf();
        return 'ok' as RefreshOutcome;
      });

      httpClient.delete('/api/things/1').subscribe();
      httpTesting.expectOne('/api/things/1').flush({}, { status: 401, statusText: 'Unauthorized' });

      const retry = await vi.waitFor(() => {
        const [r] = httpTesting.match('/api/things/1');
        expect(r).toBeDefined();
        return r;
      });
      expect(retry.request.headers.has('X-CSRF-Token')).toBe(false);
      retry.flush({});
    });

    // FLIPPED (VEZHA-23 N-F1): was 'the retry keeps credentials and the legacy Bearer header ...'
    // and expected `Bearer legacy`; the retry now carries credentials and NO Authorization header.
    it('the retry keeps credentials, sends no Bearer from storage, and a GET never gets a CSRF header', async () => {
      document.cookie = 'csrf_token=t; path=/';
      localStorage.setItem(TOKEN_KEY, 'legacy');
      authServiceSpy.refreshSession.mockResolvedValue('ok' as RefreshOutcome);

      httpClient.get('/api/things').subscribe();
      httpTesting.expectOne('/api/things').flush({}, { status: 401, statusText: 'Unauthorized' });
      const retry = await vi.waitFor(() => {
        const [r] = httpTesting.match('/api/things');
        expect(r).toBeDefined();
        return r;
      });
      expect(retry.request.withCredentials).toBe(true);
      expect(retry.request.headers.has('Authorization')).toBe(false);
      expect(retry.request.headers.has('X-CSRF-Token')).toBe(false);
      retry.flush({});
    });
  });

  it('a cancelled refresh (user logged out while waiting) surfaces the 401 without a login redirect or retry', async () => {
    authServiceSpy.refreshSession.mockResolvedValue('cancelled' as RefreshOutcome);
    let status = 0;

    httpClient.get('/api/clusters').subscribe({ error: (e) => { status = e.status; } });
    httpTesting.expectOne('/api/clusters').flush({}, { status: 401, statusText: 'Unauthorized' });

    await vi.waitFor(() => expect(status).toBe(401));
    expect(authServiceSpy.login).not.toHaveBeenCalled();
    httpTesting.expectNone('/api/clusters');
  });

  it('a 401 on an /auth/ route is left to the page: no refresh, no login', () => {
    window.history.pushState({}, '', '/auth/callback');
    try {
      let status = 0;
      httpClient.get('/api/clusters').subscribe({ error: (e) => { status = e.status; } });
      httpTesting.expectOne('/api/clusters').flush({}, { status: 401, statusText: 'Unauthorized' });
      expect(status).toBe(401);
      expect(authServiceSpy.refreshSession).not.toHaveBeenCalled();
      expect(authServiceSpy.login).not.toHaveBeenCalled();
    } finally {
      window.history.pushState({}, '', '/');
    }
  });
});

/**
 * The interceptor against the REAL AuthService with fetch stubbed: the
 * VEZHA-212 scenario end to end (a 401 on an API call whose refresh then
 * meets a backend outage).
 */
describe('authInterceptor + AuthService during a backend outage (VEZHA-212)', () => {
  let httpClient: HttpClient;
  let httpTesting: HttpTestingController;
  let auth: AuthService;
  let fetchMock: ReturnType<typeof vi.fn>;
  const USER = { id: 'u1', email: 'a@b.c', name: 'A', isPlatformAdmin: false };

  function res(status: number): Response {
    return {
      ok: status >= 200 && status < 300,
      status,
      headers: { get: () => null },
      json: async () => ({ user: USER }),
    } as unknown as Response;
  }

  beforeEach(() => {
    localStorage.clear();
    vi.useFakeTimers();
    vi.spyOn(Math, 'random').mockReturnValue(1);
    fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);

    TestBed.configureTestingModule({
      providers: [
        provideZonelessChangeDetection(),
        provideHttpClient(withInterceptors([authInterceptor])),
        provideHttpClientTesting(),
        provideRouter([]),
      ],
    });
    auth = TestBed.inject(AuthService);
    httpClient = TestBed.inject(HttpClient);
    httpTesting = TestBed.inject(HttpTestingController);
    auth.currentUser.set({ ...USER });
    localStorage.setItem('vezha_user_profile', JSON.stringify(USER));
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    httpTesting.verify();
    localStorage.clear();
  });

  it('refresh 503 after an API 401: session kept, no login redirect, refresh retried with backoff', async () => {
    const login = vi.spyOn(auth, 'login').mockResolvedValue();
    fetchMock.mockResolvedValue(res(503));
    let status = 0;

    httpClient.get('/api/clusters').subscribe({ error: (e) => { status = e.status; } });
    httpTesting.expectOne('/api/clusters').flush({}, { status: 401, statusText: 'Unauthorized' });
    await vi.advanceTimersByTimeAsync(10 * 60_000);

    expect(status).toBe(401);
    expect(fetchMock).toHaveBeenCalledTimes(6);
    expect(login).not.toHaveBeenCalled();
    expect(auth.currentUser()?.id).toBe('u1');
    expect(localStorage.getItem('vezha_user_profile')).not.toBeNull();
  });

  it('refresh 503 then 200: the original request is retried and succeeds', async () => {
    fetchMock.mockResolvedValueOnce(res(503)).mockResolvedValue(res(200));
    const results: unknown[] = [];

    httpClient.get('/api/clusters').subscribe({ next: (v) => results.push(v) });
    httpTesting.expectOne('/api/clusters').flush({}, { status: 401, statusText: 'Unauthorized' });
    await vi.advanceTimersByTimeAsync(1_000);

    httpTesting.expectOne('/api/clusters').flush([{ id: 1 }]);
    expect(results).toEqual([[{ id: 1 }]]);
  });

  it('refresh 401 after an API 401: session cleared and login redirect', async () => {
    const login = vi.spyOn(auth, 'login').mockResolvedValue();
    fetchMock.mockResolvedValue(res(401));

    httpClient.get('/api/clusters').subscribe({ error: () => undefined });
    httpTesting.expectOne('/api/clusters').flush({}, { status: 401, statusText: 'Unauthorized' });
    await vi.advanceTimersByTimeAsync(0);

    expect(login).toHaveBeenCalledTimes(1);
    expect(auth.currentUser()).toBeNull();
  });

  it('two concurrent API 401s cause a single refresh request', async () => {
    fetchMock.mockResolvedValue(res(200));

    httpClient.get('/api/a').subscribe();
    httpClient.get('/api/b').subscribe();
    httpTesting.expectOne('/api/a').flush({}, { status: 401, statusText: 'Unauthorized' });
    httpTesting.expectOne('/api/b').flush({}, { status: 401, statusText: 'Unauthorized' });
    await vi.advanceTimersByTimeAsync(0);

    expect(fetchMock).toHaveBeenCalledTimes(1);
    httpTesting.expectOne('/api/a').flush({});
    httpTesting.expectOne('/api/b').flush({});
  });

  // --- VEZHA-212 QA additions -------------------------------------------

  const unauthorized = { status: 401, statusText: 'Unauthorized' };

  it('concurrent 401s with a mixed refresh history (503, 503, then 200) are all retried off ONE cycle', async () => {
    fetchMock.mockResolvedValueOnce(res(503)).mockResolvedValueOnce(res(503)).mockResolvedValue(res(200));
    const done: string[] = [];

    httpClient.get('/api/a').subscribe({ next: () => done.push('a') });
    httpTesting.expectOne('/api/a').flush({}, unauthorized);
    await vi.advanceTimersByTimeAsync(1_500); // cycle is backing off; b arrives mid-cycle
    httpClient.get('/api/b').subscribe({ next: () => done.push('b') });
    httpTesting.expectOne('/api/b').flush({}, unauthorized);
    httpClient.get('/api/c').subscribe({ next: () => done.push('c') });
    httpTesting.expectOne('/api/c').flush({}, unauthorized);
    await vi.advanceTimersByTimeAsync(5_000);

    expect(fetchMock).toHaveBeenCalledTimes(3);
    for (const k of ['a', 'b', 'c']) httpTesting.expectOne(`/api/${k}`).flush({});
    expect(done.sort()).toEqual(['a', 'b', 'c']);
    expect(auth.currentUser()?.id).toBe('u1');
  });

  it('concurrent 401s whose shared cycle is denied all surface their 401 and the session is gone once', async () => {
    const login = vi.spyOn(auth, 'login').mockResolvedValue();
    fetchMock.mockResolvedValueOnce(res(503)).mockResolvedValue(res(403));
    const statuses: number[] = [];

    for (const k of ['a', 'b']) {
      httpClient.get(`/api/${k}`).subscribe({ error: (e) => statuses.push(e.status) });
      httpTesting.expectOne(`/api/${k}`).flush({}, unauthorized);
    }
    await vi.advanceTimersByTimeAsync(10 * 60_000);

    expect(statuses).toEqual([401, 401]);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(auth.currentUser()).toBeNull();
    expect(login).toHaveBeenCalledTimes(2); // one per waiting request; AuthService.login() coalesces them (see its spec)
  });

  it('a request cancelled mid-backoff does not stop the shared cycle, wedge the slot, or log anyone out', async () => {
    fetchMock.mockResolvedValue(res(503));
    const sub = httpClient.get('/api/a').subscribe({ error: () => undefined });
    httpTesting.expectOne('/api/a').flush({}, unauthorized);
    await vi.advanceTimersByTimeAsync(100);
    sub.unsubscribe(); // component destroyed while the refresh backs off

    await vi.advanceTimersByTimeAsync(10 * 60_000);
    expect(fetchMock).toHaveBeenCalledTimes(6); // the cycle ran to its bound, once
    expect(auth.currentUser()?.id).toBe('u1');

    // The slot is free: a later 401 starts a fresh cycle and its retry succeeds.
    fetchMock.mockReset();
    fetchMock.mockResolvedValue(res(200));
    const results: unknown[] = [];
    httpClient.get('/api/b').subscribe({ next: (v) => results.push(v) });
    httpTesting.expectOne('/api/b').flush({}, unauthorized);
    await vi.advanceTimersByTimeAsync(0);
    httpTesting.expectOne('/api/b').flush({ fine: true });
    expect(results).toEqual([{ fine: true }]);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('logout during the refresh backoff: no login() redirect fights logout, nothing is resurrected', async () => {
    const login = vi.spyOn(auth, 'login').mockResolvedValue();
    vi.spyOn(auth, 'loadOidcConfig').mockResolvedValue({ issuerUrl: 'https://kk.test/realms/v', clientId: 'c' });
    fetchMock.mockImplementation((url: string) =>
      String(url).includes('/logout') ? new Promise<Response>(() => undefined) : Promise.resolve(res(503)),
    );
    let status = 0;

    httpClient.get('/api/a').subscribe({ error: (e) => { status = e.status; } });
    httpTesting.expectOne('/api/a').flush({}, unauthorized);
    await vi.advanceTimersByTimeAsync(100); // backing off after the first 503
    void auth.logout();
    await vi.advanceTimersByTimeAsync(60_000);

    expect(status).toBe(401);
    expect(login).not.toHaveBeenCalled();
    expect(fetchMock.mock.calls.filter(([u]) => String(u).includes('refresh-cookie'))).toHaveLength(1);
  });

  describe('restoreSession through the real interceptor', () => {
    // The AuthService constructor fires the first /me while the interceptor
    // runs, i.e. while the service is still being constructed. The interceptor
    // therefore must not inject(AuthService) eagerly (NG0200, which used to
    // drop the first /me and cost one of its 6 attempts; VEZHA-212 TL).
    function bootWithCachedProfile(): void {
      TestBed.resetTestingModule();
      localStorage.setItem('vezha_user_profile', JSON.stringify(USER));
      TestBed.configureTestingModule({
        providers: [
          provideZonelessChangeDetection(),
          provideHttpClient(withInterceptors([authInterceptor])),
          provideHttpClientTesting(),
          provideRouter([]),
        ],
      });
      httpTesting = TestBed.inject(HttpTestingController);
      auth = TestBed.inject(AuthService);
    }

    it('the first /me reaches the network during construction, with no timer wait (interceptor does not inject the half-built AuthService)', () => {
      bootWithCachedProfile();

      // No timers advanced, no await: it must already be pending.
      const req = httpTesting.expectOne('/api/auth/me');
      expect(req.request.withCredentials).toBe(true);
      req.flush(USER);
      expect(auth.currentUser()?.id).toBe('u1');
    });

    // FLIPPED (VEZHA-23 N-F1): was 'the first /me carries the legacy Bearer token read without the
    // AuthService' (expected `Bearer legacy-token`). With the real AuthService the leftover key is
    // purged before the first /me and no Authorization header is sent.
    // Planted failures: re-add the Bearer block to the interceptor; or drop purgeLegacyToken().
    it('the first /me carries no Bearer from a leftover token, and the leftover key is purged on boot', () => {
      localStorage.setItem(TOKEN_KEY, 'legacy-token');
      bootWithCachedProfile();

      const req = httpTesting.expectOne('/api/auth/me');
      expect(req.request.headers.has('Authorization')).toBe(false);
      expect(localStorage.getItem(TOKEN_KEY)).toBeNull();
      req.flush(USER);
    });

    it('/me 401 + refresh 503 runs exactly ONE bounded refresh cycle and keeps the session', async () => {
      bootWithCachedProfile();
      const login = vi.spyOn(auth, 'login').mockResolvedValue();
      fetchMock.mockResolvedValue(res(503));

      httpTesting.expectOne('/api/auth/me').flush({}, unauthorized);
      await vi.advanceTimersByTimeAsync(10 * 60_000);

      expect(fetchMock).toHaveBeenCalledTimes(6); // not 12
      expect(login).not.toHaveBeenCalled();
      expect(auth.currentUser()?.id).toBe('u1');
      expect(localStorage.getItem('vezha_user_profile')).not.toBeNull();
    });

    it('/me 401 + refresh 401 ends the session with one refresh request and one login redirect', async () => {
      bootWithCachedProfile();
      const login = vi.spyOn(auth, 'login').mockResolvedValue();
      fetchMock.mockResolvedValue(res(401));

      httpTesting.expectOne('/api/auth/me').flush({}, unauthorized);
      await vi.advanceTimersByTimeAsync(10_000);

      expect(fetchMock).toHaveBeenCalledTimes(1); // not 2
      expect(login).toHaveBeenCalledTimes(1);
      expect(auth.currentUser()).toBeNull();
    });

    it('/me 503 for a while, then 200: the cached session is never dropped and the profile refreshes', async () => {
      bootWithCachedProfile();
      fetchMock.mockResolvedValue(res(200));
      httpTesting.expectOne('/api/auth/me').flush({}, { status: 503, statusText: 'x' });
      expect(auth.currentUser()?.id).toBe('u1');
      await vi.advanceTimersByTimeAsync(2_000);
      httpTesting.expectOne('/api/auth/me').flush({ ...USER, name: 'Back' });
      expect(auth.currentUser()?.name).toBe('Back');
      expect(fetchMock).not.toHaveBeenCalled();
    });
  });
});
