import { TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { provideRouter } from '@angular/router';
import { AuthService } from './auth.service';

function createValidJwt(payload: Record<string, unknown>): string {
  const header = btoa(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const body = btoa(JSON.stringify(payload));
  const signature = btoa('fake-signature');
  return `${header}.${body}.${signature}`;
}

describe('AuthService', () => {
  let service: AuthService;
  let httpTesting: HttpTestingController;

  const validPayload = {
    sub: 'user-123',
    email: 'test@example.com',
    is_platform_admin: 'False',
    exp: Math.floor(Date.now() / 1000) + 3600,
    iat: Math.floor(Date.now() / 1000),
    token_type: 'access',
  };

  const validToken = createValidJwt(validPayload);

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
    localStorage.clear();
    sessionStorage.clear();
  });

  it('should create an instance', () => {
    expect(service).toBeTruthy();
  });

  it('should start with null currentUser when no token in storage', () => {
    expect(service.currentUser()).toBeNull();
  });

  it('should start as not authenticated when no token', () => {
    expect(service.isAuthenticated()).toBe(false);
  });

  it('should start as not platform admin when no token', () => {
    expect(service.isPlatformAdmin()).toBe(false);
  });

  describe('loadOidcConfig', () => {
    it('should fetch OIDC config from /api/auth/oidc-config', async () => {
      const configPromise = service.loadOidcConfig();

      const req = httpTesting.expectOne('/api/auth/oidc-config');
      expect(req.request.method).toBe('GET');
      req.flush({ issuerUrl: 'https://kk.test.io/realms/vezha', clientId: 'vezha-app' });

      const config = await configPromise;
      expect(config.issuerUrl).toBe('https://kk.test.io/realms/vezha');
      expect(config.clientId).toBe('vezha-app');
    });

    it('should cache OIDC config after first fetch', async () => {
      const configPromise1 = service.loadOidcConfig();

      const req = httpTesting.expectOne('/api/auth/oidc-config');
      req.flush({ issuerUrl: 'https://kk.test.io/realms/vezha', clientId: 'vezha-app' });

      await configPromise1;

      // Second call should not make another HTTP request
      const config2 = await service.loadOidcConfig();
      httpTesting.expectNone('/api/auth/oidc-config');
      expect(config2.clientId).toBe('vezha-app');
    });
  });

  // VEZHA-23 F-H2: no client-side token accessor is left (the session is the HttpOnly cookie pair).
  describe('no client-side token accessors', () => {
    it('AuthService exposes no getAccessToken / getRefreshToken', () => {
      expect((service as unknown as Record<string, unknown>)['getAccessToken']).toBeUndefined();
      expect((service as unknown as Record<string, unknown>)['getRefreshToken']).toBeUndefined();
    });
  });

  describe('session restore', () => {
    // After v1.11.30 the SPA is cookie-only. restoreSession no
    // longer decodes a JWT from localStorage; instead it asks the
    // backend `/api/auth/me` whenever any indicator suggests a
    // session might exist (cached profile, legacy access token, or
    // a csrf_token cookie set by the backend). Without any indicator
    // the constructor stays quiet — no /me request — so the login
    // page doesn't burst 401s on every cold load.

    function freshService(): { svc: AuthService; http: HttpTestingController } {
      TestBed.resetTestingModule();
      TestBed.configureTestingModule({
        providers: [
          provideZonelessChangeDetection(),
          provideHttpClient(),
          provideHttpClientTesting(),
          provideRouter([]),
        ],
      });
      const svc = TestBed.inject(AuthService);
      const http = TestBed.inject(HttpTestingController);
      return { svc, http };
    }

    it('issues no /api/auth/me call when no session indicators exist', () => {
      const { http } = freshService();
      // Nothing in storage and no csrf cookie — restoreSession
      // should short-circuit. httpTesting.verify() in afterEach
      // would fail if a request had been issued.
      http.expectNone('/api/auth/me');
    });

    it('hydrates currentUser from cached profile and refreshes via /api/auth/me', () => {
      localStorage.setItem('vezha_user_profile', JSON.stringify({
        id: 'user-123',
        email: 'test@example.com',
        name: 'Test User',
        isPlatformAdmin: true,
      }));
      const { svc, http } = freshService();

      // Optimistic hydration from cache should populate currentUser
      // synchronously.
      expect(svc.currentUser()?.name).toBe('Test User');
      expect(svc.isPlatformAdmin()).toBe(true);

      // Then the constructor fires /api/auth/me to refresh.
      const req = http.expectOne('/api/auth/me');
      req.flush({
        id: 'user-123',
        email: 'test@example.com',
        name: 'Test User Updated',
        isPlatformAdmin: true,
      });
      expect(svc.currentUser()?.name).toBe('Test User Updated');
    });

    // FLIPPED (VEZHA-23 N-F1). Before: 'issues /api/auth/me when a legacy access token is in
    // localStorage' (a leftover token counted as a session indicator). After: the token is purged at
    // construction, before restoreSession, so it is neither used nor an indicator.
    // Planted failures: remove purgeLegacyToken() from the constructor; re-add the `hasLegacyToken` indicator.
    it('purges a leftover access token on startup and does not treat it as a session', () => {
      localStorage.setItem('vezha_access_token', validToken);
      const { svc, http } = freshService();
      expect(localStorage.getItem('vezha_access_token')).toBeNull();
      expect(svc.currentUser()).toBeNull();
      http.expectNone('/api/auth/me');
    });

    // VEZHA-23 F-H2: the refresh and id tokens are purged at startup exactly like the access token.
    // Planted failures: drop REFRESH_TOKEN_KEY or ID_TOKEN_KEY from LEGACY_TOKEN_KEYS.
    it('purges a leftover refresh token and id token on startup, not only the access token', () => {
      localStorage.setItem('vezha_access_token', validToken);
      localStorage.setItem('vezha_refresh_token', 'leftover-refresh');
      localStorage.setItem('vezha_id_token', 'leftover-id');
      const { svc, http } = freshService();
      expect(localStorage.getItem('vezha_access_token')).toBeNull();
      expect(localStorage.getItem('vezha_refresh_token')).toBeNull();
      expect(localStorage.getItem('vezha_id_token')).toBeNull();
      expect(svc.currentUser()).toBeNull();
      http.expectNone('/api/auth/me');
    });

    it('purges the refresh and id tokens also on the OIDC callback route', () => {
      window.history.pushState({}, '', '/auth/callback');
      try {
        localStorage.setItem('vezha_refresh_token', 'leftover-refresh');
        localStorage.setItem('vezha_id_token', 'leftover-id');
        freshService();
        expect(localStorage.getItem('vezha_refresh_token')).toBeNull();
        expect(localStorage.getItem('vezha_id_token')).toBeNull();
      } finally {
        window.history.pushState({}, '', '/');
      }
    });

    it('purging the refresh and id tokens keeps a cached profile session working', () => {
      localStorage.setItem('vezha_refresh_token', 'leftover-refresh');
      localStorage.setItem('vezha_id_token', 'leftover-id');
      localStorage.setItem('vezha_user_profile', JSON.stringify({
        id: 'user-123', email: 'test@example.com', name: 'Test User', isPlatformAdmin: false,
      }));
      const { svc, http } = freshService();
      expect(localStorage.getItem('vezha_refresh_token')).toBeNull();
      expect(localStorage.getItem('vezha_id_token')).toBeNull();
      expect(svc.currentUser()?.id).toBe('user-123');
      http.expectOne('/api/auth/me').flush({
        id: 'user-123', email: 'test@example.com', name: 'Test User', isPlatformAdmin: false,
      });
    });

    it('purges the leftover token also on the OIDC callback route, where restoreSession is skipped', () => {
      window.history.pushState({}, '', '/auth/callback');
      try {
        localStorage.setItem('vezha_access_token', validToken);
        const { http } = freshService();
        expect(localStorage.getItem('vezha_access_token')).toBeNull();
        http.expectNone('/api/auth/me');
      } finally {
        window.history.pushState({}, '', '/');
      }
    });

    it('purges the leftover token but keeps a cached profile session working', () => {
      localStorage.setItem('vezha_access_token', validToken);
      localStorage.setItem('vezha_user_profile', JSON.stringify({
        id: 'user-123', email: 'test@example.com', name: 'Test User', isPlatformAdmin: false,
      }));
      const { svc, http } = freshService();
      expect(localStorage.getItem('vezha_access_token')).toBeNull();
      expect(svc.currentUser()?.id).toBe('user-123');
      http.expectOne('/api/auth/me').flush({
        id: 'user-123', email: 'test@example.com', name: 'Test User', isPlatformAdmin: false,
      });
    });

    it('a blocked localStorage does not make the constructor throw', () => {
      const real = Storage.prototype.removeItem;
      vi.spyOn(Storage.prototype, 'removeItem').mockImplementation(function (this: Storage, key: string) {
        if (key === 'vezha_access_token') throw new DOMException('blocked', 'SecurityError');
        return real.call(this, key);
      });
      try {
        expect(() => freshService()).not.toThrow();
      } finally {
        vi.restoreAllMocks();
      }
    });
  });

  describe('handleCallback', () => {
    it('should return false on state mismatch', async () => {
      sessionStorage.setItem('vezha_oidc_state', 'expected-state');
      sessionStorage.setItem('vezha_pkce_verifier', 'test-verifier');

      const result = await service.handleCallback('code', 'wrong-state');
      expect(result).toBe(false);
    });

    it('should return false when PKCE verifier is missing', async () => {
      sessionStorage.setItem('vezha_oidc_state', 'state');
      const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);

      const result = await service.handleCallback('code', 'state');
      expect(result).toBe(false);
      // the state matched, so it is the verifier that refused it
      expect(warn).toHaveBeenCalledWith('AUTH_PKCE_MISSING');
      expect(warn).not.toHaveBeenCalledWith('AUTH_STATE_MISMATCH');
      warn.mockRestore();
    });
  });

  // -------------------------------------------------------------------------
  // VEZHA-212: only 401/403 may end the session.
  // -------------------------------------------------------------------------

  const USER = { id: 'user-123', email: 'test@example.com', name: 'Test User', isPlatformAdmin: false };

  interface FakeResponseInit {
    headers?: Record<string, string>;
    body?: unknown;
  }

  function fakeResponse(status: number, init: FakeResponseInit = {}): Response {
    const headers = init.headers ?? {};
    return {
      ok: status >= 200 && status < 300,
      status,
      headers: { get: (name: string) => headers[name] ?? headers[name.toLowerCase()] ?? null },
      json: async () => init.body ?? { user: USER },
    } as unknown as Response;
  }

  function seedSession(svc: AuthService): void {
    svc.currentUser.set({ ...USER });
    localStorage.setItem('vezha_user_profile', JSON.stringify(USER));
  }

  function sessionKept(svc: AuthService): boolean {
    return svc.currentUser()?.id === USER.id && localStorage.getItem('vezha_user_profile') !== null;
  }

  describe('refreshSession / silentRefresh', () => {
    let fetchMock: ReturnType<typeof vi.fn>;

    beforeEach(() => {
      vi.useFakeTimers();
      // Top of the jitter band: delays are exactly 1000, 2000, 4000, 8000, 10000 ms.
      vi.spyOn(Math, 'random').mockReturnValue(1);
      fetchMock = vi.fn();
      vi.stubGlobal('fetch', fetchMock);
      seedSession(service);
    });

    afterEach(() => {
      vi.useRealTimers();
      vi.unstubAllGlobals();
      vi.restoreAllMocks();
    });

    it.each([401, 403])('%i clears the session immediately and does not retry', async (status) => {
      fetchMock.mockResolvedValue(fakeResponse(status));

      await expect(service.refreshSession()).resolves.toBe('denied');

      expect(fetchMock).toHaveBeenCalledTimes(1);
      expect(service.currentUser()).toBeNull();
      expect(localStorage.getItem('vezha_user_profile')).toBeNull();
    });

    it('silentRefresh() resolves false on 401 and true on success', async () => {
      fetchMock.mockResolvedValueOnce(fakeResponse(401));
      await expect(service.silentRefresh()).resolves.toBe(false);

      seedSession(service);
      fetchMock.mockResolvedValueOnce(fakeResponse(200));
      await expect(service.silentRefresh()).resolves.toBe(true);
    });

    const transientFailures: [string, () => void][] = [
      ['500', () => fetchMock.mockResolvedValue(fakeResponse(500))],
      ['503', () => fetchMock.mockResolvedValue(fakeResponse(503))],
      ['429', () => fetchMock.mockResolvedValue(fakeResponse(429))],
      ['network error', () => fetchMock.mockRejectedValue(new TypeError('Failed to fetch'))],
    ];

    it.each(transientFailures)('%s keeps the session and retries with backoff', async (_name, arrange) => {
      arrange();

      const outcome = service.refreshSession();
      await vi.advanceTimersByTimeAsync(0);
      expect(fetchMock).toHaveBeenCalledTimes(1);
      expect(sessionKept(service)).toBe(true);

      await vi.advanceTimersByTimeAsync(999);
      expect(fetchMock).toHaveBeenCalledTimes(1); // first backoff is 1000 ms
      await vi.advanceTimersByTimeAsync(1);
      expect(fetchMock).toHaveBeenCalledTimes(2);
      expect(sessionKept(service)).toBe(true);

      await vi.advanceTimersByTimeAsync(10 * 60_000);
      await expect(outcome).resolves.toBe('unavailable');
      expect(sessionKept(service)).toBe(true);
    });

    it('a 404 (not an authentication verdict) keeps the session without retrying', async () => {
      fetchMock.mockResolvedValue(fakeResponse(404));

      await expect(service.refreshSession()).resolves.toBe('unavailable');

      expect(fetchMock).toHaveBeenCalledTimes(1);
      expect(sessionKept(service)).toBe(true);
    });

    it('an unreadable 200 body is transient, not a logout', async () => {
      const bad = fakeResponse(200);
      (bad as unknown as { json: () => Promise<unknown> }).json = async () => {
        throw new SyntaxError('Unexpected end of JSON input');
      };
      fetchMock.mockResolvedValueOnce(bad).mockResolvedValue(fakeResponse(200));

      const outcome = service.refreshSession();
      await vi.advanceTimersByTimeAsync(1000);

      await expect(outcome).resolves.toBe('ok');
      expect(fetchMock).toHaveBeenCalledTimes(2);
    });

    it('honours Retry-After (seconds) instead of the computed backoff', async () => {
      fetchMock
        .mockResolvedValueOnce(fakeResponse(503, { headers: { 'Retry-After': '7' } }))
        .mockResolvedValue(fakeResponse(200));

      const outcome = service.refreshSession();
      await vi.advanceTimersByTimeAsync(6_999);
      expect(fetchMock).toHaveBeenCalledTimes(1); // plain backoff would already have retried at 1000 ms
      await vi.advanceTimersByTimeAsync(1);
      expect(fetchMock).toHaveBeenCalledTimes(2);

      await expect(outcome).resolves.toBe('ok');
    });

    it('caps a hostile Retry-After at 60 s', async () => {
      fetchMock
        .mockResolvedValueOnce(fakeResponse(503, { headers: { 'Retry-After': '86400' } }))
        .mockResolvedValue(fakeResponse(200));

      const outcome = service.refreshSession();
      await vi.advanceTimersByTimeAsync(59_999);
      expect(fetchMock).toHaveBeenCalledTimes(1);
      await vi.advanceTimersByTimeAsync(1);
      expect(fetchMock).toHaveBeenCalledTimes(2);
      await expect(outcome).resolves.toBe('ok');
    });

    it('backoff doubles, is capped per delay, and attempts are capped overall', async () => {
      const callTimes: number[] = [];
      fetchMock.mockImplementation(async () => {
        callTimes.push(Date.now());
        return fakeResponse(503);
      });

      const outcome = service.refreshSession();
      await vi.advanceTimersByTimeAsync(10 * 60_000);

      await expect(outcome).resolves.toBe('unavailable');
      expect(fetchMock).toHaveBeenCalledTimes(6); // attempt cap
      const gaps = callTimes.slice(1).map((t, i) => t - callTimes[i]);
      expect(gaps).toEqual([1_000, 2_000, 4_000, 8_000, 10_000]); // 16 000 is capped to 10 000

      // No further traffic once the cycle gave up.
      await vi.advanceTimersByTimeAsync(60 * 60_000);
      expect(fetchMock).toHaveBeenCalledTimes(6);
      expect(sessionKept(service)).toBe(true);
    });

    it('success after retries restores the normal flow', async () => {
      const refreshed = { ...USER, name: 'Renamed' };
      fetchMock
        .mockResolvedValueOnce(fakeResponse(503))
        .mockResolvedValueOnce(fakeResponse(500))
        .mockResolvedValueOnce(fakeResponse(200, { body: { user: refreshed } }));

      const outcome = service.refreshSession();
      await vi.advanceTimersByTimeAsync(1_000 + 2_000);

      await expect(outcome).resolves.toBe('ok');
      expect(fetchMock).toHaveBeenCalledTimes(3);
      expect(service.currentUser()?.name).toBe('Renamed');
      expect(JSON.parse(localStorage.getItem('vezha_user_profile') as string).name).toBe('Renamed');

      // A later cycle starts clean: one request, no leftover backoff state.
      fetchMock.mockResolvedValueOnce(fakeResponse(200, { body: { user: refreshed } }));
      await expect(service.refreshSession()).resolves.toBe('ok');
      expect(fetchMock).toHaveBeenCalledTimes(4);
    });

    it('401 after earlier 503s still ends the session', async () => {
      fetchMock.mockResolvedValueOnce(fakeResponse(503)).mockResolvedValue(fakeResponse(401));

      const outcome = service.refreshSession();
      await vi.advanceTimersByTimeAsync(1_000);

      await expect(outcome).resolves.toBe('denied');
      expect(service.currentUser()).toBeNull();
    });

    it('concurrent callers share one refresh cycle', async () => {
      fetchMock.mockResolvedValue(fakeResponse(200));

      const a = service.refreshSession();
      const b = service.refreshSession();
      const c = service.silentRefresh();

      expect(b).toBe(a);
      await expect(Promise.all([a, b, c])).resolves.toEqual(['ok', 'ok', true]);
      expect(fetchMock).toHaveBeenCalledTimes(1);
    });

    it('settles even when the request hangs forever (per-attempt timeout) and releases the shared slot', async () => {
      const hang = (_url: string, init?: RequestInit) =>
        new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')));
        });
      fetchMock.mockImplementation(hang);

      let settled: string | null = null;
      void service.refreshSession().then((o) => { settled = o; });
      await vi.advanceTimersByTimeAsync(15 * 60_000);

      expect(settled).toBe('unavailable');
      expect(sessionKept(service)).toBe(true);

      // The slot is free again: the next caller makes a fresh request that can succeed.
      fetchMock.mockReset();
      fetchMock.mockResolvedValue(fakeResponse(200));
      await expect(service.refreshSession()).resolves.toBe('ok');
      expect(fetchMock).toHaveBeenCalledTimes(1);
    });

    it('releases the shared slot after a failed cycle', async () => {
      fetchMock.mockResolvedValue(fakeResponse(404));
      await service.refreshSession();
      await service.refreshSession();
      expect(fetchMock).toHaveBeenCalledTimes(2);
    });

    it('destroying the service during a backoff settles the pending promise', async () => {
      fetchMock.mockResolvedValue(fakeResponse(503));

      const outcome = service.refreshSession();
      await vi.advanceTimersByTimeAsync(10); // now sleeping in the first backoff
      service.ngOnDestroy();

      await expect(outcome).resolves.toBe('unavailable');
      expect(fetchMock).toHaveBeenCalledTimes(1);
    });

    it('a logout during a backoff stops the cycle and does not resurrect the session', async () => {
      fetchMock.mockResolvedValueOnce(fakeResponse(503)).mockResolvedValue(fakeResponse(200));

      const outcome = service.refreshSession();
      await vi.advanceTimersByTimeAsync(10);
      (service as unknown as { clearSession(): void }).clearSession();
      await vi.advanceTimersByTimeAsync(1_000);

      await expect(outcome).resolves.toBe('cancelled');
      expect(fetchMock).toHaveBeenCalledTimes(1);
      expect(service.currentUser()).toBeNull();
    });

    // --- VEZHA-212 QA additions -------------------------------------------

    it('a refresh that SUCCEEDS after the user logged out does not resurrect the session', async () => {
      let release!: (r: Response) => void;
      fetchMock.mockReturnValueOnce(new Promise<Response>((resolve) => { release = resolve; }));

      const outcome = service.refreshSession();
      await vi.advanceTimersByTimeAsync(10); // request in flight
      (service as unknown as { clearSession(): void }).clearSession(); // logout completes meanwhile
      release(fakeResponse(200));

      await expect(outcome).resolves.toBe('cancelled');
      expect(service.currentUser()).toBeNull();
      expect(localStorage.getItem('vezha_user_profile')).toBeNull();
    });

    it('logout() stops a waiting cycle immediately (before its own requests finish) and the cycle reports cancelled', async () => {
      vi.spyOn(service, 'loadOidcConfig').mockResolvedValue({ issuerUrl: 'https://kk.test/realms/v', clientId: 'c' });
      // The refresh endpoint is down; /api/auth/logout never answers during the outage.
      fetchMock.mockImplementation((url: string) =>
        String(url).includes('/logout') ? new Promise<Response>(() => undefined) : Promise.resolve(fakeResponse(503)),
      );

      const outcome = service.refreshSession();
      await vi.advanceTimersByTimeAsync(10); // sleeping in the first backoff
      const refreshCalls = () => fetchMock.mock.calls.filter(([u]) => String(u).includes('refresh-cookie')).length;
      expect(refreshCalls()).toBe(1);
      void service.logout();
      await vi.advanceTimersByTimeAsync(1_000); // the backoff ends while /logout is still pending

      await expect(outcome).resolves.toBe('cancelled');
      expect(refreshCalls()).toBe(1); // no further refresh request after logout began
    });

    it('a cancelled cycle never reports denied/ok to the next caller: a fresh cycle starts clean', async () => {
      fetchMock.mockResolvedValueOnce(fakeResponse(503));
      const first = service.refreshSession();
      await vi.advanceTimersByTimeAsync(10);
      (service as unknown as { clearSession(): void }).clearSession();
      await vi.advanceTimersByTimeAsync(1_000);
      await expect(first).resolves.toBe('cancelled');

      fetchMock.mockResolvedValue(fakeResponse(200));
      await expect(service.refreshSession()).resolves.toBe('ok');
    });

    it('a 4xx other than 401/403/408/429 (e.g. 400) on a retry after 503s keeps the session and stops', async () => {
      fetchMock.mockResolvedValueOnce(fakeResponse(503)).mockResolvedValue(fakeResponse(400));
      const outcome = service.refreshSession();
      await vi.advanceTimersByTimeAsync(1_000);
      await expect(outcome).resolves.toBe('unavailable');
      expect(fetchMock).toHaveBeenCalledTimes(2);
      expect(sessionKept(service)).toBe(true);
    });

    it('a 200 whose body has no user is transient and bounded, never a logout', async () => {
      fetchMock.mockResolvedValue(fakeResponse(200, { body: {} }));
      const outcome = service.refreshSession();
      await vi.advanceTimersByTimeAsync(10 * 60_000);
      await expect(outcome).resolves.toBe('unavailable');
      expect(fetchMock).toHaveBeenCalledTimes(6);
      expect(sessionKept(service)).toBe(true);
    });

    it.each([
      ['0', 500],
      ['-3', undefined],
      ['abc', undefined],
      ['Thu, 01 Jan 1970 00:00:00 GMT', 500],
    ])('Retry-After %j never produces a retry sooner than the 500 ms floor', async (value, floor) => {
      fetchMock
        .mockResolvedValueOnce(fakeResponse(503, { headers: { 'Retry-After': value } }))
        .mockResolvedValue(fakeResponse(200));

      const outcome = service.refreshSession();
      await vi.advanceTimersByTimeAsync(499);
      expect(fetchMock).toHaveBeenCalledTimes(1);
      if (floor !== undefined) {
        await vi.advanceTimersByTimeAsync(1);
        expect(fetchMock).toHaveBeenCalledTimes(2);
      } else {
        // unparseable: normal jittered backoff (1000 ms with random()=1)
        await vi.advanceTimersByTimeAsync(501);
        expect(fetchMock).toHaveBeenCalledTimes(2);
      }
      await expect(outcome).resolves.toBe('ok');
    });

    it('a Retry-After given as an HTTP date in the future is honoured (and capped)', async () => {
      vi.setSystemTime(new Date('2026-06-01T12:00:00.000Z')); // second-aligned: HTTP dates are exact
      const at = (s: number) => new Date(Date.now() + s * 1000).toUTCString();
      fetchMock
        .mockResolvedValueOnce(fakeResponse(503, { headers: { 'Retry-After': at(5) } }))
        .mockResolvedValueOnce(fakeResponse(503, { headers: { 'Retry-After': at(3600) } }))
        .mockResolvedValue(fakeResponse(200));

      const outcome = service.refreshSession();
      await vi.advanceTimersByTimeAsync(4_999);
      expect(fetchMock).toHaveBeenCalledTimes(1);
      await vi.advanceTimersByTimeAsync(1);
      expect(fetchMock).toHaveBeenCalledTimes(2); // retried at the date, 5 s
      await vi.advanceTimersByTimeAsync(59_999);
      expect(fetchMock).toHaveBeenCalledTimes(2); // 3600 s date capped at 60 s, not before
      await vi.advanceTimersByTimeAsync(1);
      expect(fetchMock).toHaveBeenCalledTimes(3);
      await expect(outcome).resolves.toBe('ok');
    });
  });

  describe('login() coalescing (concurrent denied 401s)', () => {
    it('concurrent login() calls start one redirect; a later one starts a new one', async () => {
      const load = vi.spyOn(service, 'loadOidcConfig').mockResolvedValue({
        issuerUrl: 'https://kk.test/realms/vezha',
        clientId: 'vezha-app',
      });
      const a = service.login();
      const b = service.login();
      expect(b).toBe(a);
      await a;
      expect(load).toHaveBeenCalledTimes(1);

      await service.login();
      expect(load).toHaveBeenCalledTimes(2);
    });

    it('a failed login() releases the slot so the next attempt can run', async () => {
      const load = vi.spyOn(service, 'loadOidcConfig').mockRejectedValueOnce(new Error('offline'));
      await expect(service.login()).rejects.toThrow('offline');
      load.mockResolvedValue({ issuerUrl: 'https://kk.test/realms/vezha', clientId: 'vezha-app' });
      await service.login();
      expect(load).toHaveBeenCalledTimes(2);
    });
  });

  describe('session restore vs backend failures (/api/auth/me)', () => {
    let fetchMock: ReturnType<typeof vi.fn>;
    let svc: AuthService;
    let http: HttpTestingController;

    beforeEach(() => {
      vi.useFakeTimers();
      vi.spyOn(Math, 'random').mockReturnValue(1);
      fetchMock = vi.fn();
      vi.stubGlobal('fetch', fetchMock);
      localStorage.setItem('vezha_user_profile', JSON.stringify(USER));
      TestBed.resetTestingModule();
      TestBed.configureTestingModule({
        providers: [provideZonelessChangeDetection(), provideHttpClient(), provideHttpClientTesting(), provideRouter([])],
      });
      svc = TestBed.inject(AuthService);
      http = TestBed.inject(HttpTestingController);
    });

    afterEach(() => {
      vi.useRealTimers();
      vi.unstubAllGlobals();
      vi.restoreAllMocks();
    });

    it.each([500, 503, 429])('/me %i keeps the cached session, retries, and recovers', async (status) => {
      http.expectOne('/api/auth/me').flush({}, { status, statusText: 'Unavailable' });
      expect(sessionKept(svc)).toBe(true);

      await vi.advanceTimersByTimeAsync(999);
      http.expectNone('/api/auth/me');
      await vi.advanceTimersByTimeAsync(1);
      http.expectOne('/api/auth/me').flush({ ...USER, name: 'Fresh' });

      expect(svc.currentUser()?.name).toBe('Fresh');
      expect(fetchMock).not.toHaveBeenCalled(); // no refresh round-trip for a 5xx
    });

    it('/me network error keeps the session and retries', async () => {
      http.expectOne('/api/auth/me').error(new ProgressEvent('error'));
      expect(sessionKept(svc)).toBe(true);

      await vi.advanceTimersByTimeAsync(1_000);
      http.expectOne('/api/auth/me').flush({ ...USER });
      expect(sessionKept(svc)).toBe(true);
    });

    it('/me honours Retry-After', async () => {
      http.expectOne('/api/auth/me').flush({}, { status: 503, statusText: 'Unavailable', headers: { 'Retry-After': '7' } });

      await vi.advanceTimersByTimeAsync(6_999);
      http.expectNone('/api/auth/me');
      await vi.advanceTimersByTimeAsync(1);
      http.expectOne('/api/auth/me').flush({ ...USER });
    });

    it('/me retries are bounded and the session survives exhaustion', async () => {
      let requests = 0;
      for (let i = 0; i < 6; i++) {
        http.expectOne('/api/auth/me').flush({}, { status: 503, statusText: 'Unavailable' });
        requests++;
        await vi.advanceTimersByTimeAsync(10_000);
      }
      expect(requests).toBe(6);
      http.expectNone('/api/auth/me');
      await vi.advanceTimersByTimeAsync(60 * 60_000);
      http.expectNone('/api/auth/me');
      expect(sessionKept(svc)).toBe(true);
    });

    // A /me 401 is refreshed by the auth interceptor (see the integration
    // specs in auth.interceptor.spec.ts); the service must not start a second
    // cycle of its own for it (VEZHA-212 QA, dev finding 3).
    it('/me 401 is not retried as transient and does not start a refresh cycle by itself', async () => {
      http.expectOne('/api/auth/me').flush({}, { status: 401, statusText: 'Unauthorized' });
      await vi.advanceTimersByTimeAsync(10 * 60_000);

      http.expectNone('/api/auth/me');
      expect(fetchMock).not.toHaveBeenCalled();
      expect(sessionKept(svc)).toBe(true); // ending the session is the refresh's verdict, not /me's
    });

    it('/me 403 followed by a refresh 503 keeps the session', async () => {
      fetchMock.mockResolvedValue(fakeResponse(503));

      http.expectOne('/api/auth/me').flush({}, { status: 403, statusText: 'Forbidden' });
      await vi.advanceTimersByTimeAsync(0);

      expect(sessionKept(svc)).toBe(true);
      await vi.advanceTimersByTimeAsync(10 * 60_000);
      expect(fetchMock).toHaveBeenCalledTimes(6);
      expect(sessionKept(svc)).toBe(true);
    });

    it('a logout while /me waits out its backoff cancels the retry: no resurrected profile', async () => {
      http.expectOne('/api/auth/me').flush({}, { status: 503, statusText: 'Unavailable' });
      expect(sessionKept(svc)).toBe(true);

      (svc as unknown as { clearSession(): void }).clearSession();
      await vi.advanceTimersByTimeAsync(60_000);

      http.expectNone('/api/auth/me');
      expect(svc.currentUser()).toBeNull();
      expect(localStorage.getItem('vezha_user_profile')).toBeNull();
    });

    it('destroying the service while /me waits out its backoff cancels the retry', async () => {
      http.expectOne('/api/auth/me').flush({}, { status: 503, statusText: 'Unavailable' });
      svc.ngOnDestroy();
      await vi.advanceTimersByTimeAsync(60_000);
      http.expectNone('/api/auth/me');
    });

    it('/me with a 400 is not retried and keeps the cached session', async () => {
      http.expectOne('/api/auth/me').flush({}, { status: 400, statusText: 'Bad Request' });
      await vi.advanceTimersByTimeAsync(60_000);
      http.expectNone('/api/auth/me');
      expect(fetchMock).not.toHaveBeenCalled();
      expect(sessionKept(svc)).toBe(true);
    });

    it('/me 403 triggers a refresh and a refresh 401 ends the session', async () => {
      fetchMock.mockResolvedValue(fakeResponse(401));

      http.expectOne('/api/auth/me').flush({}, { status: 403, statusText: 'Forbidden' });
      await vi.advanceTimersByTimeAsync(0);

      expect(fetchMock).toHaveBeenCalledTimes(1);
      expect(svc.currentUser()).toBeNull();
      expect(localStorage.getItem('vezha_user_profile')).toBeNull();
    });

    it('/me 403 triggers a refresh and a refresh 403 ends the session', async () => {
      fetchMock.mockResolvedValue(fakeResponse(403));

      http.expectOne('/api/auth/me').flush({}, { status: 403, statusText: 'Forbidden' });
      await vi.advanceTimersByTimeAsync(0);

      expect(svc.currentUser()).toBeNull();
    });
  });
});
