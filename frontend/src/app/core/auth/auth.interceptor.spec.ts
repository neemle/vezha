import { TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { HttpClient, provideHttpClient, withInterceptors } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { Component } from '@angular/core';
import { provideRouter } from '@angular/router';
import { TranslateModule } from '@ngx-translate/core';
import { authInterceptor } from './auth.interceptor';
import { AuthService, RefreshOutcome } from './auth.service';

@Component({ standalone: true, template: '' })
class DummyComponent {}

describe('authInterceptor', () => {
  let httpClient: HttpClient;
  let httpTesting: HttpTestingController;
  let authServiceSpy: {
    getAccessToken: ReturnType<typeof vi.fn>;
    getRefreshToken: ReturnType<typeof vi.fn>;
    refreshSession: ReturnType<typeof vi.fn>;
    login: ReturnType<typeof vi.fn>;
  };

  beforeEach(() => {
    localStorage.clear();

    authServiceSpy = {
      getAccessToken: vi.fn().mockReturnValue(null),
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
    authServiceSpy.getAccessToken.mockReturnValue('some-token');

    httpClient.get('/api/auth/oidc-config').subscribe();

    const req = httpTesting.expectOne('/api/auth/oidc-config');
    expect(req.request.headers.has('Authorization')).toBe(false);
    req.flush({});
  });

  it('should add Authorization header when token is present', () => {
    authServiceSpy.getAccessToken.mockReturnValue('my-access-token');

    httpClient.get('/api/clusters').subscribe();

    const req = httpTesting.expectOne('/api/clusters');
    expect(req.request.headers.get('Authorization')).toBe('Bearer my-access-token');
    req.flush([]);
  });

  it('should not add Authorization header when no token is present', () => {
    authServiceSpy.getAccessToken.mockReturnValue(null);

    httpClient.get('/api/clusters').subscribe();

    const req = httpTesting.expectOne('/api/clusters');
    expect(req.request.headers.has('Authorization')).toBe(false);
    req.flush([]);
  });

  it('should pass through non-401 errors', () => {
    authServiceSpy.getAccessToken.mockReturnValue('my-token');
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
    authServiceSpy.getAccessToken.mockReturnValue('expired-token');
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
    authServiceSpy.getAccessToken.mockReturnValue('expired-token');
    authServiceSpy.refreshSession.mockResolvedValue('denied' as RefreshOutcome);
    let status = 0;

    httpClient.get('/api/clusters').subscribe({ error: (e) => { status = e.status; } });
    httpTesting.expectOne('/api/clusters').flush({}, { status: 401, statusText: 'Unauthorized' });

    await vi.waitFor(() => expect(authServiceSpy.login).toHaveBeenCalledTimes(1));
    expect(status).toBe(401);
  });

  it('keeps the session (no login redirect) and surfaces the 401 when the refresh is unavailable (5xx/network)', async () => {
    authServiceSpy.getAccessToken.mockReturnValue('expired-token');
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
});
