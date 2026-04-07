import { TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { HttpClient, provideHttpClient, withInterceptors } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { Component } from '@angular/core';
import { provideRouter } from '@angular/router';
import { TranslateModule } from '@ngx-translate/core';
import { authInterceptor } from './auth.interceptor';
import { AuthService } from './auth.service';

@Component({ standalone: true, template: '' })
class DummyComponent {}

describe('authInterceptor', () => {
  let httpClient: HttpClient;
  let httpTesting: HttpTestingController;
  let authService: AuthService;

  beforeEach(() => {
    localStorage.clear();

    TestBed.configureTestingModule({
      imports: [TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideHttpClient(withInterceptors([authInterceptor])),
        provideHttpClientTesting(),
        provideRouter([{ path: 'auth/login', component: DummyComponent }]),
      ],
    });

    httpClient = TestBed.inject(HttpClient);
    httpTesting = TestBed.inject(HttpTestingController);
    authService = TestBed.inject(AuthService);
  });

  afterEach(() => {
    httpTesting.verify();
    localStorage.clear();
  });

  it('should not add Authorization header to login requests', () => {
    localStorage.setItem('vezha_access_token', 'some-token');

    httpClient.post('/api/auth/login', {}).subscribe();

    const req = httpTesting.expectOne('/api/auth/login');
    expect(req.request.headers.has('Authorization')).toBe(false);
    req.flush({});
  });

  it('should not add Authorization header to register requests', () => {
    localStorage.setItem('vezha_access_token', 'some-token');

    httpClient.post('/api/auth/register', {}).subscribe();

    const req = httpTesting.expectOne('/api/auth/register');
    expect(req.request.headers.has('Authorization')).toBe(false);
    req.flush({});
  });

  it('should not add Authorization header to refresh requests', () => {
    localStorage.setItem('vezha_access_token', 'some-token');

    httpClient.post('/api/auth/refresh', {}).subscribe();

    const req = httpTesting.expectOne('/api/auth/refresh');
    expect(req.request.headers.has('Authorization')).toBe(false);
    req.flush({});
  });

  it('should add Authorization header when token is present', () => {
    localStorage.setItem('vezha_access_token', 'my-access-token');

    httpClient.get('/api/clusters').subscribe();

    const req = httpTesting.expectOne('/api/clusters');
    expect(req.request.headers.get('Authorization')).toBe('Bearer my-access-token');
    req.flush([]);
  });

  it('should not add Authorization header when no token is present', () => {
    httpClient.get('/api/clusters').subscribe();

    const req = httpTesting.expectOne('/api/clusters');
    expect(req.request.headers.has('Authorization')).toBe(false);
    req.flush([]);
  });

  it('should pass through non-401 errors', () => {
    localStorage.setItem('vezha_access_token', 'my-token');
    let errorCaught = false;

    httpClient.get('/api/clusters').subscribe({
      error: () => {
        errorCaught = true;
      },
    });

    const req = httpTesting.expectOne('/api/clusters');
    req.flush({}, { status: 500, statusText: 'Server Error' });

    expect(errorCaught).toBe(true);
  });

  it('should attempt token refresh on 401 error', () => {
    const validPayload = {
      sub: 'user-123',
      email: 'test@example.com',
      is_platform_admin: 'False',
      exp: Math.floor(Date.now() / 1000) + 3600,
      iat: Math.floor(Date.now() / 1000),
      token_type: 'access',
    };
    const header = btoa(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
    const body = btoa(JSON.stringify(validPayload));
    const sig = btoa('sig');
    const newToken = `${header}.${body}.${sig}`;

    localStorage.setItem('vezha_access_token', 'expired-token');
    localStorage.setItem('vezha_refresh_token', 'refresh-token');

    httpClient.get('/api/clusters').subscribe();

    // First request returns 401
    const req1 = httpTesting.expectOne('/api/clusters');
    req1.flush({}, { status: 401, statusText: 'Unauthorized' });

    // Interceptor should make a refresh request
    const refreshReq = httpTesting.expectOne('/api/auth/refresh');
    expect(refreshReq.request.method).toBe('POST');
    refreshReq.flush({
      accessToken: newToken,
      refreshToken: 'new-refresh-token',
      expiresAt: new Date(Date.now() + 3600000).toISOString(),
    });

    // handleAuthResponse triggers fetchAndCacheProfile
    const meReq = httpTesting.expectOne('/api/auth/me');
    meReq.flush({ id: 'user-123', email: 'test@example.com', name: 'Test User', isPlatformAdmin: false });

    // Then retry the original request with the new token
    const retryReq = httpTesting.expectOne('/api/clusters');
    expect(retryReq.request.headers.get('Authorization')).toBe(`Bearer ${newToken}`);
    retryReq.flush([{ id: '1' }]);
  });

  it('should logout when refresh fails', () => {
    vi.spyOn(authService, 'logout');

    localStorage.setItem('vezha_access_token', 'expired-token');
    localStorage.setItem('vezha_refresh_token', 'expired-refresh-token');

    httpClient.get('/api/clusters').subscribe({
      error: () => {
        // expected
      },
    });

    // First request returns 401
    const req1 = httpTesting.expectOne('/api/clusters');
    req1.flush({}, { status: 401, statusText: 'Unauthorized' });

    // Refresh also fails
    const refreshReq = httpTesting.expectOne('/api/auth/refresh');
    refreshReq.flush({}, { status: 401, statusText: 'Unauthorized' });

    expect(authService.logout).toHaveBeenCalled();
  });
});
