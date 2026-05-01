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

  describe('getAccessToken', () => {
    it('should return token from localStorage', () => {
      localStorage.setItem('vezha_access_token', 'my-token');
      expect(service.getAccessToken()).toBe('my-token');
    });

    it('should return null when no token stored', () => {
      expect(service.getAccessToken()).toBeNull();
    });
  });

  describe('getRefreshToken', () => {
    it('should return refresh token from localStorage', () => {
      localStorage.setItem('vezha_refresh_token', 'my-refresh');
      expect(service.getRefreshToken()).toBe('my-refresh');
    });

    it('should return null when no refresh token stored', () => {
      expect(service.getRefreshToken()).toBeNull();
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

    it('issues /api/auth/me when a legacy access token is in localStorage', () => {
      localStorage.setItem('vezha_access_token', validToken);
      const { http } = freshService();
      const req = http.expectOne('/api/auth/me');
      req.flush({
        id: 'user-123',
        email: 'test@example.com',
        name: 'Test User',
        isPlatformAdmin: false,
      });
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

      const result = await service.handleCallback('code', 'state');
      expect(result).toBe(false);
    });
  });

  describe('silentRefresh', () => {
    it('should return false when no refresh token is stored', async () => {
      const result = await service.silentRefresh();
      expect(result).toBe(false);
    });
  });
});
