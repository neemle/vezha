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
    it('should restore user from valid token in localStorage on construction', () => {
      localStorage.setItem('vezha_access_token', validToken);

      TestBed.resetTestingModule();
      TestBed.configureTestingModule({
        providers: [
          provideZonelessChangeDetection(),
          provideHttpClient(),
          provideHttpClientTesting(),
          provideRouter([]),
        ],
      });

      const freshService = TestBed.inject(AuthService);
      httpTesting = TestBed.inject(HttpTestingController);

      expect(freshService.isAuthenticated()).toBe(true);
      expect(freshService.currentUser()?.email).toBe('test@example.com');

      // restoreSession calls fetchAndCacheProfile for valid tokens
      const profileReq = httpTesting.match('/api/auth/me');
      profileReq.forEach((r) => r.flush({ id: 'user-123', email: 'test@example.com', name: 'Test User', isPlatformAdmin: false }));
    });

    it('should clear session when stored token has invalid format', () => {
      localStorage.setItem('vezha_access_token', 'not-a-jwt');

      TestBed.resetTestingModule();
      TestBed.configureTestingModule({
        providers: [
          provideZonelessChangeDetection(),
          provideHttpClient(),
          provideHttpClientTesting(),
          provideRouter([]),
        ],
      });

      const freshService = TestBed.inject(AuthService);
      httpTesting = TestBed.inject(HttpTestingController);

      expect(freshService.currentUser()).toBeNull();
      expect(localStorage.getItem('vezha_access_token')).toBeNull();
    });

    it('should attempt silentRefresh when stored token is expired and clear on failure', async () => {
      const expiredPayload = {
        sub: 'user-123',
        email: 'test@example.com',
        is_platform_admin: 'False',
        exp: Math.floor(Date.now() / 1000) - 3600,
        iat: Math.floor(Date.now() / 1000) - 7200,
        token_type: 'access',
      };
      localStorage.setItem('vezha_access_token', createValidJwt(expiredPayload));
      // No refresh token — silentRefresh returns false immediately

      TestBed.resetTestingModule();
      TestBed.configureTestingModule({
        providers: [
          provideZonelessChangeDetection(),
          provideHttpClient(),
          provideHttpClientTesting(),
          provideRouter([]),
        ],
      });

      const freshService = TestBed.inject(AuthService);
      httpTesting = TestBed.inject(HttpTestingController);

      // silentRefresh is async — wait for microtask to settle
      await vi.waitFor(() => {
        expect(freshService.currentUser()).toBeNull();
      });
      expect(localStorage.getItem('vezha_access_token')).toBeNull();
    });

    it('should use cached profile during session restore', () => {
      localStorage.setItem('vezha_access_token', validToken);
      localStorage.setItem('vezha_user_profile', JSON.stringify({
        id: 'user-123',
        email: 'test@example.com',
        name: 'Test User',
        isPlatformAdmin: true,
      }));

      TestBed.resetTestingModule();
      TestBed.configureTestingModule({
        providers: [
          provideZonelessChangeDetection(),
          provideHttpClient(),
          provideHttpClientTesting(),
          provideRouter([]),
        ],
      });

      const freshService = TestBed.inject(AuthService);
      httpTesting = TestBed.inject(HttpTestingController);

      expect(freshService.currentUser()?.name).toBe('Test User');
      expect(freshService.isPlatformAdmin()).toBe(true);

      // restoreSession calls fetchAndCacheProfile for valid tokens
      const profileReq = httpTesting.match('/api/auth/me');
      profileReq.forEach((r) => r.flush({ id: 'user-123', email: 'test@example.com', name: 'Test User', isPlatformAdmin: true }));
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
