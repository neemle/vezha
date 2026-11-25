import { TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideRouter } from '@angular/router';
import { provideHttpClient } from '@angular/common/http';
import { authGuard } from './auth.guard';
import { AuthService } from './auth.service';

describe('authGuard', () => {
  let authServiceSpy: {
    isAuthenticated: ReturnType<typeof vi.fn>;
    silentRefresh: ReturnType<typeof vi.fn>;
    login: ReturnType<typeof vi.fn>;
  };

  const run = () => TestBed.runInInjectionContext(() => authGuard({} as never, {} as never));

  beforeEach(() => {
    localStorage.clear();
    authServiceSpy = {
      isAuthenticated: vi.fn(),
      silentRefresh: vi.fn().mockResolvedValue(false),
      login: vi.fn().mockResolvedValue(undefined),
    };

    TestBed.configureTestingModule({
      providers: [
        provideZonelessChangeDetection(),
        provideRouter([]),
        provideHttpClient(),
        { provide: AuthService, useValue: authServiceSpy },
      ],
    });
  });

  afterEach(() => localStorage.clear());

  it('should return true when user is authenticated, without a refresh', async () => {
    authServiceSpy.isAuthenticated.mockReturnValue(true);

    expect(await run()).toBe(true);
    expect(authServiceSpy.silentRefresh).not.toHaveBeenCalled();
  });

  it('should try silentRefresh and return true when refresh succeeds', async () => {
    authServiceSpy.isAuthenticated.mockReturnValue(false);
    authServiceSpy.silentRefresh.mockResolvedValue(true);

    expect(await run()).toBe(true);
    expect(authServiceSpy.silentRefresh).toHaveBeenCalled();
    expect(authServiceSpy.login).not.toHaveBeenCalled();
  });

  it('should call login and return false when silentRefresh fails', async () => {
    authServiceSpy.isAuthenticated.mockReturnValue(false);
    authServiceSpy.silentRefresh.mockResolvedValue(false);

    expect(await run()).toBe(false);
    expect(authServiceSpy.silentRefresh).toHaveBeenCalled();
    expect(authServiceSpy.login).toHaveBeenCalled();
  });

  // VEZHA-23 F-H2 (flipped): before, a session without a client-side refresh token went straight to
  // login() (a Keycloak bounce) and silentRefresh was never tried. The refresh token is an HttpOnly
  // cookie JS cannot see, so the guard always asks the cookie flow once.
  // Planted failure: put `if (authService.getRefreshToken())` (or any localStorage read) back.
  it('tries the cookie refresh even with nothing in localStorage (a cookie-only session)', async () => {
    localStorage.clear();
    authServiceSpy.isAuthenticated.mockReturnValue(false);
    authServiceSpy.silentRefresh.mockResolvedValue(true);

    expect(await run()).toBe(true);
    expect(authServiceSpy.silentRefresh).toHaveBeenCalledTimes(1);
    expect(authServiceSpy.login).not.toHaveBeenCalled();
  });

  it('does not depend on a leftover refresh token in localStorage', async () => {
    // a leftover (purged at startup by the real service) neither enables nor disables the refresh
    localStorage.setItem('vezha_refresh_token', 'leftover');
    authServiceSpy.isAuthenticated.mockReturnValue(false);
    authServiceSpy.silentRefresh.mockResolvedValue(false);

    expect(await run()).toBe(false);
    expect(authServiceSpy.silentRefresh).toHaveBeenCalledTimes(1);
    expect(authServiceSpy.login).toHaveBeenCalledTimes(1);
  });

  it('is not written in terms of a client-side token: the guard source reads no storage and no getRefreshToken', async () => {
    const fs = (await import(/* @vite-ignore */ ['node', 'fs'].join(':'))) as {
      readFileSync(path: string, encoding: 'utf8'): string;
    };
    const cwd = (globalThis as unknown as { process: { cwd(): string } }).process.cwd();
    const text = fs.readFileSync(`${cwd}/src/app/core/auth/auth.guard.ts`, 'utf8').replace(/\/\/.*$/gm, '');
    expect(text).not.toMatch(/getRefreshToken|getAccessToken|localStorage|sessionStorage/);
  });
});
