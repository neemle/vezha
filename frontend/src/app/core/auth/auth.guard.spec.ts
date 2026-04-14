import { TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideRouter } from '@angular/router';
import { provideHttpClient } from '@angular/common/http';
import { authGuard } from './auth.guard';
import { AuthService } from './auth.service';

describe('authGuard', () => {
  let authServiceSpy: {
    isAuthenticated: ReturnType<typeof vi.fn>;
    getRefreshToken: ReturnType<typeof vi.fn>;
    silentRefresh: ReturnType<typeof vi.fn>;
    login: ReturnType<typeof vi.fn>;
  };

  beforeEach(() => {
    authServiceSpy = {
      isAuthenticated: vi.fn(),
      getRefreshToken: vi.fn().mockReturnValue(null),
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

  it('should return true when user is authenticated', async () => {
    authServiceSpy.isAuthenticated.mockReturnValue(true);

    const result = await TestBed.runInInjectionContext(() => authGuard({} as never, {} as never));
    expect(result).toBe(true);
  });

  it('should try silentRefresh and return true when refresh succeeds', async () => {
    authServiceSpy.isAuthenticated.mockReturnValue(false);
    authServiceSpy.getRefreshToken.mockReturnValue('some-refresh-token');
    authServiceSpy.silentRefresh.mockResolvedValue(true);

    const result = await TestBed.runInInjectionContext(() => authGuard({} as never, {} as never));
    expect(result).toBe(true);
    expect(authServiceSpy.silentRefresh).toHaveBeenCalled();
    expect(authServiceSpy.login).not.toHaveBeenCalled();
  });

  it('should call login and return false when silentRefresh fails', async () => {
    authServiceSpy.isAuthenticated.mockReturnValue(false);
    authServiceSpy.getRefreshToken.mockReturnValue('some-refresh-token');
    authServiceSpy.silentRefresh.mockResolvedValue(false);

    const result = await TestBed.runInInjectionContext(() => authGuard({} as never, {} as never));
    expect(result).toBe(false);
    expect(authServiceSpy.silentRefresh).toHaveBeenCalled();
    expect(authServiceSpy.login).toHaveBeenCalled();
  });

  it('should call login and return false when no refresh token exists', async () => {
    authServiceSpy.isAuthenticated.mockReturnValue(false);
    authServiceSpy.getRefreshToken.mockReturnValue(null);

    const result = await TestBed.runInInjectionContext(() => authGuard({} as never, {} as never));
    expect(result).toBe(false);
    expect(authServiceSpy.silentRefresh).not.toHaveBeenCalled();
    expect(authServiceSpy.login).toHaveBeenCalled();
  });
});
