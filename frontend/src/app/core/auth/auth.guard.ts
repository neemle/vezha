import { CanActivateFn } from '@angular/router';
import { inject } from '@angular/core';
import { AuthService } from './auth.service';

export const authGuard: CanActivateFn = async () => {
  const authService = inject(AuthService);

  // Already authenticated — allow
  if (authService.isAuthenticated()) {
    return true;
  }

  // Token might be expired but refresh_token still valid — try silent refresh
  if (authService.getRefreshToken()) {
    const ok = await authService.silentRefresh();
    if (ok) {
      return true;
    }
  }

  // No valid session — redirect to Keycloak login
  void authService.login();
  return false;
};
