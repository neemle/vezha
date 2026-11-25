import { CanActivateFn } from '@angular/router';
import { inject } from '@angular/core';
import { AuthService } from './auth.service';

export const authGuard: CanActivateFn = async () => {
  const authService = inject(AuthService);

  // Already authenticated (a cached profile or a verified /me): allow.
  if (authService.isAuthenticated()) {
    return true;
  }

  // The session is the HttpOnly cookie pair, which JS cannot see. Ask the backend to rotate
  // it: one /api/auth/refresh-cookie call answers whether a refresh cookie exists, so no
  // client-side token (the legacy localStorage keys are purged at startup) is consulted
  // (VEZHA-23 F-H2).
  const ok = await authService.silentRefresh();
  if (ok) {
    return true;
  }

  // No valid session: redirect to Keycloak login.
  void authService.login();
  return false;
};
