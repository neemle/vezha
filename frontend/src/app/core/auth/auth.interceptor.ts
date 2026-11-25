import {
  HttpInterceptorFn,
  HttpRequest,
  HttpHandlerFn,
  HttpErrorResponse,
  HttpEvent,
} from '@angular/common/http';
import { Injector, inject } from '@angular/core';
import { Observable, from, switchMap, catchError, throwError } from 'rxjs';
import { AuthService } from './auth.service';

/** Read a non-HttpOnly cookie by name. Returns undefined if absent.
 *  Used for the CSRF synchronizer — we read `csrf_token` and echo
 *  it as `X-CSRF-Token` on every state-changing request. */
function readCookie(name: string): string | undefined {
  const target = `${name}=`;
  for (const part of document.cookie.split(';')) {
    const trimmed = part.trim();
    if (trimmed.startsWith(target)) {
      return decodeURIComponent(trimmed.slice(target.length));
    }
  }
  return undefined;
}

const UNSAFE_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

export const authInterceptor: HttpInterceptorFn = (
  req: HttpRequest<unknown>,
  next: HttpHandlerFn,
): Observable<HttpEvent<unknown>> => {
  // The AuthService is resolved lazily, only on the 401 path. It is NOT
  // injected here: AuthService's constructor fires the first /api/auth/me
  // (restoreSession), which runs this interceptor synchronously while the
  // service is still being constructed, so inject(AuthService) would throw a
  // circular-dependency error (NG0200) and the first /me would never reach
  // the network (VEZHA-212 TL). A response (and so a 401) is always async,
  // by which time the service exists.
  const injector = inject(Injector);

  // Skip auth header for the OIDC config endpoint
  if (req.url.includes('/api/auth/oidc-config')) {
    return next(req);
  }

  // Decorate (credentials, CSRF echo) from the ORIGINAL
  // request. Called again for the retry after a refresh: the backend mints
  // a NEW csrf_token cookie on every refresh-cookie (set_auth_cookies), so
  // a retried POST/PUT/PATCH/DELETE that re-sent the old X-CSRF-Token would
  // be answered 403 0x00010027 by the CSRF guard (VEZHA-212 QA).
  const decorate = (): HttpRequest<unknown> => {
    // Always send credentials for /api requests so cookies attach on
    // both same-origin and dev-proxy setups.
    let out = req.url.startsWith('/api')
      ? req.clone({ withCredentials: true })
      : req;

    // No Authorization header is ever added here. Cookie auth is the only
    // browser path: the browser attaches the HttpOnly auth_token cookie.
    // A leftover `vezha_access_token` in localStorage (an old SPA version
    // on a shared browser profile) must never leave the browser as a
    // Bearer on any HttpClient request, /api or not (VEZHA-23 N-F1); the
    // key is also purged at startup (AuthService.purgeLegacyToken). CLI
    // and curl clients send their own Bearer and do not use this code.

    // CSRF synchronizer (TASK-040-K cookie-cutover finale): every
    // state-changing /api request echoes the csrf_token cookie value
    // in X-CSRF-Token. Backend rejects mismatches when the request
    // is using cookie auth (Bearer-auth requests bypass CSRF).
    if (UNSAFE_METHODS.has(req.method.toUpperCase()) && req.url.startsWith('/api')) {
      const csrf = readCookie('csrf_token');
      if (csrf) {
        out = out.clone({
          setHeaders: { 'X-CSRF-Token': csrf },
        });
      }
    }
    return out;
  };

  return next(decorate()).pipe(
    catchError((error: unknown) => {
      if (
        error instanceof HttpErrorResponse &&
        error.status === 401 &&
        // Never try to refresh in answer to the refresh call's own 401
        // (it currently goes through fetch(), but a future HttpClient
        // caller must not make the interceptor loop on itself).
        !req.url.includes('/api/auth/refresh-cookie')
      ) {
        // While the SPA is on /auth/* (login redirect target,
        // OIDC callback, etc.) we let those components own the auth
        // flow. Triggering login() from here can race with the
        // in-flight oidc-exchange POST and yank the page to Keycloak
        // before the exchange lands → infinite redirect loop.
        const onAuthRoute = window.location.pathname.startsWith('/auth/');
        if (onAuthRoute) {
          return throwError(() => error);
        }

        const authService = injector.get(AuthService);

        // Concurrent 401s share ONE refresh cycle (AuthService owns the
        // in-flight promise, which always settles). There is deliberately
        // no module-level "isRefreshing" flag here: a request cancelled
        // mid-refresh would leave it set forever and every later 401
        // would skip the refresh.
        return from(authService.refreshSession()).pipe(
          switchMap((outcome) => {
            if (outcome === 'ok') {
              // After cookie-mode refresh the browser already has the
              // new auth_token cookie AND a rotated csrf_token cookie:
              // rebuild the request so X-CSRF-Token carries the new one.
              return next(decorate());
            }
            // Only an explicit 401/403 from refresh-cookie ends the
            // session (VEZHA-212). On 'unavailable' (5xx, 429, network)
            // the session is kept: surface the original error and let
            // the caller retry; do NOT bounce the user to the IdP.
            // 'cancelled' (the user logged out while we waited) must not
            // redirect either: it would race logout()'s own navigation.
            if (outcome === 'denied') {
              void authService.login();
            }
            return throwError(() => error);
          }),
        );
      }
      return throwError(() => error);
    }),
  );
};
