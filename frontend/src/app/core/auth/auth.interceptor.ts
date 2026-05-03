import {
  HttpInterceptorFn,
  HttpRequest,
  HttpHandlerFn,
  HttpErrorResponse,
  HttpEvent,
} from '@angular/common/http';
import { inject } from '@angular/core';
import { Observable, from, switchMap, catchError, throwError } from 'rxjs';
import { AuthService } from './auth.service';

let isRefreshing = false;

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
  const authService = inject(AuthService);

  // Skip auth header for the OIDC config endpoint
  if (req.url.includes('/api/auth/oidc-config')) {
    return next(req);
  }

  // Always send credentials for /api requests so cookies attach on
  // both same-origin and dev-proxy setups.
  let authedReq = req.url.startsWith('/api')
    ? req.clone({ withCredentials: true })
    : req;

  // Bearer header path is preserved for legacy localStorage sessions
  // and external API consumers (CLI, curl). Cookie auth is the
  // primary path post-cutover; if no token is in localStorage the
  // browser sends the cookie automatically.
  const token = authService.getAccessToken();
  if (token) {
    authedReq = authedReq.clone({
      setHeaders: { Authorization: `Bearer ${token}` },
    });
  }

  // CSRF synchronizer (TASK-040-K cookie-cutover finale): every
  // state-changing /api request echoes the csrf_token cookie value
  // in X-CSRF-Token. Backend rejects mismatches when the request
  // is using cookie auth (Bearer-auth requests bypass CSRF).
  if (UNSAFE_METHODS.has(req.method.toUpperCase()) && req.url.startsWith('/api')) {
    const csrf = readCookie('csrf_token');
    if (csrf) {
      authedReq = authedReq.clone({
        setHeaders: { 'X-CSRF-Token': csrf },
      });
    }
  }

  return next(authedReq).pipe(
    catchError((error: unknown) => {
      if (
        error instanceof HttpErrorResponse &&
        error.status === 401 &&
        !isRefreshing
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

        isRefreshing = true;
        return from(authService.silentRefresh()).pipe(
          switchMap((success) => {
            isRefreshing = false;
            if (success) {
              // After cookie-mode refresh, browser already has the
              // new auth_token cookie. Just retry the original
              // request without re-adding headers — the interceptor
              // will pick up the new csrf_token cookie too.
              return next(authedReq);
            }
            void authService.login();
            return throwError(() => error);
          }),
          catchError((refreshError: unknown) => {
            isRefreshing = false;
            void authService.login();
            return throwError(() => refreshError);
          }),
        );
      }
      return throwError(() => error);
    }),
  );
};
