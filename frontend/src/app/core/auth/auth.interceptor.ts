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

export const authInterceptor: HttpInterceptorFn = (
  req: HttpRequest<unknown>,
  next: HttpHandlerFn,
): Observable<HttpEvent<unknown>> => {
  const authService = inject(AuthService);

  // Skip auth header for the OIDC config endpoint
  if (req.url.includes('/api/auth/oidc-config')) {
    return next(req);
  }

  const token = authService.getAccessToken();
  let authedReq = req;
  if (token) {
    authedReq = req.clone({
      setHeaders: {
        Authorization: `Bearer ${token}`,
      },
    });
  }

  return next(authedReq).pipe(
    catchError((error: unknown) => {
      if (
        error instanceof HttpErrorResponse &&
        error.status === 401 &&
        !isRefreshing
      ) {
        isRefreshing = true;
        return from(authService.silentRefresh()).pipe(
          switchMap((success) => {
            isRefreshing = false;
            if (success) {
              const newToken = authService.getAccessToken();
              const retryReq = req.clone({
                setHeaders: {
                  Authorization: `Bearer ${newToken ?? ''}`,
                },
              });
              return next(retryReq);
            }
            // Silent refresh failed — redirect to Keycloak login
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
