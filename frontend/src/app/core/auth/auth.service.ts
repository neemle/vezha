import { Injectable, signal, computed } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable, tap, catchError, throwError } from 'rxjs';
import { Router } from '@angular/router';
import {
  User,
  LoginRequest,
  RegisterRequest,
  TokenResponse,
  RefreshTokenRequest,
} from '../models/auth.model';
import { parseJwtPayload } from '../utils/type-guards';

interface AuthMeResponse {
  id: string;
  email: string;
  name: string;
  isPlatformAdmin: boolean;
}

const TOKEN_KEY = 'vezha_access_token';
const REFRESH_TOKEN_KEY = 'vezha_refresh_token';
const PROFILE_KEY = 'vezha_user_profile';

@Injectable({ providedIn: 'root' })
export class AuthService {
  private readonly http: HttpClient;
  private readonly router: Router;

  readonly currentUser = signal<User | null>(null);
  readonly isAuthenticated = computed(() => this.currentUser() !== null);
  readonly isPlatformAdmin = computed(
    () => this.currentUser()?.isPlatformAdmin === true,
  );

  constructor(http: HttpClient, router: Router) {
    this.http = http;
    this.router = router;
    this.restoreSession();
  }

  login(request: LoginRequest): Observable<TokenResponse> {
    return this.http.post<TokenResponse>('/api/auth/login', request).pipe(
      tap((response) => this.handleAuthResponse(response)),
      catchError((err: unknown) => throwError(() => err)),
    );
  }

  register(request: RegisterRequest): Observable<TokenResponse> {
    return this.http
      .post<TokenResponse>('/api/auth/register', request)
      .pipe(
        tap((response) => this.handleAuthResponse(response)),
        catchError((err: unknown) => throwError(() => err)),
      );
  }

  refreshToken(): Observable<TokenResponse> {
    const refreshToken = localStorage.getItem(REFRESH_TOKEN_KEY);
    if (!refreshToken) {
      return throwError(() => new Error('No refresh token available'));
    }

    const body: RefreshTokenRequest = { refreshToken };
    return this.http.post<TokenResponse>('/api/auth/refresh', body).pipe(
      tap((response) => this.handleAuthResponse(response)),
      catchError((err: unknown) => {
        this.clearSession();
        return throwError(() => err);
      }),
    );
  }

  logout(): void {
    this.clearSession();
    void this.router.navigate(['/auth/login']);
  }

  getAccessToken(): string | null {
    return localStorage.getItem(TOKEN_KEY);
  }

  getRefreshToken(): string | null {
    return localStorage.getItem(REFRESH_TOKEN_KEY);
  }

  private handleAuthResponse(response: TokenResponse): void {
    localStorage.setItem(TOKEN_KEY, response.accessToken);
    localStorage.setItem(REFRESH_TOKEN_KEY, response.refreshToken);
    const user = this.decodeToken(response.accessToken);
    if (user) {
      this.currentUser.set(user);
      this.fetchAndCacheProfile();
    }
  }

  private restoreSession(): void {
    const token = localStorage.getItem(TOKEN_KEY);
    if (!token) {
      return;
    }
    const user = this.decodeToken(token);
    if (!user) {
      this.clearSession();
      return;
    }
    const cached = this.loadCachedProfile();
    if (cached && cached.email === user.email) {
      user.id = cached.id;
      user.isPlatformAdmin = cached.isPlatformAdmin;
      user.name = cached.name;
    }
    this.currentUser.set(user);
  }

  private fetchAndCacheProfile(): void {
    this.http.get<AuthMeResponse>('/api/auth/me').subscribe({
      next: (profile) => {
        localStorage.setItem(PROFILE_KEY, JSON.stringify(profile));
        this.currentUser.update((u) =>
          u
            ? {
                ...u,
                id: profile.id,
                name: profile.name,
                isPlatformAdmin: profile.isPlatformAdmin,
              }
            : u,
        );
      },
      error: () => {
        /* keep current user from JWT + cache */
      },
    });
  }

  private loadCachedProfile(): AuthMeResponse | null {
    const raw = localStorage.getItem(PROFILE_KEY);
    if (!raw) return null;
    try {
      return JSON.parse(raw) as AuthMeResponse;
    } catch {
      return null;
    }
  }

  private clearSession(): void {
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(REFRESH_TOKEN_KEY);
    localStorage.removeItem(PROFILE_KEY);
    this.currentUser.set(null);
  }

  private decodeToken(token: string): User | null {
    const parts = token.split('.');
    if (parts.length !== 3) {
      return null;
    }

    const payload = parseJwtPayload(parts[1]);
    if (!payload) {
      return null;
    }

    if (payload.exp * 1000 < Date.now()) {
      return null;
    }

    return {
      id: payload.sub,
      email: payload.email,
      name: payload.email,
      isPlatformAdmin: false,
    };
  }
}
