import { Injectable, signal, computed, OnDestroy } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import {
  User,
  OidcConfigResponse,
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
const PKCE_VERIFIER_KEY = 'vezha_pkce_verifier';
const OIDC_STATE_KEY = 'vezha_oidc_state';
const ID_TOKEN_KEY = 'vezha_id_token';
const OIDC_CONFIG_KEY = 'vezha_oidc_config';

@Injectable({ providedIn: 'root' })
export class AuthService implements OnDestroy {
  private readonly http: HttpClient;
  private refreshTimerId: ReturnType<typeof setTimeout> | null = null;

  /** Cached OIDC discovery config (fetched once from backend). */
  private oidcConfig: OidcConfigResponse | null = null;

  readonly currentUser = signal<User | null>(null);
  readonly isAuthenticated = computed(() => this.currentUser() !== null);
  readonly isPlatformAdmin = computed(
    () => this.currentUser()?.isPlatformAdmin === true,
  );

  constructor(http: HttpClient) {
    this.http = http;
    this.restoreSession();
  }

  ngOnDestroy(): void {
    if (this.refreshTimerId !== null) {
      clearTimeout(this.refreshTimerId);
    }
  }

  // ---------------------------------------------------------------------------
  // OIDC redirect flow
  // ---------------------------------------------------------------------------

  /** Redirect the browser to Keycloak login page. */
  async login(): Promise<void> {
    const config = await this.loadOidcConfig();
    const { verifier, challenge } = await this.generatePkce();
    const state = this.randomString(32);

    sessionStorage.setItem(PKCE_VERIFIER_KEY, verifier);
    sessionStorage.setItem(OIDC_STATE_KEY, state);

    const params = new URLSearchParams({
      response_type: 'code',
      client_id: config.clientId,
      redirect_uri: window.location.origin + '/auth/callback',
      scope: 'openid profile email',
      state,
      code_challenge: challenge,
      code_challenge_method: 'S256',
    });

    window.location.href = `${config.issuerUrl}/protocol/openid-connect/auth?${params.toString()}`;
  }

  /** Redirect to Keycloak registration page (uses kc_action hint). */
  async register(): Promise<void> {
    const config = await this.loadOidcConfig();
    const { verifier, challenge } = await this.generatePkce();
    const state = this.randomString(32);

    sessionStorage.setItem(PKCE_VERIFIER_KEY, verifier);
    sessionStorage.setItem(OIDC_STATE_KEY, state);

    const params = new URLSearchParams({
      response_type: 'code',
      client_id: config.clientId,
      redirect_uri: window.location.origin + '/auth/callback',
      scope: 'openid profile email',
      state,
      code_challenge: challenge,
      code_challenge_method: 'S256',
    });

    // Keycloak honours this param to open the registration form directly
    const authUrl = `${config.issuerUrl}/protocol/openid-connect/registrations?${params.toString()}`;
    window.location.href = authUrl;
  }

  /**
   * Exchange the authorization code for tokens via the backend
   * (TASK-040-K phase 2). The backend does the Keycloak round-
   * trip itself, sets HttpOnly + SameSite=Strict + Secure cookies,
   * and returns only minimal user info — JS never holds the access
   * or refresh tokens. Replaces the previous direct-Keycloak token
   * exchange that landed tokens in localStorage (XSS exfil risk).
   */
  async handleCallback(code: string, state: string | null): Promise<boolean> {
    const savedState = sessionStorage.getItem(OIDC_STATE_KEY);
    if (state && savedState && state !== savedState) {
      console.warn('AUTH_STATE_MISMATCH');
      return false;
    }

    const verifier = sessionStorage.getItem(PKCE_VERIFIER_KEY);
    if (!verifier) {
      console.warn('AUTH_PKCE_MISSING');
      return false;
    }

    try {
      // `credentials: 'include'` so the Set-Cookie header from the
      // backend response is honoured (cookies attach for future
      // requests).
      const response = await fetch('/api/auth/oidc-exchange', {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          code,
          code_verifier: verifier,
          redirect_uri: window.location.origin + '/auth/callback',
        }),
      });

      if (!response.ok) {
        console.warn('AUTH_TOKEN_EXCHANGE_FAILED');
        return false;
      }

      const data = (await response.json()) as {
        user: AuthMeResponse;
      };

      // The backend already set the auth cookies; the SPA just
      // needs to know who the user is.
      const cachedUser: User = {
        id: data.user.id,
        email: data.user.email,
        name: data.user.name,
        isPlatformAdmin: data.user.isPlatformAdmin,
      };
      this.currentUser.set(cachedUser);
      localStorage.setItem(PROFILE_KEY, JSON.stringify(data.user));
      // Note: we deliberately don't call `storeTokens` or
      // `scheduleRefresh` — the backend handles cookie rotation
      // via `/api/auth/refresh` (cookie-only). When the access
      // cookie expires the next API call returns 401 and the
      // interceptor triggers a refresh.

      return true;
    } catch (err) {
      console.warn('AUTH_TOKEN_ERROR');
      return false;
    } finally {
      sessionStorage.removeItem(PKCE_VERIFIER_KEY);
      sessionStorage.removeItem(OIDC_STATE_KEY);
    }
  }

  /** Refresh the access token using the stored refresh_token. */
  async silentRefresh(): Promise<boolean> {
    const refreshToken = localStorage.getItem(REFRESH_TOKEN_KEY);
    if (!refreshToken) return false;

    // TASK-040-M — short-circuit when the refresh token is itself
    // expired. Previously we'd POST anyway, get 400 from Keycloak,
    // and only then `clearSession()` — costing a network round-trip
    // per stale tab and potentially leaking the dead token to access
    // logs as a side effect.
    if (this.isTokenExpired(refreshToken)) {
      this.clearSession();
      return false;
    }

    let config: OidcConfigResponse;
    try {
      config = await this.loadOidcConfig();
    } catch {
      return false;
    }
    const tokenUrl = `${config.issuerUrl}/protocol/openid-connect/token`;

    const body = new URLSearchParams({
      grant_type: 'refresh_token',
      client_id: config.clientId,
      refresh_token: refreshToken,
    });

    try {
      const response = await fetch(tokenUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: body.toString(),
      });

      if (!response.ok) {
        this.clearSession();
        return false;
      }

      const data = (await response.json()) as {
        access_token: string;
        refresh_token: string;
        id_token?: string;
        expires_in: number;
      };

      this.storeTokens(data.access_token, data.refresh_token);
      if (data.id_token) {
        localStorage.setItem(ID_TOKEN_KEY, data.id_token);
      }
      this.scheduleRefresh(data.expires_in);
      return true;
    } catch {
      this.clearSession();
      return false;
    }
  }

  /** Log out: clear tokens and redirect to Keycloak end-session endpoint. */
  async logout(): Promise<void> {
    const config = this.oidcConfig ?? await this.loadOidcConfig().catch(() => null);
    // Grab id_token BEFORE clearing session
    const idToken = localStorage.getItem(ID_TOKEN_KEY);
    this.clearSession();

    if (config) {
      const params = new URLSearchParams({
        client_id: config.clientId,
        post_logout_redirect_uri: window.location.origin + '/auth/login',
      });
      // id_token_hint ensures Keycloak kills the SSO session without confirmation
      if (idToken) {
        params.set('id_token_hint', idToken);
      }
      window.location.href = `${config.issuerUrl}/protocol/openid-connect/logout?${params.toString()}`;
    } else {
      window.location.href = '/auth/login';
    }
  }

  getAccessToken(): string | null {
    return localStorage.getItem(TOKEN_KEY);
  }

  getRefreshToken(): string | null {
    return localStorage.getItem(REFRESH_TOKEN_KEY);
  }

  // ---------------------------------------------------------------------------
  // Internal helpers
  // ---------------------------------------------------------------------------

  private storeTokens(accessToken: string, refreshToken: string): void {
    localStorage.setItem(TOKEN_KEY, accessToken);
    localStorage.setItem(REFRESH_TOKEN_KEY, refreshToken);
    const user = this.decodeToken(accessToken);
    if (user) {
      this.currentUser.set(user);
    }
  }

  private scheduleRefresh(expiresInSeconds: number): void {
    if (this.refreshTimerId !== null) {
      clearTimeout(this.refreshTimerId);
    }
    // Refresh 30 seconds before expiry (or half-life if very short)
    const delayMs = Math.max((expiresInSeconds - 30) * 1000, expiresInSeconds * 500);
    this.refreshTimerId = setTimeout(() => {
      void this.silentRefresh();
    }, delayMs);
  }

  private restoreSession(): void {
    const token = localStorage.getItem(TOKEN_KEY);
    if (!token) return;

    const user = this.decodeToken(token);
    if (!user) {
      this.clearSession();
      return;
    }

    // Enrich from cached profile (has id, name, isPlatformAdmin from /api/auth/me)
    const cached = this.loadCachedProfile();
    if (cached && cached.email === user.email) {
      user.id = cached.id;
      user.isPlatformAdmin = cached.isPlatformAdmin;
      user.name = cached.name;
    }

    if (this.isTokenExpired(token)) {
      // Token expired — try silent refresh using refresh_token
      // Don't set currentUser yet to avoid showing stale UI
      void this.silentRefresh().then((ok) => {
        if (!ok) {
          this.clearSession();
        }
        // silentRefresh calls storeTokens which sets currentUser
      });
      return;
    }

    // Token still valid — restore session
    this.currentUser.set(user);
    const parts = token.split('.');
    if (parts.length === 3) {
      const payload = parseJwtPayload(parts[1]);
      if (payload?.exp) {
        const remainingSec = payload.exp - Math.floor(Date.now() / 1000);
        this.scheduleRefresh(remainingSec);
      }
    }
    // Refresh profile from backend (in background)
    this.fetchAndCacheProfile();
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
    if (this.refreshTimerId !== null) {
      clearTimeout(this.refreshTimerId);
      this.refreshTimerId = null;
    }
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(REFRESH_TOKEN_KEY);
    localStorage.removeItem(ID_TOKEN_KEY);
    localStorage.removeItem(PROFILE_KEY);
    this.currentUser.set(null);
  }

  /** Decode JWT payload into User. Does NOT check expiry — caller decides. */
  private decodeToken(token: string): User | null {
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    const payload = parseJwtPayload(parts[1]);
    if (!payload?.sub || !payload?.email) return null;
    return {
      id: payload.sub,
      email: payload.email,
      name: payload.name ?? payload.email,
      isPlatformAdmin: false,
    };
  }

  /** Check if a JWT is expired (with optional grace seconds). */
  private isTokenExpired(token: string, graceSeconds = 0): boolean {
    const parts = token.split('.');
    if (parts.length !== 3) return true;
    const payload = parseJwtPayload(parts[1]);
    if (!payload?.exp) return true;
    return payload.exp - graceSeconds <= Math.floor(Date.now() / 1000);
  }

  // ---------------------------------------------------------------------------
  // OIDC config discovery
  // ---------------------------------------------------------------------------

  async loadOidcConfig(): Promise<OidcConfigResponse> {
    if (this.oidcConfig) return this.oidcConfig;

    // TASK-040-N — moved from localStorage to sessionStorage. localStorage
    // persists across tabs and survives XSS lifetime; an attacker who got
    // a single XSS could swap `issuerUrl` to attacker-controlled, then on
    // next `login()` the user (and their auth code) gets exfil'd.
    // sessionStorage is per-tab + per-session, plus we validate the
    // cached value here as a second line of defence.
    const cached = sessionStorage.getItem(OIDC_CONFIG_KEY);
    if (cached) {
      try {
        const parsed = JSON.parse(cached) as OidcConfigResponse;
        if (this.isPlausibleOidcConfig(parsed)) {
          this.oidcConfig = parsed;
          return this.oidcConfig;
        }
      } catch {
        // fall through and re-fetch
      }
      sessionStorage.removeItem(OIDC_CONFIG_KEY);
    }
    // Drop any stale localStorage copy from older versions of the SPA.
    localStorage.removeItem(OIDC_CONFIG_KEY);

    const config = await new Promise<OidcConfigResponse>((resolve, reject) => {
      this.http.get<OidcConfigResponse>('/api/auth/oidc-config').subscribe({
        next: (c) => resolve(c),
        error: (err) => reject(err),
      });
    });
    if (!this.isPlausibleOidcConfig(config)) {
      throw new Error('OIDC config rejected by client-side validation');
    }
    this.oidcConfig = config;
    sessionStorage.setItem(OIDC_CONFIG_KEY, JSON.stringify(config));
    return config;
  }

  /**
   * Sanity-check an OIDC config before trusting `issuerUrl` for redirects.
   * Defends against the XSS-rewrites-cache attack: even if attacker writes
   * arbitrary JSON to storage, the issuer must (a) parse as URL, (b) use
   * https:// or http://localhost (dev only), (c) carry no userinfo embedded
   * in the URL (`https://attacker@victim/...` style).
   */
  private isPlausibleOidcConfig(c: unknown): c is OidcConfigResponse {
    if (!c || typeof c !== 'object') return false;
    const cfg = c as Record<string, unknown>;
    if (typeof cfg['issuerUrl'] !== 'string' || typeof cfg['clientId'] !== 'string') {
      return false;
    }
    let url: URL;
    try {
      url = new URL(cfg['issuerUrl']);
    } catch {
      return false;
    }
    const isHttps = url.protocol === 'https:';
    const isLocalDev = url.protocol === 'http:' && /^(localhost|127\.0\.0\.1|\[::1\])$/.test(url.hostname);
    if (!isHttps && !isLocalDev) return false;
    if (url.username || url.password) return false;
    return true;
  }

  // ---------------------------------------------------------------------------
  // PKCE helpers
  // ---------------------------------------------------------------------------

  private async generatePkce(): Promise<{ verifier: string; challenge: string }> {
    const verifier = this.randomString(128);
    const digest = await crypto.subtle.digest(
      'SHA-256',
      new TextEncoder().encode(verifier),
    );
    const challenge = btoa(String.fromCharCode(...new Uint8Array(digest)))
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
      .replace(/=+$/, '');
    return { verifier, challenge };
  }

  private randomString(length: number): string {
    const array = new Uint8Array(length);
    crypto.getRandomValues(array);
    return Array.from(array, (b) => b.toString(36).padStart(2, '0'))
      .join('')
      .slice(0, length);
  }
}
