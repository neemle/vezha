import { Injectable, signal, computed, OnDestroy } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import {
  User,
  OidcConfigResponse,
} from '../models/auth.model';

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

  /** Rotate the access cookie using the refresh cookie.
   *
   * (Cookie-cutover finale, v1.11.30.) Previously this read the
   * refresh token from localStorage and POSTed straight to Keycloak,
   * landing the new tokens back in localStorage. After the cutover,
   * tokens live exclusively in HttpOnly cookies — JS calls
   * `/api/auth/refresh-cookie`, the backend reads the refresh
   * cookie, mints fresh ones, and returns only minimal user info.
   */
  async silentRefresh(): Promise<boolean> {
    try {
      const response = await fetch('/api/auth/refresh-cookie', {
        method: 'POST',
        credentials: 'include',
      });
      if (!response.ok) {
        // Treat 401 / 403 / 500 alike: session is gone, clear local
        // state. The backend's clear_auth_cookies isn't called on
        // every failure, so we wipe localStorage residue here too.
        this.clearSession();
        return false;
      }
      const data = (await response.json()) as { user: AuthMeResponse };
      this.currentUser.set({
        id: data.user.id,
        email: data.user.email,
        name: data.user.name,
        isPlatformAdmin: data.user.isPlatformAdmin,
      });
      localStorage.setItem(PROFILE_KEY, JSON.stringify(data.user));
      return true;
    } catch {
      this.clearSession();
      return false;
    }
  }

  /** Log out: ask the backend to clear HttpOnly cookies, wipe local
   *  state, then redirect to Keycloak's end-session endpoint. */
  async logout(): Promise<void> {
    const config = this.oidcConfig ?? await this.loadOidcConfig().catch(() => null);
    const idToken = localStorage.getItem(ID_TOKEN_KEY);
    // Backend clears the HttpOnly auth_token + auth_refresh_token
    // cookies (we can't from JS). Best-effort — still redirect to
    // Keycloak even if this fails.
    try {
      await fetch('/api/auth/logout', {
        method: 'POST',
        credentials: 'include',
      });
    } catch {
      /* ignore */
    }
    this.clearSession();

    if (config) {
      const params = new URLSearchParams({
        client_id: config.clientId,
        post_logout_redirect_uri: window.location.origin + '/auth/login',
      });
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

  /** On startup, ask the backend who we are when there's any reason
   *  to think we might be logged in. Indicators:
   *   * a cached profile in localStorage (user was logged in last time)
   *   * a legacy access token in localStorage
   *   * a csrf_token cookie (the non-HttpOnly half of cookie auth —
   *     when this exists, the auth_token cookie almost certainly
   *     does too)
   *
   *  Without any indicator we stay logged-out without round-tripping
   *  the backend — keeps fresh load on the login page free of an
   *  unauthenticated /api/auth/me 401 burst.
   */
  private restoreSession(): void {
    // Hard skip while we're on the OIDC callback route. AuthService is
    // constructed when the route loads, and so is AuthCallbackComponent
    // — its ngOnInit POSTs /api/auth/oidc-exchange to mint cookies
    // from the freshly-issued auth code. If restoreSession races and
    // GET /api/auth/me before the exchange lands, /me returns 401 (no
    // valid auth_token yet), the interceptor silentRefreshes (fails,
    // since the prior session's refresh cookie is what triggered the
    // login flow in the first place), then calls login() — which
    // window.location.hrefs back to Keycloak BEFORE the in-flight
    // exchange completes. Keycloak still has SSO so it redirects
    // straight back, and we loop forever between Keycloak and the
    // callback. The callback handler is the source of truth here;
    // this method should not fire competing requests.
    if (window.location.pathname.startsWith('/auth/')) {
      return;
    }

    const cached = this.loadCachedProfile();
    const hasLegacyToken = !!localStorage.getItem(TOKEN_KEY);
    const hasCsrfCookie = document.cookie.includes('csrf_token=');
    if (!cached && !hasLegacyToken && !hasCsrfCookie) {
      return;
    }

    // Optimistic hydration so the UI doesn't flash logged-out during
    // the /me round-trip.
    if (cached) {
      this.currentUser.set({
        id: cached.id,
        email: cached.email,
        name: cached.name,
        isPlatformAdmin: cached.isPlatformAdmin,
      });
    }

    // Source of truth: ask the backend. Cookies attach automatically
    // for same-origin; legacy Bearer header is added by the
    // interceptor.
    this.http
      .get<AuthMeResponse>('/api/auth/me', { withCredentials: true })
      .subscribe({
        next: (profile) => {
          localStorage.setItem(PROFILE_KEY, JSON.stringify(profile));
          this.currentUser.set({
            id: profile.id,
            email: profile.email,
            name: profile.name,
            isPlatformAdmin: profile.isPlatformAdmin,
          });
        },
        error: () => {
          // 401 → access cookie expired. Try refresh; if that also
          // fails, the user is logged out.
          void this.silentRefresh().then((ok) => {
            if (!ok) this.clearSession();
          });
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
