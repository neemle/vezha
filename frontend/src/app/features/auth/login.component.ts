import { Component, OnInit, inject, signal } from '@angular/core';
import { Router } from '@angular/router';
import { NzSpinModule } from 'ng-zorro-antd/spin';
import { NzButtonModule } from 'ng-zorro-antd/button';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { TranslateModule } from '@ngx-translate/core';
import { AuthService } from '../../core/auth/auth.service';

/** sessionStorage key — array of timestamp(ms) of recent login() calls. */
const LOGIN_ATTEMPTS_KEY = 'vezha_login_attempts';
/** Sliding window for the loop breaker. */
const LOOP_WINDOW_MS = 30_000;
/** Max login() invocations within LOOP_WINDOW_MS before we abort. */
const LOOP_MAX_ATTEMPTS = 3;

@Component({
  selector: 'app-login',
  standalone: true,
  imports: [NzSpinModule, NzButtonModule, NzIconModule, TranslateModule],
  template: `
    <div class="auth-container">
      @if (loopBroken()) {
        <div class="loop-error">
          <nz-icon nzType="warning" nzTheme="outline" class="warn-icon"></nz-icon>
          <h2>Sign-in is failing repeatedly</h2>
          <p>
            We've been bounced through Keycloak {{ attempts() }} times in a row without
            completing a session. The OAuth callback is failing somewhere downstream.
          </p>
          <p class="hint">
            Try refreshing the page in a few seconds. If it keeps happening, clear cookies
            for this site and try again — and let support know.
          </p>
          <button nz-button nzType="primary" (click)="retry()">Try again</button>
        </div>
      } @else {
        <nz-spin nzSize="large" nzTip="Redirecting to login..."></nz-spin>
      }
    </div>
  `,
  styleUrl: './login.component.scss',
})
export class LoginComponent implements OnInit {
  private readonly authService = inject(AuthService);
  private readonly router = inject(Router);

  readonly loopBroken = signal(false);
  readonly attempts = signal(0);

  ngOnInit(): void {
    // If we're already authed (e.g., user navigated to /auth/login on
    // purpose while already signed in), just go to the dashboard.
    if (this.authService.isAuthenticated()) {
      void this.router.navigate(['/dashboard']);
      return;
    }

    // Loop breaker. The previous behaviour was: every mount of
    // LoginComponent unconditionally fired window.location.href to
    // Keycloak. If anything downstream (callback exchange, stale
    // sessionStorage, malformed OIDC config, transient backend
    // error) caused a redirect back to /auth/login, we'd hit
    // Keycloak again, immediately bounce back, hit Keycloak again
    // — infinite redirect storm visible only as a "Signing in…"
    // spinner. Hard reload didn't always break it because the URL
    // typically caught at /auth/callback or /auth/login, both of
    // which re-enter the loop on remount.
    //
    // Track timestamps of recent attempts in sessionStorage. If the
    // count within LOOP_WINDOW_MS hits LOOP_MAX_ATTEMPTS, abort and
    // surface the failure to the user. They can hit "Try again" to
    // clear the breaker once the underlying transient issue passes.
    const now = Date.now();
    const recent = this.recentAttempts(now);
    if (recent.length >= LOOP_MAX_ATTEMPTS) {
      this.attempts.set(recent.length);
      this.loopBroken.set(true);
      return;
    }

    recent.push(now);
    sessionStorage.setItem(LOGIN_ATTEMPTS_KEY, JSON.stringify(recent));

    void this.authService.login();
  }

  retry(): void {
    sessionStorage.removeItem(LOGIN_ATTEMPTS_KEY);
    this.loopBroken.set(false);
    this.attempts.set(0);
    void this.authService.login();
  }

  private recentAttempts(now: number): number[] {
    try {
      const raw = sessionStorage.getItem(LOGIN_ATTEMPTS_KEY);
      if (!raw) return [];
      const arr = JSON.parse(raw) as number[];
      return Array.isArray(arr)
        ? arr.filter((t) => typeof t === 'number' && now - t < LOOP_WINDOW_MS)
        : [];
    } catch {
      return [];
    }
  }
}
