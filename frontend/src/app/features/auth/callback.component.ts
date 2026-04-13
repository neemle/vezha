import { Component, OnInit, inject } from '@angular/core';
import { Router, ActivatedRoute } from '@angular/router';
import { NzSpinModule } from 'ng-zorro-antd/spin';
import { AuthService } from '../../core/auth/auth.service';

@Component({
  selector: 'app-auth-callback',
  standalone: true,
  imports: [NzSpinModule],
  template: `
    <div class="callback-container">
      <nz-spin nzSize="large" nzTip="Signing in..."></nz-spin>
    </div>
  `,
  styles: [
    `
      .callback-container {
        display: flex;
        justify-content: center;
        align-items: center;
        min-height: 100vh;
      }
    `,
  ],
})
export class AuthCallbackComponent implements OnInit {
  private readonly authService = inject(AuthService);
  private readonly router = inject(Router);
  private readonly route = inject(ActivatedRoute);

  async ngOnInit(): Promise<void> {
    const code = this.route.snapshot.queryParamMap.get('code');
    const state = this.route.snapshot.queryParamMap.get('state');

    if (code) {
      const success = await this.authService.handleCallback(code, state);
      if (success) {
        void this.router.navigate(['/dashboard']);
      } else {
        void this.router.navigate(['/auth/login']);
      }
    } else {
      void this.router.navigate(['/auth/login']);
    }
  }
}
