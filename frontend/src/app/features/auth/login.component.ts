import { Component, OnInit, inject } from '@angular/core';
import { NzSpinModule } from 'ng-zorro-antd/spin';
import { AuthService } from '../../core/auth/auth.service';

@Component({
  selector: 'app-login',
  standalone: true,
  imports: [NzSpinModule],
  template: `
    <div class="auth-container">
      <nz-spin nzSize="large" nzTip="Redirecting to login..."></nz-spin>
    </div>
  `,
  styleUrl: './login.component.scss',
})
export class LoginComponent implements OnInit {
  private readonly authService = inject(AuthService);

  ngOnInit(): void {
    void this.authService.login();
  }
}
