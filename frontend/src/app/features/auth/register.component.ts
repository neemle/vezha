import { Component, OnInit, inject } from '@angular/core';
import { NzSpinModule } from 'ng-zorro-antd/spin';
import { AuthService } from '../../core/auth/auth.service';

@Component({
  selector: 'app-register',
  standalone: true,
  imports: [NzSpinModule],
  template: `
    <div class="auth-container">
      <nz-spin nzSize="large" nzTip="Redirecting to registration..."></nz-spin>
    </div>
  `,
  styleUrl: './register.component.scss',
})
export class RegisterComponent implements OnInit {
  private readonly authService = inject(AuthService);

  ngOnInit(): void {
    void this.authService.register();
  }
}
