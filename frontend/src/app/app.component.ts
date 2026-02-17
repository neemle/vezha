import { Component, inject } from '@angular/core';
import { RouterOutlet } from '@angular/router';
import { LayoutComponent } from './core/layout/layout.component';
import { AuthService } from './core/auth/auth.service';

@Component({
  selector: 'app-root',
  standalone: true,
  imports: [RouterOutlet, LayoutComponent],
  template: `
    @if (authService.isAuthenticated()) {
      <app-layout>
        <router-outlet />
      </app-layout>
    } @else {
      <router-outlet />
    }
  `,
})
export class AppComponent {
  protected readonly authService = inject(AuthService);
}
