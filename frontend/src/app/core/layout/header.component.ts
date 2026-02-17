import { Component, inject, output } from '@angular/core';
import { MatToolbarModule } from '@angular/material/toolbar';
import { MatIconModule } from '@angular/material/icon';
import { MatButtonModule } from '@angular/material/button';
import { MatMenuModule } from '@angular/material/menu';
import { AuthService } from '../auth/auth.service';

@Component({
  selector: 'app-header',
  standalone: true,
  imports: [MatToolbarModule, MatIconModule, MatButtonModule, MatMenuModule],
  template: `
    <mat-toolbar color="primary" class="header-toolbar">
      <button mat-icon-button (click)="toggleSidenav.emit()">
        <mat-icon>menu</mat-icon>
      </button>
      <span class="brand">Vezha</span>
      <span class="spacer"></span>
      <button mat-icon-button [matMenuTriggerFor]="userMenu">
        <mat-icon>account_circle</mat-icon>
      </button>
      <mat-menu #userMenu="matMenu">
        <div class="user-info">
          <span class="user-email">{{ authService.currentUser()?.email }}</span>
        </div>
        <button mat-menu-item (click)="authService.logout()">
          <mat-icon>logout</mat-icon>
          <span>Logout</span>
        </button>
      </mat-menu>
    </mat-toolbar>
  `,
  styles: `
    .header-toolbar {
      position: sticky;
      top: 0;
      z-index: 100;
    }

    .brand {
      font-size: 20px;
      font-weight: 500;
      margin-left: 8px;
    }

    .spacer {
      flex: 1;
    }

    .user-info {
      padding: 8px 16px;
      border-bottom: 1px solid rgba(255, 255, 255, 0.12);
    }

    .user-email {
      font-size: 14px;
      opacity: 0.87;
    }
  `,
})
export class HeaderComponent {
  protected readonly authService = inject(AuthService);
  readonly toggleSidenav = output<void>();
}
