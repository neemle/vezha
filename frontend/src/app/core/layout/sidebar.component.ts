import { Component, inject, output, computed } from '@angular/core';
import { RouterLink, RouterLinkActive } from '@angular/router';
import { MatListModule } from '@angular/material/list';
import { MatIconModule } from '@angular/material/icon';
import { MatDividerModule } from '@angular/material/divider';
import { AuthService } from '../auth/auth.service';

interface NavItem {
  label: string;
  route: string;
  icon: string;
  adminOnly: boolean;
}

const ALL_NAV_ITEMS: NavItem[] = [
  { label: 'Dashboard', route: '/dashboard', icon: 'dashboard', adminOnly: false },
  { label: 'Clusters', route: '/clusters', icon: 'dns', adminOnly: false },
  { label: 'Alert Rules', route: '/alert-rules', icon: 'notifications_active', adminOnly: false },
  { label: 'Notifications', route: '/notifications', icon: 'email', adminOnly: false },
  { label: 'Prometheus', route: '/prometheus', icon: 'analytics', adminOnly: false },
];

const ADMIN_NAV_ITEMS: NavItem[] = [
  { label: 'License Management', route: '/admin', icon: 'admin_panel_settings', adminOnly: true },
  { label: 'Geo Blocks', route: '/admin/geo-blocks', icon: 'block', adminOnly: true },
];

@Component({
  selector: 'app-sidebar',
  standalone: true,
  imports: [
    RouterLink,
    RouterLinkActive,
    MatListModule,
    MatIconModule,
    MatDividerModule,
  ],
  template: `
    <mat-nav-list>
      @for (item of navItems(); track item.route) {
        <a
          mat-list-item
          [routerLink]="item.route"
          routerLinkActive="active-link"
          (click)="navItemClicked.emit()">
          <mat-icon matListItemIcon>{{ item.icon }}</mat-icon>
          <span matListItemTitle>{{ item.label }}</span>
        </a>
      }

      @if (authService.isPlatformAdmin()) {
        <mat-divider />
        <div class="section-label">Admin</div>
        @for (item of adminNavItems; track item.route) {
          <a
            mat-list-item
            [routerLink]="item.route"
            routerLinkActive="active-link"
            (click)="navItemClicked.emit()">
            <mat-icon matListItemIcon>{{ item.icon }}</mat-icon>
            <span matListItemTitle>{{ item.label }}</span>
          </a>
        }
      }
    </mat-nav-list>
  `,
  styles: `
    :host {
      display: block;
      padding-top: 8px;
    }

    .active-link {
      background-color: rgba(77, 208, 225, 0.12);
    }

    .section-label {
      padding: 16px 16px 4px;
      font-size: 12px;
      font-weight: 500;
      text-transform: uppercase;
      letter-spacing: 1px;
      opacity: 0.6;
    }
  `,
})
export class SidebarComponent {
  protected readonly authService = inject(AuthService);
  readonly navItemClicked = output<void>();

  readonly navItems = computed(() => {
    const isAdmin = this.authService.isPlatformAdmin();
    return isAdmin
      ? ALL_NAV_ITEMS.filter(item => item.label !== 'Clusters')
      : ALL_NAV_ITEMS;
  });
  readonly adminNavItems = ADMIN_NAV_ITEMS;
}
