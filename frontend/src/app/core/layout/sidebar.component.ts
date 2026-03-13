import { Component, inject, output, computed } from '@angular/core';
import { RouterLink, RouterLinkActive } from '@angular/router';
import { NzMenuModule } from 'ng-zorro-antd/menu';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzDividerModule } from 'ng-zorro-antd/divider';
import { AuthService } from '../auth/auth.service';
import { ThemeService } from '../services/theme.service';

interface NavItem {
  label: string;
  route: string;
  icon: string;
  adminOnly: boolean;
}

const ALL_NAV_ITEMS: NavItem[] = [
  { label: 'Dashboard', route: '/dashboard',
    icon: 'dashboard', adminOnly: false },
  { label: 'Clusters', route: '/clusters',
    icon: 'cloud-server', adminOnly: false },
  { label: 'Alert Rules', route: '/alert-rules',
    icon: 'bell', adminOnly: false },
  { label: 'Notifications', route: '/notifications',
    icon: 'mail', adminOnly: false },
  { label: 'Prometheus', route: '/prometheus',
    icon: 'bar-chart', adminOnly: false },
  { label: 'Install Agent', route: '/agent',
    icon: 'download', adminOnly: false },
];

const ADMIN_NAV_ITEMS: NavItem[] = [
  { label: 'Dashboard', route: '/admin/dashboard',
    icon: 'dashboard', adminOnly: true },
  { label: 'Clusters', route: '/admin/clusters',
    icon: 'cluster', adminOnly: true },
  { label: 'Servers', route: '/admin/servers',
    icon: 'hdd', adminOnly: true },
  { label: 'Customers', route: '/admin/customers',
    icon: 'team', adminOnly: true },
  { label: 'Geo Blocks', route: '/admin/geo-blocks',
    icon: 'stop', adminOnly: true },
];

@Component({
  selector: 'app-sidebar',
  standalone: true,
  imports: [
    RouterLink,
    RouterLinkActive,
    NzMenuModule,
    NzIconModule,
    NzDividerModule,
  ],
  templateUrl: './sidebar.component.html',
  styleUrl: './sidebar.component.scss',
})
export class SidebarComponent {
  protected readonly authService = inject(AuthService);
  readonly themeService = inject(ThemeService);
  readonly navItemClicked = output<void>();

  readonly navItems = computed(() => {
    return this.authService.isPlatformAdmin() ? [] : ALL_NAV_ITEMS;
  });
  readonly adminNavItems = ADMIN_NAV_ITEMS;
}
