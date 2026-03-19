import { Component, inject, output, computed } from '@angular/core';
import { RouterLink, RouterLinkActive } from '@angular/router';
import { NzMenuModule } from 'ng-zorro-antd/menu';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzDividerModule } from 'ng-zorro-antd/divider';
import { TranslateModule } from '@ngx-translate/core';
import { AuthService } from '../auth/auth.service';
import { ThemeService } from '../services/theme.service';

interface NavItem {
  labelKey: string;
  route: string;
  icon: string;
  adminOnly: boolean;
}

const ALL_NAV_ITEMS: NavItem[] = [
  { labelKey: 'nav.dashboard', route: '/dashboard',
    icon: 'dashboard', adminOnly: false },
  { labelKey: 'nav.clusters', route: '/clusters',
    icon: 'cloud-server', adminOnly: false },
  { labelKey: 'nav.alertRules', route: '/alert-rules',
    icon: 'bell', adminOnly: false },
  { labelKey: 'nav.notifications', route: '/notifications',
    icon: 'mail', adminOnly: false },
  { labelKey: 'nav.prometheus', route: '/prometheus',
    icon: 'bar-chart', adminOnly: false },
  { labelKey: 'nav.installAgent', route: '/agent',
    icon: 'download', adminOnly: false },
  { labelKey: 'nav.settings', route: '/settings',
    icon: 'setting', adminOnly: false },
];

const ADMIN_NAV_ITEMS: NavItem[] = [
  { labelKey: 'admin.dashboard', route: '/admin/dashboard',
    icon: 'dashboard', adminOnly: true },
  { labelKey: 'admin.clusters', route: '/admin/clusters',
    icon: 'cluster', adminOnly: true },
  { labelKey: 'admin.servers', route: '/admin/servers',
    icon: 'hdd', adminOnly: true },
  { labelKey: 'admin.customers', route: '/admin/customers',
    icon: 'team', adminOnly: true },
  { labelKey: 'admin.geoBlocks', route: '/admin/geo-blocks',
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
    TranslateModule,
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
