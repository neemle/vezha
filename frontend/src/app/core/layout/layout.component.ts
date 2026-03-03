import { Component, inject, signal } from '@angular/core';
import { NzLayoutModule } from 'ng-zorro-antd/layout';
import { HeaderComponent } from './header.component';
import { SidebarComponent } from './sidebar.component';
import { BreadcrumbComponent } from './breadcrumb.component';
import { ThemeService } from '../services/theme.service';

@Component({
  selector: 'app-layout',
  standalone: true,
  imports: [NzLayoutModule, HeaderComponent, SidebarComponent, BreadcrumbComponent],
  templateUrl: './layout.component.html',
  styleUrl: './layout.component.scss',
})
export class LayoutComponent {
  readonly themeService = inject(ThemeService);
  readonly collapsed = signal(false);

  onToggleSidenav(): void {
    this.collapsed.update((c) => !c);
  }

  onNavItemClicked(): void {
    if (window.innerWidth < 768) {
      this.collapsed.set(true);
    }
  }
}
