import { Component, inject, input, output } from '@angular/core';
import { NzLayoutModule } from 'ng-zorro-antd/layout';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzButtonModule } from 'ng-zorro-antd/button';
import { NzDropDownModule } from 'ng-zorro-antd/dropdown';
import { NzMenuModule } from 'ng-zorro-antd/menu';
import { AuthService } from '../auth/auth.service';
import {
  ThemeService,
  ThemeChoice,
} from '../services/theme.service';

@Component({
  selector: 'app-header',
  standalone: true,
  imports: [
    NzLayoutModule,
    NzIconModule,
    NzButtonModule,
    NzDropDownModule,
    NzMenuModule,
  ],
  templateUrl: './header.component.html',
  styleUrl: './header.component.scss',
})
export class HeaderComponent {
  protected readonly authService = inject(AuthService);
  readonly themeService = inject(ThemeService);
  readonly collapsed = input(false);
  readonly toggleSidenav = output<void>();

  onThemeSelect(choice: ThemeChoice): void {
    this.themeService.setTheme(choice);
  }
}
