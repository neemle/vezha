import { Component, inject } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { NzCardModule } from 'ng-zorro-antd/card';
import { NzSelectModule } from 'ng-zorro-antd/select';
import { NzDividerModule } from 'ng-zorro-antd/divider';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { TranslateModule } from '@ngx-translate/core';
import { ThemeService, ThemeChoice } from '../../core/services/theme.service';
import {
  LanguageService,
  LANGUAGES,
} from '../../core/services/language.service';

@Component({
  selector: 'app-settings',
  standalone: true,
  imports: [
    FormsModule,
    NzCardModule,
    NzSelectModule,
    NzDividerModule,
    NzIconModule,
    TranslateModule,
  ],
  templateUrl: './settings.component.html',
  styleUrl: './settings.component.scss',
})
export class SettingsComponent {
  readonly themeService = inject(ThemeService);
  readonly languageService = inject(LanguageService);
  readonly languages = LANGUAGES;

  readonly themeOptions: { labelKey: string; value: ThemeChoice; icon: string }[] = [
    { labelKey: 'header.system', value: 'system', icon: 'laptop' },
    { labelKey: 'header.light', value: 'light', icon: 'sun' },
    { labelKey: 'header.dark', value: 'dark', icon: 'moon' },
  ];

  onThemeChange(value: ThemeChoice): void {
    this.themeService.setTheme(value);
  }

  onLanguageChange(code: string): void {
    this.languageService.setLanguage(code);
  }
}
