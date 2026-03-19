import { Injectable, inject, signal } from '@angular/core';
import { TranslateService } from '@ngx-translate/core';

export interface Language {
  code: string;
  name: string;
  nativeName: string;
  flag: string; // ISO 3166-1 alpha-2 country code for flag
}

const STORAGE_KEY = 'vezha_language';

// English first, Ukrainian second, French third, then alphabetical by English name
export const LANGUAGES: Language[] = [
  { code: 'en', name: 'English', nativeName: 'English', flag: 'gb' },
  { code: 'uk', name: 'Ukrainian', nativeName: 'Українська', flag: 'ua' },
  { code: 'fr', name: 'French', nativeName: 'Français', flag: 'fr' },
  // ── alphabetical by English name ──
  { code: 'af', name: 'Afrikaans', nativeName: 'Afrikaans', flag: 'za' },
  { code: 'am', name: 'Amharic', nativeName: 'አማርኛ', flag: 'et' },
  { code: 'ar', name: 'Arabic', nativeName: 'العربية', flag: 'sa' },
  { code: 'az', name: 'Azerbaijani', nativeName: 'Azərbaycan', flag: 'az' },
  { code: 'bn', name: 'Bengali', nativeName: 'বাংলা', flag: 'bd' },
  { code: 'bg', name: 'Bulgarian', nativeName: 'Български', flag: 'bg' },
  { code: 'my', name: 'Burmese', nativeName: 'မြန်မာ', flag: 'mm' },
  { code: 'ca', name: 'Catalan', nativeName: 'Català', flag: 'ad' },
  { code: 'zh', name: 'Chinese', nativeName: '中文', flag: 'cn' },
  { code: 'hr', name: 'Croatian', nativeName: 'Hrvatski', flag: 'hr' },
  { code: 'cs', name: 'Czech', nativeName: 'Čeština', flag: 'cz' },
  { code: 'da', name: 'Danish', nativeName: 'Dansk', flag: 'dk' },
  { code: 'nl', name: 'Dutch', nativeName: 'Nederlands', flag: 'nl' },
  { code: 'et', name: 'Estonian', nativeName: 'Eesti', flag: 'ee' },
  { code: 'tl', name: 'Filipino', nativeName: 'Filipino', flag: 'ph' },
  { code: 'fi', name: 'Finnish', nativeName: 'Suomi', flag: 'fi' },
  { code: 'ka', name: 'Georgian', nativeName: 'ქართული', flag: 'ge' },
  { code: 'de', name: 'German', nativeName: 'Deutsch', flag: 'de' },
  { code: 'el', name: 'Greek', nativeName: 'Ελληνικά', flag: 'gr' },
  { code: 'gu', name: 'Gujarati', nativeName: 'ગુજરાતી', flag: 'in' },
  { code: 'he', name: 'Hebrew', nativeName: 'עברית', flag: 'il' },
  { code: 'hi', name: 'Hindi', nativeName: 'हिन्दी', flag: 'in' },
  { code: 'hu', name: 'Hungarian', nativeName: 'Magyar', flag: 'hu' },
  { code: 'id', name: 'Indonesian', nativeName: 'Bahasa Indonesia', flag: 'id' },
  { code: 'it', name: 'Italian', nativeName: 'Italiano', flag: 'it' },
  { code: 'ja', name: 'Japanese', nativeName: '日本語', flag: 'jp' },
  { code: 'kn', name: 'Kannada', nativeName: 'ಕನ್ನಡ', flag: 'in' },
  { code: 'kk', name: 'Kazakh', nativeName: 'Қазақ', flag: 'kz' },
  { code: 'km', name: 'Khmer', nativeName: 'ខ្មែរ', flag: 'kh' },
  { code: 'ko', name: 'Korean', nativeName: '한국어', flag: 'kr' },
  { code: 'lv', name: 'Latvian', nativeName: 'Latviešu', flag: 'lv' },
  { code: 'lt', name: 'Lithuanian', nativeName: 'Lietuvių', flag: 'lt' },
  { code: 'ms', name: 'Malay', nativeName: 'Bahasa Melayu', flag: 'my' },
  { code: 'ml', name: 'Malayalam', nativeName: 'മലയാളം', flag: 'in' },
  { code: 'mr', name: 'Marathi', nativeName: 'मराठी', flag: 'in' },
  { code: 'mn', name: 'Mongolian', nativeName: 'Монгол', flag: 'mn' },
  { code: 'ne', name: 'Nepali', nativeName: 'नेपाली', flag: 'np' },
  { code: 'no', name: 'Norwegian', nativeName: 'Norsk', flag: 'no' },
  { code: 'fa', name: 'Persian', nativeName: 'فارسی', flag: 'ir' },
  { code: 'pl', name: 'Polish', nativeName: 'Polski', flag: 'pl' },
  { code: 'pt', name: 'Portuguese', nativeName: 'Português', flag: 'pt' },
  { code: 'pa', name: 'Punjabi', nativeName: 'ਪੰਜਾਬੀ', flag: 'in' },
  { code: 'ro', name: 'Romanian', nativeName: 'Română', flag: 'ro' },
  { code: 'sr', name: 'Serbian', nativeName: 'Srpski', flag: 'rs' },
  { code: 'si', name: 'Sinhala', nativeName: 'සිංහල', flag: 'lk' },
  { code: 'sk', name: 'Slovak', nativeName: 'Slovenčina', flag: 'sk' },
  { code: 'sl', name: 'Slovenian', nativeName: 'Slovenščina', flag: 'si' },
  { code: 'es', name: 'Spanish', nativeName: 'Español', flag: 'es' },
  { code: 'sw', name: 'Swahili', nativeName: 'Kiswahili', flag: 'tz' },
  { code: 'sv', name: 'Swedish', nativeName: 'Svenska', flag: 'se' },
  { code: 'ta', name: 'Tamil', nativeName: 'தமிழ்', flag: 'in' },
  { code: 'te', name: 'Telugu', nativeName: 'తెలుగు', flag: 'in' },
  { code: 'th', name: 'Thai', nativeName: 'ไทย', flag: 'th' },
  { code: 'tr', name: 'Turkish', nativeName: 'Türkçe', flag: 'tr' },
  { code: 'ur', name: 'Urdu', nativeName: 'اردو', flag: 'pk' },
  { code: 'uz', name: 'Uzbek', nativeName: 'Oʻzbek', flag: 'uz' },
  { code: 'vi', name: 'Vietnamese', nativeName: 'Tiếng Việt', flag: 'vn' },
];

const LANG_MAP = new Map(LANGUAGES.map((l) => [l.code, l]));

@Injectable({ providedIn: 'root' })
export class LanguageService {
  private readonly translate = inject(TranslateService);
  readonly current = signal<Language>(this.loadLanguage());

  constructor() {
    const lang = this.current();
    this.translate.setDefaultLang('en');
    this.translate.use(lang.code);
    document.documentElement.setAttribute('lang', lang.code);
  }

  setLanguage(code: string): void {
    const lang = LANG_MAP.get(code);
    if (!lang) return;
    this.current.set(lang);
    localStorage.setItem(STORAGE_KEY, code);
    document.documentElement.setAttribute('lang', code);
    this.translate.use(code);
  }

  private loadLanguage(): Language {
    const stored = localStorage.getItem(STORAGE_KEY);
    if (stored && LANG_MAP.has(stored)) {
      return LANG_MAP.get(stored)!;
    }
    const browserLang = this.detectBrowserLanguage();
    if (browserLang) {
      return browserLang;
    }
    return LANGUAGES[0];
  }

  private detectBrowserLanguage(): Language | null {
    if (typeof navigator === 'undefined') return null;
    const langs = navigator.languages ?? [navigator.language];
    for (const tag of langs) {
      const code = tag.split('-')[0].toLowerCase();
      const match = LANG_MAP.get(code);
      if (match) return match;
    }
    return null;
  }
}
