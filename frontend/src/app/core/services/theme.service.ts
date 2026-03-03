import {
  Injectable,
  signal,
  computed,
  effect,
  DestroyRef,
  inject,
} from '@angular/core';

export type ThemeChoice = 'system' | 'light' | 'dark';
export type ResolvedTheme = 'light' | 'dark';

const STORAGE_KEY = 'vezha_theme';

function getMediaQuery(): MediaQueryList | null {
  if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
    return window.matchMedia('(prefers-color-scheme: dark)');
  }
  return null;
}

@Injectable({ providedIn: 'root' })
export class ThemeService {
  private readonly destroyRef = inject(DestroyRef);
  private readonly mediaQuery = getMediaQuery();

  readonly systemPrefersDark = signal(this.mediaQuery?.matches ?? false);

  readonly choice = signal<ThemeChoice>(this.loadChoice());

  readonly resolved = computed<ResolvedTheme>(() => {
    const c = this.choice();
    if (c === 'system') {
      return this.systemPrefersDark() ? 'dark' : 'light';
    }
    return c;
  });

  constructor() {
    if (this.mediaQuery) {
      const onChange = (e: MediaQueryListEvent): void => {
        this.systemPrefersDark.set(e.matches);
      };
      this.mediaQuery.addEventListener('change', onChange);
      this.destroyRef.onDestroy(() => {
        this.mediaQuery!.removeEventListener('change', onChange);
      });
    }

    effect(() => {
      this.applyTheme(this.resolved());
    });
  }

  setTheme(choice: ThemeChoice): void {
    this.choice.set(choice);
    localStorage.setItem(STORAGE_KEY, choice);
  }

  private applyTheme(theme: ResolvedTheme): void {
    const lightLink = document.getElementById('theme-light');
    const darkLink = document.getElementById('theme-dark');
    if (!lightLink || !darkLink) return;

    if (theme === 'dark') {
      lightLink.setAttribute('disabled', 'true');
      darkLink.removeAttribute('disabled');
    } else {
      darkLink.setAttribute('disabled', 'true');
      lightLink.removeAttribute('disabled');
    }
    document.documentElement.setAttribute('data-theme', theme);
  }

  private loadChoice(): ThemeChoice {
    const stored = localStorage.getItem(STORAGE_KEY);
    if (stored === 'light' || stored === 'dark' || stored === 'system') {
      return stored;
    }
    return 'system';
  }
}
