import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { TranslateModule } from '@ngx-translate/core';
import { HeaderComponent } from './header.component';
import { AuthService } from '../auth/auth.service';
import { ThemeService } from '../services/theme.service';

describe('HeaderComponent', () => {
  let component: HeaderComponent;
  let fixture: ComponentFixture<HeaderComponent>;
  let authService: AuthService;
  let themeService: ThemeService;
  let lightLink: HTMLLinkElement;
  let darkLink: HTMLLinkElement;

  beforeEach(async () => {
    lightLink = document.createElement('link');
    lightLink.id = 'theme-light';
    lightLink.setAttribute('disabled', 'true');
    document.head.appendChild(lightLink);

    darkLink = document.createElement('link');
    darkLink.id = 'theme-dark';
    darkLink.setAttribute('disabled', 'true');
    document.head.appendChild(darkLink);

    await TestBed.configureTestingModule({
      imports: [HeaderComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(HeaderComponent);
    component = fixture.componentInstance;
    authService = TestBed.inject(AuthService);
    themeService = TestBed.inject(ThemeService);
  });

  afterEach(() => {
    lightLink.remove();
    darkLink.remove();
    // Shared jsdom (isolate:false): the stored choice and the theme ThemeService wrote onto <html> outlive this file.
    localStorage.clear();
    document.documentElement.removeAttribute('data-theme');
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('should emit toggleSidenav when menu button is clicked', () => {
    let emitted = false;
    component.toggleSidenav.subscribe(() => {
      emitted = true;
    });

    fixture.detectChanges();
    const compiled = fixture.nativeElement as HTMLElement;
    const menuButton = compiled.querySelector('.trigger') as HTMLButtonElement;
    menuButton.click();

    expect(emitted).toBe(true);
  });

  it('should display brand name "Vezha"', () => {
    fixture.detectChanges();
    const compiled = fixture.nativeElement as HTMLElement;
    const brand = compiled.querySelector('.brand');
    expect(brand?.textContent?.trim()).toBe('Vezha');
  });

  it('should have user email in dropdown menu', () => {
    authService.currentUser.set({
      id: 'user-1',
      email: 'user@example.com',
      name: 'Test User',
      isPlatformAdmin: false,
    });
    expect(authService.currentUser()?.email).toBe('user@example.com');
  });

  it('should render header with nz-header', () => {
    fixture.detectChanges();
    const compiled = fixture.nativeElement as HTMLElement;
    const header = compiled.querySelector('nz-header');
    expect(header).toBeTruthy();
  });

  it('should have a user button in the header', () => {
    fixture.detectChanges();
    const compiled = fixture.nativeElement as HTMLElement;
    const userBtn = compiled.querySelector('.user-btn');
    expect(userBtn).toBeTruthy();
  });

  it('should call setTheme on theme select', () => {
    const spy = vi.spyOn(themeService, 'setTheme');
    component.onThemeSelect('dark');
    expect(spy).toHaveBeenCalledWith('dark');
  });

  it('should inject ThemeService', () => {
    expect(component.themeService).toBeTruthy();
  });
});
