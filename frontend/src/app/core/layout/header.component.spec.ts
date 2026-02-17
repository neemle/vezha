import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { HeaderComponent } from './header.component';
import { AuthService } from '../auth/auth.service';

describe('HeaderComponent', () => {
  let component: HeaderComponent;
  let fixture: ComponentFixture<HeaderComponent>;
  let authService: AuthService;

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [HeaderComponent],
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
    const menuButton = compiled.querySelector('button[mat-icon-button]') as HTMLButtonElement;
    menuButton.click();

    expect(emitted).toBe(true);
  });

  it('should display brand name "Vezha"', () => {
    fixture.detectChanges();
    const compiled = fixture.nativeElement as HTMLElement;
    const brand = compiled.querySelector('.brand');
    expect(brand?.textContent?.trim()).toBe('Vezha');
  });

  it('should display user email when authenticated', () => {
    authService.currentUser.set({
      id: 'user-1',
      email: 'user@example.com',
      name: 'Test User',
      isPlatformAdmin: false,
    });
    fixture.detectChanges();
    const compiled = fixture.nativeElement as HTMLElement;
    const userEmail = compiled.querySelector('.user-email');
    expect(userEmail?.textContent?.trim()).toBe('user@example.com');
  });

  it('should render toolbar with mat-toolbar', () => {
    fixture.detectChanges();
    const compiled = fixture.nativeElement as HTMLElement;
    const toolbar = compiled.querySelector('mat-toolbar');
    expect(toolbar).toBeTruthy();
  });
});
