import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection, signal, computed } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { AppComponent } from './app.component';
import { AuthService } from './core/auth/auth.service';

describe('AppComponent', () => {
  let component: AppComponent;
  let fixture: ComponentFixture<AppComponent>;
  let mockAuthService: any;

  function createMockAuthService(authenticated: boolean): any {
    const currentUser = signal(
      authenticated ? { id: '1', email: 'a@b.com', name: 'Test', isPlatformAdmin: false } : null,
    );
    const isAuthenticated = computed(() => currentUser() !== null);
    const isPlatformAdmin = computed(() => currentUser()?.isPlatformAdmin === true);

    return {
      login: vi.fn(),
      register: vi.fn(),
      logout: vi.fn(),
      refreshToken: vi.fn(),
      getAccessToken: vi.fn(),
      getRefreshToken: vi.fn(),
      currentUser,
      isAuthenticated,
      isPlatformAdmin,
    };
  }

  beforeEach(async () => {
    mockAuthService = createMockAuthService(false);

    await TestBed.configureTestingModule({
      imports: [AppComponent],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: AuthService, useValue: mockAuthService },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(AppComponent);
    component = fixture.componentInstance;
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('should render router-outlet when not authenticated', () => {
    fixture.detectChanges();
    const compiled = fixture.nativeElement as HTMLElement;
    expect(compiled.querySelector('router-outlet')).toBeTruthy();
    expect(compiled.querySelector('app-layout')).toBeFalsy();
  });

  it('should render layout with router-outlet when authenticated', async () => {
    mockAuthService = createMockAuthService(true);
    TestBed.overrideProvider(AuthService, { useValue: mockAuthService });

    fixture = TestBed.createComponent(AppComponent);
    fixture.detectChanges();
    await fixture.whenStable();

    const compiled = fixture.nativeElement as HTMLElement;
    expect(compiled.querySelector('app-layout')).toBeTruthy();
    expect(compiled.querySelector('router-outlet')).toBeTruthy();
  });
});
