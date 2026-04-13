import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection, signal, computed } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { TranslateModule } from '@ngx-translate/core';
import { AppComponent } from './app.component';
import { AuthService } from './core/auth/auth.service';

describe('AppComponent', () => {
  function createMockAuthService(authenticated: boolean): AuthService {
    const currentUser = signal(
      authenticated ? { id: '1', email: 'a@b.com', name: 'Test', isPlatformAdmin: false } : null,
    );
    const isAuthenticated = computed(() => currentUser() !== null);
    const isPlatformAdmin = computed(() => currentUser()?.isPlatformAdmin === true);

    return {
      login: vi.fn().mockResolvedValue(undefined),
      register: vi.fn().mockResolvedValue(undefined),
      logout: vi.fn().mockResolvedValue(undefined),
      silentRefresh: vi.fn().mockResolvedValue(false),
      handleCallback: vi.fn().mockResolvedValue(false),
      loadOidcConfig: vi.fn().mockResolvedValue({ issuerUrl: 'https://kk.test/realms/vezha', clientId: 'vezha-app' }),
      getAccessToken: vi.fn(),
      getRefreshToken: vi.fn(),
      currentUser,
      isAuthenticated,
      isPlatformAdmin,
    } as unknown as AuthService;
  }

  async function setup(authenticated: boolean): Promise<{
    fixture: ComponentFixture<AppComponent>;
    component: AppComponent;
  }> {
    const mockAuthService = createMockAuthService(authenticated);

    await TestBed.configureTestingModule({
      imports: [AppComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: AuthService, useValue: mockAuthService },
      ],
    }).compileComponents();

    const fixture = TestBed.createComponent(AppComponent);
    const component = fixture.componentInstance;
    return { fixture, component };
  }

  afterEach(() => {
    TestBed.resetTestingModule();
  });

  it('should create', async () => {
    const { component } = await setup(false);
    expect(component).toBeTruthy();
  });

  it('should render router-outlet when not authenticated', async () => {
    const { fixture } = await setup(false);
    fixture.detectChanges();
    const compiled = fixture.nativeElement as HTMLElement;
    expect(compiled.querySelector('router-outlet')).toBeTruthy();
    expect(compiled.querySelector('app-layout')).toBeFalsy();
  });

  it('should render layout with router-outlet when authenticated', async () => {
    const { fixture } = await setup(true);
    fixture.detectChanges();
    const compiled = fixture.nativeElement as HTMLElement;
    expect(compiled.querySelector('app-layout')).toBeTruthy();
    expect(compiled.querySelector('router-outlet')).toBeTruthy();
  });
});
