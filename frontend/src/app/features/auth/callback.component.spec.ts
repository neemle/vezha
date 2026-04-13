import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter, Router, ActivatedRoute } from '@angular/router';
import { AuthCallbackComponent } from './callback.component';
import { AuthService } from '../../core/auth/auth.service';

describe('AuthCallbackComponent', () => {
  let component: AuthCallbackComponent;
  let fixture: ComponentFixture<AuthCallbackComponent>;
  let authServiceSpy: { handleCallback: ReturnType<typeof vi.fn> };
  let router: Router;

  function setup(queryParams: Record<string, string | null>): void {
    authServiceSpy = {
      handleCallback: vi.fn().mockResolvedValue(true),
    };

    const activatedRoute = {
      snapshot: {
        queryParamMap: {
          get: (key: string) => queryParams[key] ?? null,
        },
      },
    };

    TestBed.configureTestingModule({
      imports: [AuthCallbackComponent],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: AuthService, useValue: authServiceSpy },
        { provide: ActivatedRoute, useValue: activatedRoute },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(AuthCallbackComponent);
    component = fixture.componentInstance;
    router = TestBed.inject(Router);
  }

  it('should create', () => {
    setup({ code: 'test-code', state: 'test-state' });
    expect(component).toBeTruthy();
  });

  it('should call handleCallback and navigate to dashboard on success', async () => {
    setup({ code: 'test-code', state: 'test-state' });
    authServiceSpy.handleCallback.mockResolvedValue(true);
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));

    await component.ngOnInit();

    expect(authServiceSpy.handleCallback).toHaveBeenCalledWith('test-code', 'test-state');
    expect(router.navigate).toHaveBeenCalledWith(['/dashboard']);
  });

  it('should navigate to login when handleCallback fails', async () => {
    setup({ code: 'bad-code', state: 'test-state' });
    authServiceSpy.handleCallback.mockResolvedValue(false);
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));

    await component.ngOnInit();

    expect(router.navigate).toHaveBeenCalledWith(['/auth/login']);
  });

  it('should navigate to login when no code is present', async () => {
    setup({});
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));

    await component.ngOnInit();

    expect(authServiceSpy.handleCallback).not.toHaveBeenCalled();
    expect(router.navigate).toHaveBeenCalledWith(['/auth/login']);
  });
});
