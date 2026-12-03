import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { LoginComponent } from './login.component';
import { AuthService } from '../../core/auth/auth.service';

describe('LoginComponent', () => {
  let component: LoginComponent;
  let fixture: ComponentFixture<LoginComponent>;
  let authServiceSpy: {
    login: ReturnType<typeof vi.fn>;
    isAuthenticated: () => boolean;
  };

  beforeEach(async () => {
    sessionStorage.clear();
    authServiceSpy = {
      login: vi.fn().mockResolvedValue(undefined),
      isAuthenticated: () => false,
    };

    await TestBed.configureTestingModule({
      imports: [LoginComponent],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([{ path: 'dashboard', children: [] }]),
        { provide: AuthService, useValue: authServiceSpy },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(LoginComponent);
    component = fixture.componentInstance;
  });

  // Shared jsdom (isolate:false): the login-attempt log of the last test outlives this file.
  afterEach(() => sessionStorage.clear());

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('should call authService.login on init when not authenticated and no recent attempts', () => {
    component.ngOnInit();
    expect(authServiceSpy.login).toHaveBeenCalled();
    expect(component.loopBroken()).toBe(false);
  });

  it('should NOT call login if isAuthenticated returns true', () => {
    authServiceSpy.isAuthenticated = () => true;
    component.ngOnInit();
    expect(authServiceSpy.login).not.toHaveBeenCalled();
  });

  it('breaks the loop after 3 attempts in 30s', () => {
    const now = Date.now();
    sessionStorage.setItem(
      'vezha_login_attempts',
      JSON.stringify([now - 100, now - 200, now - 300]),
    );
    component.ngOnInit();
    expect(authServiceSpy.login).not.toHaveBeenCalled();
    expect(component.loopBroken()).toBe(true);
    expect(component.attempts()).toBe(3);
  });

  it('retry() clears the counter and re-fires login', () => {
    const now = Date.now();
    sessionStorage.setItem(
      'vezha_login_attempts',
      JSON.stringify([now - 100, now - 200, now - 300]),
    );
    component.ngOnInit();
    expect(component.loopBroken()).toBe(true);
    component.retry();
    expect(component.loopBroken()).toBe(false);
    expect(authServiceSpy.login).toHaveBeenCalled();
    expect(sessionStorage.getItem('vezha_login_attempts')).toBeNull();
  });

  it('counts only attempts within the 30s window', () => {
    const now = Date.now();
    sessionStorage.setItem(
      'vezha_login_attempts',
      // older than 30s — should not count
      JSON.stringify([now - 31_000, now - 40_000, now - 50_000]),
    );
    component.ngOnInit();
    expect(authServiceSpy.login).toHaveBeenCalled();
    expect(component.loopBroken()).toBe(false);
  });
});
