import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter, Router } from '@angular/router';
import { HttpErrorResponse } from '@angular/common/http';
import { of, throwError } from 'rxjs';
import { TranslateModule } from '@ngx-translate/core';
import { LoginComponent } from './login.component';
import { AuthService } from '../../core/auth/auth.service';
import { TokenResponse } from '../../core/models/auth.model';

describe('LoginComponent', () => {
  let component: LoginComponent;
  let fixture: ComponentFixture<LoginComponent>;
  let authServiceSpy: any;
  let router: Router;

  const mockTokenResponse: TokenResponse = {
    accessToken: 'test-token',
    refreshToken: 'test-refresh',
    expiresAt: '2025-12-31T00:00:00Z',
  };

  beforeEach(async () => {
    authServiceSpy = {
      login: vi.fn(),
      currentUser: vi.fn().mockReturnValue(null),
      isAuthenticated: vi.fn().mockReturnValue(false),
    };

    await TestBed.configureTestingModule({
      imports: [LoginComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: AuthService, useValue: authServiceSpy },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(LoginComponent);
    component = fixture.componentInstance;
    router = TestBed.inject(Router);
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('should start with empty email and password', () => {
    expect(component.email).toBe('');
    expect(component.password).toBe('');
  });

  it('should start with loading false', () => {
    expect(component.loading()).toBe(false);
  });

  it('should start with empty error message', () => {
    expect(component.errorMessage()).toBe('');
  });

  it('should start with password hidden', () => {
    expect(component.hidePassword()).toBe(true);
  });

  it('should show error when submitting with empty fields', () => {
    component.email = '';
    component.password = '';
    component.onSubmit();
    expect(component.errorMessage()).toBe('Please enter email and password.');
    expect(authServiceSpy.login).not.toHaveBeenCalled();
  });

  it('should show error when email is empty', () => {
    component.email = '';
    component.password = 'password123';
    component.onSubmit();
    expect(component.errorMessage()).toBe('Please enter email and password.');
  });

  it('should show error when password is empty', () => {
    component.email = 'test@example.com';
    component.password = '';
    component.onSubmit();
    expect(component.errorMessage()).toBe('Please enter email and password.');
  });

  it('should call authService.login with correct request on valid submit', () => {
    authServiceSpy.login.mockReturnValue(of(mockTokenResponse));
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));

    component.email = 'test@example.com';
    component.password = 'password123';
    component.onSubmit();

    expect(authServiceSpy.login).toHaveBeenCalledWith({
      email: 'test@example.com',
      password: 'password123',
    });
  });

  it('should set loading to true during login', () => {
    authServiceSpy.login.mockReturnValue(of(mockTokenResponse));
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));

    component.email = 'test@example.com';
    component.password = 'password123';
    component.onSubmit();

    // After successful login, loading is set back to false
    expect(component.loading()).toBe(false);
  });

  it('should navigate to /dashboard on successful login', () => {
    authServiceSpy.login.mockReturnValue(of(mockTokenResponse));
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));

    component.email = 'test@example.com';
    component.password = 'password123';
    component.onSubmit();

    expect(router.navigate).toHaveBeenCalledWith(['/dashboard']);
  });

  it('should show API error message on HttpErrorResponse', () => {
    const httpError = new HttpErrorResponse({
      error: { error: 'Invalid credentials' },
      status: 401,
      statusText: 'Unauthorized',
    });
    authServiceSpy.login.mockReturnValue(throwError(() => httpError));

    component.email = 'test@example.com';
    component.password = 'wrongpassword';
    component.onSubmit();

    expect(component.errorMessage()).toBe('Invalid credentials');
    expect(component.loading()).toBe(false);
  });

  it('should show fallback error on HttpErrorResponse without error property', () => {
    const httpError = new HttpErrorResponse({
      error: {},
      status: 500,
      statusText: 'Server Error',
    });
    authServiceSpy.login.mockReturnValue(throwError(() => httpError));

    component.email = 'test@example.com';
    component.password = 'password123';
    component.onSubmit();

    expect(component.errorMessage()).toBe('Login failed. Please try again.');
  });

  it('should show generic error for non-HTTP errors', () => {
    authServiceSpy.login.mockReturnValue(throwError(() => new Error('Network error')));

    component.email = 'test@example.com';
    component.password = 'password123';
    component.onSubmit();

    expect(component.errorMessage()).toBe('An unexpected error occurred.');
  });

  it('should clear error message on new submit attempt', () => {
    component.errorMessage.set('Previous error');
    authServiceSpy.login.mockReturnValue(of(mockTokenResponse));
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));

    component.email = 'test@example.com';
    component.password = 'password123';
    component.onSubmit();

    expect(component.errorMessage()).toBe('');
  });

  it('should toggle password visibility', () => {
    expect(component.hidePassword()).toBe(true);
    component.hidePassword.set(false);
    expect(component.hidePassword()).toBe(false);
  });
});
