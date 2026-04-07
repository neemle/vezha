import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter, Router } from '@angular/router';
import { HttpErrorResponse } from '@angular/common/http';
import { of, throwError } from 'rxjs';
import { TranslateModule } from '@ngx-translate/core';
import { RegisterComponent } from './register.component';
import { AuthService } from '../../core/auth/auth.service';
import { TokenResponse } from '../../core/models/auth.model';

describe('RegisterComponent', () => {
  let component: RegisterComponent;
  let fixture: ComponentFixture<RegisterComponent>;
  let authServiceSpy: any;
  let router: Router;

  const mockTokenResponse: TokenResponse = {
    accessToken: 'test-token',
    refreshToken: 'test-refresh',
    expiresAt: '2025-12-31T00:00:00Z',
  };

  beforeEach(async () => {
    authServiceSpy = {
      register: vi.fn(),
      currentUser: vi.fn().mockReturnValue(null),
      isAuthenticated: vi.fn().mockReturnValue(false),
    };

    await TestBed.configureTestingModule({
      imports: [RegisterComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: AuthService, useValue: authServiceSpy },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(RegisterComponent);
    component = fixture.componentInstance;
    router = TestBed.inject(Router);
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('should start with empty fields', () => {
    expect(component.firstName).toBe('');
    expect(component.lastName).toBe('');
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

  it('should show error when any field is empty', () => {
    component.firstName = '';
    component.lastName = '';
    component.email = 'test@example.com';
    component.password = 'password123';
    component.onSubmit();
    expect(component.errorMessage()).toBe('Please fill in all fields.');
    expect(authServiceSpy.register).not.toHaveBeenCalled();
  });

  it('should show error when email is empty', () => {
    component.firstName = 'Test';
    component.lastName = 'User';
    component.email = '';
    component.password = 'password123';
    component.onSubmit();
    expect(component.errorMessage()).toBe('Please fill in all fields.');
  });

  it('should show error when password is empty', () => {
    component.firstName = 'Test';
    component.lastName = 'User';
    component.email = 'test@example.com';
    component.password = '';
    component.onSubmit();
    expect(component.errorMessage()).toBe('Please fill in all fields.');
  });

  it('should show error when password is too short', () => {
    component.firstName = 'Test';
    component.lastName = 'User';
    component.email = 'test@example.com';
    component.password = 'short';
    component.onSubmit();
    expect(component.errorMessage()).toBe('Password must be at least 8 characters.');
    expect(authServiceSpy.register).not.toHaveBeenCalled();
  });

  it('should call authService.register with correct request on valid submit', () => {
    authServiceSpy.register.mockReturnValue(of(mockTokenResponse));
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));

    component.firstName = 'Test';
    component.lastName = 'User';
    component.email = 'test@example.com';
    component.password = 'password123';
    component.onSubmit();

    expect(authServiceSpy.register).toHaveBeenCalledWith({
      email: 'test@example.com',
      password: 'password123',
      name: 'Test User',
    });
  });

  it('should navigate to /dashboard on successful registration', () => {
    authServiceSpy.register.mockReturnValue(of(mockTokenResponse));
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));

    component.firstName = 'Test';
    component.lastName = 'User';
    component.email = 'test@example.com';
    component.password = 'password123';
    component.onSubmit();

    expect(router.navigate).toHaveBeenCalledWith(['/dashboard']);
    expect(component.loading()).toBe(false);
  });

  it('should show API error on HttpErrorResponse', () => {
    const httpError = new HttpErrorResponse({
      error: { error: 'Email already registered' },
      status: 409,
      statusText: 'Conflict',
    });
    authServiceSpy.register.mockReturnValue(throwError(() => httpError));

    component.firstName = 'Test';
    component.lastName = 'User';
    component.email = 'test@example.com';
    component.password = 'password123';
    component.onSubmit();

    expect(component.errorMessage()).toBe('Email already registered');
    expect(component.loading()).toBe(false);
  });

  it('should show fallback error on HttpErrorResponse without error property', () => {
    const httpError = new HttpErrorResponse({
      error: {},
      status: 500,
      statusText: 'Server Error',
    });
    authServiceSpy.register.mockReturnValue(throwError(() => httpError));

    component.firstName = 'Test';
    component.lastName = 'User';
    component.email = 'test@example.com';
    component.password = 'password123';
    component.onSubmit();

    expect(component.errorMessage()).toBe('Registration failed. Please try again.');
  });

  it('should show generic error for non-HTTP errors', () => {
    authServiceSpy.register.mockReturnValue(throwError(() => new Error('Network failure')));

    component.firstName = 'Test';
    component.lastName = 'User';
    component.email = 'test@example.com';
    component.password = 'password123';
    component.onSubmit();

    expect(component.errorMessage()).toBe('An unexpected error occurred.');
  });

  it('should clear error message on valid submit', () => {
    component.errorMessage.set('Old error');
    authServiceSpy.register.mockReturnValue(of(mockTokenResponse));
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));

    component.firstName = 'Test';
    component.lastName = 'User';
    component.email = 'test@example.com';
    component.password = 'password123';
    component.onSubmit();

    expect(component.errorMessage()).toBe('');
  });
});
