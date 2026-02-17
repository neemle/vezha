import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { HttpErrorResponse } from '@angular/common/http';
import { of, throwError } from 'rxjs';
import { MatSnackBar } from '@angular/material/snack-bar';
import { PrometheusConfigComponent } from './prometheus-config.component';
import { PlatformAdminService } from '../../core/api/platform-admin.service';
import { PrometheusService } from '../../core/api/prometheus.service';
import { UserLicense } from '../../core/models/platform-admin.model';

describe('PrometheusConfigComponent', () => {
  let component: PrometheusConfigComponent;
  let fixture: ComponentFixture<PrometheusConfigComponent>;
  let adminServiceSpy: any;
  let prometheusServiceSpy: any;
  let snackBarSpy: any;

  const mockUsers: UserLicense[] = [
    {
      id: 'user-1',
      email: 'acme@example.com',
      name: 'Acme Corp',
      licenseLevel: 'Level360',
      licenseExpiresAt: null,
      platformPaused: false,
      ipMismatchPolicy: 'Reject',
      createdAt: '2024-01-01T00:00:00Z',
    },
  ];

  const mockMetrics = '# HELP cpu_usage CPU usage\ncpu_usage{server="web-01"} 45.2\n';

  beforeEach(async () => {
    adminServiceSpy = { getUsers: vi.fn() } as any;
    prometheusServiceSpy = { getMetrics: vi.fn() } as any;
    snackBarSpy = { open: vi.fn() } as any;

    adminServiceSpy.getUsers.mockReturnValue(of(mockUsers));

    await TestBed.configureTestingModule({
      imports: [PrometheusConfigComponent],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: PlatformAdminService, useValue: adminServiceSpy },
        { provide: PrometheusService, useValue: prometheusServiceSpy },
        { provide: MatSnackBar, useValue: snackBarSpy },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(PrometheusConfigComponent);
    component = fixture.componentInstance;
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('should load users on init', () => {
    component.ngOnInit();
    expect(adminServiceSpy.getUsers).toHaveBeenCalled();
    expect(component.users()).toEqual(mockUsers);
  });

  it('should show snack bar on user loading error', () => {
    adminServiceSpy.getUsers.mockReturnValue(throwError(() => new Error('fail')));
    component.ngOnInit();
    expect(snackBarSpy.open).toHaveBeenCalledWith('Failed to load users', 'Close', { duration: 5000 });
  });

  it('should not load metrics when no user selected', () => {
    component.selectedUserId = '';
    component.loadMetrics();
    expect(prometheusServiceSpy.getMetrics).not.toHaveBeenCalled();
  });

  it('should load and display metrics', () => {
    prometheusServiceSpy.getMetrics.mockReturnValue(of(mockMetrics));
    component.selectedUserId = 'user-1';

    component.loadMetrics();

    expect(prometheusServiceSpy.getMetrics).toHaveBeenCalledWith('user-1');
    expect(component.metricsText()).toBe(mockMetrics);
    expect(component.metricsLoading()).toBe(false);
    expect(component.metricsError()).toBe('');
  });

  it('should handle metrics loading error with HttpErrorResponse', () => {
    const httpError = new HttpErrorResponse({ status: 404, statusText: 'Not Found' });
    prometheusServiceSpy.getMetrics.mockReturnValue(throwError(() => httpError));
    component.selectedUserId = 'user-1';

    component.loadMetrics();

    expect(component.metricsError()).toBe('Failed to fetch metrics: Not Found');
    expect(component.metricsLoading()).toBe(false);
  });

  it('should handle metrics loading error with generic error', () => {
    prometheusServiceSpy.getMetrics.mockReturnValue(throwError(() => new Error('fail')));
    component.selectedUserId = 'user-1';

    component.loadMetrics();

    expect(component.metricsError()).toBe('Failed to fetch metrics.');
  });

  it('should clear previous metrics and error before loading', () => {
    component.metricsText.set('old data');
    component.metricsError.set('old error');
    prometheusServiceSpy.getMetrics.mockReturnValue(of(mockMetrics));
    component.selectedUserId = 'user-1';

    component.loadMetrics();

    expect(component.metricsText()).toBe(mockMetrics);
    expect(component.metricsError()).toBe('');
  });

  it('should start with empty selectedUserId', () => {
    expect(component.selectedUserId).toBe('');
  });

  it('should start with empty metricsText', () => {
    expect(component.metricsText()).toBe('');
  });

  it('should start with metricsLoading false', () => {
    expect(component.metricsLoading()).toBe(false);
  });

  it('should start with empty metricsError', () => {
    expect(component.metricsError()).toBe('');
  });
});
