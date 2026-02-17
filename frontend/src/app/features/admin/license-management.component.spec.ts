import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { HttpErrorResponse } from '@angular/common/http';
import { of, throwError } from 'rxjs';
import { MatSnackBar } from '@angular/material/snack-bar';
import { LicenseManagementComponent } from './license-management.component';
import { PlatformAdminService } from '../../core/api/platform-admin.service';
import { UserLicense } from '../../core/models/platform-admin.model';

describe('LicenseManagementComponent', () => {
  let component: LicenseManagementComponent;
  let fixture: ComponentFixture<LicenseManagementComponent>;
  let adminServiceSpy: any;
  let snackBarSpy: any;

  const mockUsers: UserLicense[] = [
    {
      id: 'user-1',
      email: 'acme@example.com',
      name: 'Acme Corp',
      licenseLevel: 'Level360',
      licenseExpiresAt: '2025-12-31T00:00:00Z',
      platformPaused: false,
      ipMismatchPolicy: 'Reject',
      createdAt: '2024-01-01T00:00:00Z',
    },
    {
      id: 'user-2',
      email: 'beta@example.com',
      name: 'Beta Inc',
      licenseLevel: 'Level720',
      licenseExpiresAt: null,
      platformPaused: true,
      ipMismatchPolicy: 'Allow',
      createdAt: '2024-02-01T00:00:00Z',
    },
  ];

  beforeEach(async () => {
    adminServiceSpy = {
      getUsers: vi.fn(),
      updateLicense: vi.fn(),
      setPlatformPause: vi.fn(),
      updateIpPolicy: vi.fn(),
    } as any;
    snackBarSpy = { open: vi.fn() } as any;

    adminServiceSpy.getUsers.mockReturnValue(of(mockUsers));

    await TestBed.configureTestingModule({
      imports: [LicenseManagementComponent],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: PlatformAdminService, useValue: adminServiceSpy },
        { provide: MatSnackBar, useValue: snackBarSpy },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(LicenseManagementComponent);
    component = fixture.componentInstance;
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('should load users on init', () => {
    component.ngOnInit();
    expect(adminServiceSpy.getUsers).toHaveBeenCalled();
    expect(component.users()).toEqual(mockUsers);
    expect(component.loading()).toBe(false);
  });

  it('should populate license and policy updates from loaded users', () => {
    component.ngOnInit();
    expect(component.licenseUpdates['user-1']).toBe('Level360');
    expect(component.licenseUpdates['user-2']).toBe('Level720');
    expect(component.policyUpdates['user-1']).toBe('Reject');
    expect(component.policyUpdates['user-2']).toBe('Allow');
  });

  it('should handle user loading error with HttpErrorResponse', () => {
    const httpError = new HttpErrorResponse({ status: 500, statusText: 'Error' });
    adminServiceSpy.getUsers.mockReturnValue(throwError(() => httpError));

    component.ngOnInit();

    expect(component.errorMessage()).toBe('Failed to load users: Error');
    expect(component.loading()).toBe(false);
  });

  it('should handle user loading error with generic error', () => {
    adminServiceSpy.getUsers.mockReturnValue(throwError(() => new Error('fail')));

    component.ngOnInit();

    expect(component.errorMessage()).toBe('Failed to load users.');
  });

  it('should not update license when level is empty', () => {
    component.licenseUpdates['user-1'] = '';
    component.updateLicense(mockUsers[0]);
    expect(adminServiceSpy.updateLicense).not.toHaveBeenCalled();
  });

  it('should update license and reload users', () => {
    adminServiceSpy.updateLicense.mockReturnValue(of(mockUsers[0]));
    component.licenseUpdates['user-1'] = 'Level720';

    component.updateLicense(mockUsers[0]);

    expect(adminServiceSpy.updateLicense).toHaveBeenCalledWith('user-1', { licenseLevel: 'Level720' });
    expect(snackBarSpy.open).toHaveBeenCalledWith('License updated', 'Close', { duration: 3000 });
  });

  it('should handle license update error', () => {
    const httpError = new HttpErrorResponse({
      error: { error: 'Invalid level' },
      status: 400,
      statusText: 'Bad Request',
    });
    adminServiceSpy.updateLicense.mockReturnValue(throwError(() => httpError));
    component.licenseUpdates['user-1'] = 'Invalid';

    component.updateLicense(mockUsers[0]);

    expect(snackBarSpy.open).toHaveBeenCalledWith('Invalid level', 'Close', { duration: 5000 });
  });

  it('should not update IP policy when policy is empty', () => {
    component.policyUpdates['user-1'] = '';
    component.updateIpPolicy(mockUsers[0]);
    expect(adminServiceSpy.updateIpPolicy).not.toHaveBeenCalled();
  });

  it('should update IP policy and reload users', () => {
    adminServiceSpy.updateIpPolicy.mockReturnValue(of(mockUsers[0]));
    component.policyUpdates['user-1'] = 'Allow';

    component.updateIpPolicy(mockUsers[0]);

    expect(adminServiceSpy.updateIpPolicy).toHaveBeenCalledWith('user-1', { ipMismatchPolicy: 'Allow' });
    expect(snackBarSpy.open).toHaveBeenCalledWith('IP policy updated', 'Close', { duration: 3000 });
  });

  it('should handle IP policy update error', () => {
    const httpError = new HttpErrorResponse({
      error: { error: 'Failed' },
      status: 500,
      statusText: 'Error',
    });
    adminServiceSpy.updateIpPolicy.mockReturnValue(throwError(() => httpError));
    component.policyUpdates['user-1'] = 'Allow';

    component.updateIpPolicy(mockUsers[0]);

    expect(snackBarSpy.open).toHaveBeenCalledWith('Failed', 'Close', { duration: 5000 });
  });

  it('should toggle pause and reload users', () => {
    adminServiceSpy.setPlatformPause.mockReturnValue(of(mockUsers[0]));

    component.togglePause(mockUsers[0], true);

    expect(adminServiceSpy.setPlatformPause).toHaveBeenCalledWith('user-1', { paused: true });
    expect(snackBarSpy.open).toHaveBeenCalledWith('User paused', 'Close', { duration: 3000 });
  });

  it('should show unpause message when toggling pause off', () => {
    adminServiceSpy.setPlatformPause.mockReturnValue(of(mockUsers[0]));

    component.togglePause(mockUsers[0], false);

    expect(snackBarSpy.open).toHaveBeenCalledWith('User unpaused', 'Close', { duration: 3000 });
  });

  it('should handle toggle pause error', () => {
    adminServiceSpy.setPlatformPause.mockReturnValue(throwError(() => new Error('fail')));

    component.togglePause(mockUsers[0], true);

    expect(snackBarSpy.open).toHaveBeenCalledWith('Failed to toggle pause', 'Close', { duration: 5000 });
  });

  it('should handle empty user list', () => {
    adminServiceSpy.getUsers.mockReturnValue(of([]));
    component.ngOnInit();
    expect(component.users()).toEqual([]);
  });
});
