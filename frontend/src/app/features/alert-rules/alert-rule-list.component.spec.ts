import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { HttpErrorResponse } from '@angular/common/http';
import { of, throwError } from 'rxjs';
import { MatSnackBar } from '@angular/material/snack-bar';
import { MatDialog, MatDialogRef } from '@angular/material/dialog';
import { AlertRuleListComponent } from './alert-rule-list.component';
import { AlertRuleService } from '../../core/api/alert-rule.service';
import { ClusterService } from '../../core/api/cluster.service';
import { AlertRule } from '../../core/models/alert-rule.model';
import { Cluster } from '../../core/models/cluster.model';

describe('AlertRuleListComponent', () => {
  let component: AlertRuleListComponent;
  let fixture: ComponentFixture<AlertRuleListComponent>;
  let alertRuleServiceSpy: any;
  let clusterServiceSpy: any;
  let snackBarSpy: any;
  let dialogSpy: any;

  const mockRules: AlertRule[] = [
    {
      id: 'rule-1',
      userId: 'user-1',
      clusterId: 'cluster-1',
      metricKey: 'cpu.total_pct',
      dimensionFilterJson: null,
      comparator: 'Above',
      warnEnabled: true,
      warnThreshold: 80,
      critEnabled: true,
      critThreshold: 95,
      cooldownSeconds: 300,
      channelsJson: null,
      createdAt: '2024-01-01T00:00:00Z',
    },
  ];

  const mockClusters: Cluster[] = [
    {
      id: 'cluster-1',
      ownerId: 'owner-1',
      name: 'Production',
      offlineThresholdSeconds: 120,
      createdAt: '2024-01-01T00:00:00Z',
      selectedCharts: null,
    },
  ];

  beforeEach(async () => {
    alertRuleServiceSpy = { getMyRules: vi.fn(), create: vi.fn(), delete: vi.fn() };
    clusterServiceSpy = { getAll: vi.fn() };
    snackBarSpy = { open: vi.fn() };
    dialogSpy = { open: vi.fn() };

    alertRuleServiceSpy.getMyRules.mockReturnValue(of(mockRules));
    clusterServiceSpy.getAll.mockReturnValue(of(mockClusters));

    await TestBed.configureTestingModule({
      imports: [AlertRuleListComponent],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: AlertRuleService, useValue: alertRuleServiceSpy },
        { provide: ClusterService, useValue: clusterServiceSpy },
        { provide: MatSnackBar, useValue: snackBarSpy },
        { provide: MatDialog, useValue: dialogSpy },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(AlertRuleListComponent);
    component = fixture.componentInstance;
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('should load rules and clusters on init', () => {
    component.ngOnInit();
    expect(alertRuleServiceSpy.getMyRules).toHaveBeenCalled();
    expect(clusterServiceSpy.getAll).toHaveBeenCalled();
    expect(component.rules()).toEqual(mockRules);
    expect(component.clusters()).toEqual(mockClusters);
  });

  it('should handle rules loading error with HttpErrorResponse', () => {
    const httpError = new HttpErrorResponse({ status: 500, statusText: 'Error' });
    alertRuleServiceSpy.getMyRules.mockReturnValue(throwError(() => httpError));

    component.ngOnInit();

    expect(component.errorMessage()).toBe('Failed to load rules: Error');
    expect(component.loading()).toBe(false);
  });

  it('should handle rules loading error with generic error', () => {
    alertRuleServiceSpy.getMyRules.mockReturnValue(throwError(() => new Error('fail')));

    component.ngOnInit();

    expect(component.errorMessage()).toBe('Failed to load rules.');
  });

  it('should handle cluster loading error gracefully', () => {
    clusterServiceSpy.getAll.mockReturnValue(throwError(() => new Error('fail')));

    component.ngOnInit();

    expect(component.clusters()).toEqual([]);
  });

  it('should not create rule when required fields are empty', () => {
    component.newRule = component['getEmptyRule']();
    component.onCreate();
    expect(alertRuleServiceSpy.create).not.toHaveBeenCalled();
  });

  it('should create rule and reload on success', () => {
    alertRuleServiceSpy.create.mockReturnValue(of(mockRules[0]));

    component.newRule = {
      clusterId: 'cluster-1',
      metricKey: 'cpu.total_pct',
      comparator: 'Above',
      warnEnabled: true,
      warnThreshold: 80,
      critEnabled: false,
      critThreshold: null,
      cooldownSeconds: 300,
    };
    component.onCreate();

    expect(alertRuleServiceSpy.create).toHaveBeenCalled();
    expect(component.creating()).toBe(false);
    expect(component.showCreateForm()).toBe(false);
    expect(snackBarSpy.open).toHaveBeenCalledWith('Alert rule created', 'Close', { duration: 3000 });
  });

  it('should handle rule creation error', () => {
    const httpError = new HttpErrorResponse({
      error: { error: 'Validation failed' },
      status: 400,
      statusText: 'Bad Request',
    });
    alertRuleServiceSpy.create.mockReturnValue(throwError(() => httpError));

    component.newRule = {
      clusterId: 'cluster-1',
      metricKey: 'cpu.total_pct',
      comparator: 'Above',
      warnEnabled: true,
      warnThreshold: 80,
      critEnabled: false,
      critThreshold: null,
      cooldownSeconds: 300,
    };
    component.onCreate();

    expect(component.creating()).toBe(false);
    expect(snackBarSpy.open).toHaveBeenCalledWith('Validation failed', 'Close', { duration: 5000 });
  });

  it('should open confirm dialog on delete', () => {
    const dialogRef = { afterClosed: vi.fn() } as any;
    dialogRef.afterClosed.mockReturnValue(of(true));
    dialogSpy.open.mockReturnValue(dialogRef as MatDialogRef<unknown>);
    alertRuleServiceSpy.delete.mockReturnValue(of(undefined));

    component.onDelete(mockRules[0]);

    expect(dialogSpy.open).toHaveBeenCalled();
    expect(alertRuleServiceSpy.delete).toHaveBeenCalledWith('rule-1');
    expect(snackBarSpy.open).toHaveBeenCalledWith('Rule deleted', 'Close', { duration: 3000 });
  });

  it('should not delete when dialog is cancelled', () => {
    const dialogRef = { afterClosed: vi.fn() } as any;
    dialogRef.afterClosed.mockReturnValue(of(false));
    dialogSpy.open.mockReturnValue(dialogRef as MatDialogRef<unknown>);

    component.onDelete(mockRules[0]);

    expect(alertRuleServiceSpy.delete).not.toHaveBeenCalled();
  });

  it('should handle delete error', () => {
    const dialogRef = { afterClosed: vi.fn() } as any;
    dialogRef.afterClosed.mockReturnValue(of(true));
    dialogSpy.open.mockReturnValue(dialogRef as MatDialogRef<unknown>);
    alertRuleServiceSpy.delete.mockReturnValue(throwError(() => new Error('fail')));

    component.onDelete(mockRules[0]);

    expect(snackBarSpy.open).toHaveBeenCalledWith('Failed to delete rule', 'Close', { duration: 5000 });
  });

  it('should have empty rule with default cooldown of 300', () => {
    const emptyRule = component['getEmptyRule']();
    expect(emptyRule.cooldownSeconds).toBe(300);
    expect(emptyRule.clusterId).toBe('');
    expect(emptyRule.metricKey).toBe('');
    expect(emptyRule.comparator).toBe('');
    expect(emptyRule.warnEnabled).toBe(false);
    expect(emptyRule.critEnabled).toBe(false);
  });
});
