import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection, ComponentRef } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter, Router } from '@angular/router';
import { HttpErrorResponse } from '@angular/common/http';
import { of, throwError } from 'rxjs';
import { MatSnackBar } from '@angular/material/snack-bar';
import { ClusterDetailComponent } from './cluster-detail.component';
import { ClusterService } from '../../core/api/cluster.service';
import { Cluster } from '../../core/models/cluster.model';

describe('ClusterDetailComponent', () => {
  let component: ClusterDetailComponent;
  let fixture: ComponentFixture<ClusterDetailComponent>;
  let componentRef: ComponentRef<ClusterDetailComponent>;
  let clusterServiceSpy: any;
  let snackBarSpy: any;
  let router: Router;

  const mockCluster: Cluster = {
    id: 'cluster-1',
    ownerId: 'owner-1',
    name: 'Production',
    offlineThresholdSeconds: 120,
    createdAt: '2024-01-01T00:00:00Z',
    selectedCharts: null,
  };

  beforeEach(async () => {
    clusterServiceSpy = { getById: vi.fn(), update: vi.fn() };
    snackBarSpy = { open: vi.fn() };
    clusterServiceSpy.getById.mockReturnValue(of(mockCluster));

    await TestBed.configureTestingModule({
      imports: [ClusterDetailComponent],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: ClusterService, useValue: clusterServiceSpy },
        { provide: MatSnackBar, useValue: snackBarSpy },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(ClusterDetailComponent);
    component = fixture.componentInstance;
    componentRef = fixture.componentRef;
    router = TestBed.inject(Router);

    componentRef.setInput('id', 'cluster-1');
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('should load cluster on init', () => {
    component.ngOnInit();
    expect(clusterServiceSpy.getById).toHaveBeenCalledWith('cluster-1');
    expect(component.cluster()).toEqual(mockCluster);
    expect(component.loading()).toBe(false);
    expect(component.editName).toBe('Production');
    expect(component.editOfflineThreshold).toBe(120);
  });

  it('should set error message on loading failure with HttpErrorResponse', () => {
    const httpError = new HttpErrorResponse({ status: 404, statusText: 'Not Found' });
    clusterServiceSpy.getById.mockReturnValue(throwError(() => httpError));

    component.ngOnInit();

    expect(component.errorMessage()).toBe('Failed to load cluster: Not Found');
    expect(component.loading()).toBe(false);
  });

  it('should set generic error on loading failure with non-HTTP error', () => {
    clusterServiceSpy.getById.mockReturnValue(throwError(() => new Error('fail')));

    component.ngOnInit();

    expect(component.errorMessage()).toBe('Failed to load cluster.');
  });

  it('should navigate to servers', () => {
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));
    component.cluster.set(mockCluster);

    component.navigateToServers();

    expect(router.navigate).toHaveBeenCalledWith(['/servers/cluster', 'cluster-1']);
  });

  it('should not navigate to servers when cluster is null', () => {
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));
    component.cluster.set(null);

    component.navigateToServers();

    expect(router.navigate).not.toHaveBeenCalled();
  });

  it('should navigate to incidents', () => {
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));
    component.cluster.set(mockCluster);

    component.navigateToIncidents();

    expect(router.navigate).toHaveBeenCalledWith(['/incidents/cluster', 'cluster-1']);
  });

  it('should not navigate to incidents when cluster is null', () => {
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));
    component.cluster.set(null);

    component.navigateToIncidents();

    expect(router.navigate).not.toHaveBeenCalled();
  });

  it('should navigate to audit', () => {
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));
    component.cluster.set(mockCluster);

    component.navigateToAudit();

    expect(router.navigate).toHaveBeenCalledWith(['/audit/cluster', 'cluster-1']);
  });

  it('should not navigate to audit when cluster is null', () => {
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));
    component.cluster.set(null);

    component.navigateToAudit();

    expect(router.navigate).not.toHaveBeenCalled();
  });

  it('should update cluster with name only', () => {
    const updated = { ...mockCluster, name: 'Updated' };
    clusterServiceSpy.update.mockReturnValue(of(updated));

    component.editName = 'Updated';
    component.editOfflineThreshold = null;
    component.onUpdate();

    expect(clusterServiceSpy.update).toHaveBeenCalledWith('cluster-1', { name: 'Updated' });
    expect(component.cluster()).toEqual(updated);
    expect(component.saving()).toBe(false);
    expect(snackBarSpy.open).toHaveBeenCalledWith('Cluster updated', 'Close', { duration: 3000 });
  });

  it('should update cluster with threshold only', () => {
    clusterServiceSpy.update.mockReturnValue(of(mockCluster));

    component.editName = '';
    component.editOfflineThreshold = 300;
    component.onUpdate();

    expect(clusterServiceSpy.update).toHaveBeenCalledWith('cluster-1', { offlineThresholdSeconds: 300 });
  });

  it('should update cluster with both fields', () => {
    clusterServiceSpy.update.mockReturnValue(of(mockCluster));

    component.editName = 'Updated';
    component.editOfflineThreshold = 300;
    component.onUpdate();

    expect(clusterServiceSpy.update).toHaveBeenCalledWith('cluster-1', {
      name: 'Updated',
      offlineThresholdSeconds: 300,
    });
  });

  it('should handle update error', () => {
    const httpError = new HttpErrorResponse({ status: 400, statusText: 'Bad Request' });
    clusterServiceSpy.update.mockReturnValue(throwError(() => httpError));

    component.editName = 'Updated';
    component.onUpdate();

    expect(component.saving()).toBe(false);
    expect(snackBarSpy.open).toHaveBeenCalledWith('Failed to update: Bad Request', 'Close', { duration: 5000 });
  });
});
