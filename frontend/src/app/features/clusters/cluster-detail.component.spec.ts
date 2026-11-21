import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection, ComponentRef } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter, Router } from '@angular/router';
import { HttpErrorResponse } from '@angular/common/http';
import { of, throwError } from 'rxjs';
import { NzMessageService } from 'ng-zorro-antd/message';
import { NzModalService } from 'ng-zorro-antd/modal';
import { ClusterDetailComponent } from './cluster-detail.component';
import { ClusterService } from '../../core/api/cluster.service';
import { Cluster } from '../../core/models/cluster.model';

describe('ClusterDetailComponent', () => {
  let component: ClusterDetailComponent;
  let fixture: ComponentFixture<ClusterDetailComponent>;
  let componentRef: ComponentRef<ClusterDetailComponent>;
  let clusterServiceSpy: any;
  let messageSpy: any;
  let modalSpy: any;
  let router: Router;

  const mockCluster: Cluster = {
    id: 'cluster-1',
    ownerId: 'owner-1',
    name: 'Production',
    offlineThresholdSeconds: 120,
    createdAt: '2024-01-01T00:00:00Z',
    selectedCharts: null,
    enabledCollectors: null,
  };

  beforeEach(async () => {
    clusterServiceSpy = {
      getById: vi.fn(),
      update: vi.fn(),
      getMembers: vi.fn(),
      getInvitations: vi.fn(),
    };
    messageSpy = { success: vi.fn(), error: vi.fn() };
    modalSpy = { confirm: vi.fn() };
    clusterServiceSpy.getById.mockReturnValue(of(mockCluster));
    clusterServiceSpy.getMembers.mockReturnValue(of([]));
    clusterServiceSpy.getInvitations.mockReturnValue(of([]));

    await TestBed.configureTestingModule({
      imports: [ClusterDetailComponent],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: ClusterService, useValue: clusterServiceSpy },
        { provide: NzMessageService, useValue: messageSpy },
        { provide: NzModalService, useValue: modalSpy },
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
    expect(router.navigate).toHaveBeenCalledWith(['/clusters', 'cluster-1', 'servers']);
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
    expect(router.navigate).toHaveBeenCalledWith(['/clusters', 'cluster-1', 'incidents']);
  });

  it('should navigate to audit', () => {
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));
    component.cluster.set(mockCluster);
    component.navigateToAudit();
    expect(router.navigate).toHaveBeenCalledWith(['/clusters', 'cluster-1', 'audit']);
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
    expect(messageSpy.success).toHaveBeenCalledWith('Cluster updated');
  });

  it('should handle update error', () => {
    const httpError = new HttpErrorResponse({ status: 400, statusText: 'Bad Request' });
    clusterServiceSpy.update.mockReturnValue(throwError(() => httpError));

    component.editName = 'Updated';
    component.onUpdate();

    expect(component.saving()).toBe(false);
    expect(messageSpy.error).toHaveBeenCalledWith('Failed to update: Bad Request');
  });

  // VEZHA-169: a string `nzContent` is rendered as HTML, and a cluster name is text a user typed
  describe('the delete confirmation shows the cluster name as text', () => {
    it('escapes markup in the name', () => {
      componentRef.setInput('id', 'cluster-1');
      component.cluster.set({ ...mockCluster, name: '<img src=x onerror=alert(1)>"&\'' });

      component.confirmDeleteCluster();

      const html = modalSpy.confirm.mock.calls[0][0].nzContent as string;
      expect(html).not.toMatch(/<img/i);
      expect(html).toContain('&lt;img src=x onerror=alert(1)&gt;&quot;&amp;&#39;');
    });

    it('shows an ordinary name unchanged', () => {
      component.cluster.set(mockCluster);

      component.confirmDeleteCluster();

      expect(modalSpy.confirm.mock.calls[0][0].nzContent).toBe(
        'Are you sure you want to delete "Production"? This action cannot be undone.',
      );
    });
  });
});
