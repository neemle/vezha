import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter, Router } from '@angular/router';
import { HttpErrorResponse } from '@angular/common/http';
import { of, throwError } from 'rxjs';
import { NzMessageService } from 'ng-zorro-antd/message';
import { NzModalService } from 'ng-zorro-antd/modal';
import { TranslateModule } from '@ngx-translate/core';
import { ClusterListComponent } from './cluster-list.component';
import { ClusterService } from '../../core/api/cluster.service';
import { Cluster } from '../../core/models/cluster.model';

describe('ClusterListComponent', () => {
  let component: ClusterListComponent;
  let fixture: ComponentFixture<ClusterListComponent>;
  let clusterServiceSpy: any;
  let messageSpy: any;
  let modalSpy: any;
  let router: Router;

  const mockClusters: Cluster[] = [
    {
      id: 'cluster-1',
      ownerId: 'owner-1',
      name: 'Production',
      offlineThresholdSeconds: 120,
      createdAt: '2024-01-01T00:00:00Z',
      selectedCharts: null,
      enabledCollectors: null,
    },
  ];

  beforeEach(async () => {
    clusterServiceSpy = { getAll: vi.fn(), create: vi.fn() };
    messageSpy = { success: vi.fn(), error: vi.fn() };
    modalSpy = { confirm: vi.fn() };

    clusterServiceSpy.getAll.mockReturnValue(of(mockClusters));

    await TestBed.configureTestingModule({
      imports: [ClusterListComponent, TranslateModule.forRoot()],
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

    fixture = TestBed.createComponent(ClusterListComponent);
    component = fixture.componentInstance;
    router = TestBed.inject(Router);
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('should load clusters on init', () => {
    component.ngOnInit();
    expect(clusterServiceSpy.getAll).toHaveBeenCalled();
    expect(component.clusters()).toEqual(mockClusters);
  });

  it('should handle cluster loading error with HttpErrorResponse', () => {
    const httpError = new HttpErrorResponse({ status: 500, statusText: 'Error' });
    clusterServiceSpy.getAll.mockReturnValue(throwError(() => httpError));

    component.ngOnInit();

    expect(component.errorMessage()).toBe('Failed to load clusters: Error');
    expect(component.loading()).toBe(false);
  });

  it('should handle cluster loading error with generic error', () => {
    clusterServiceSpy.getAll.mockReturnValue(throwError(() => new Error('fail')));

    component.ngOnInit();

    expect(component.errorMessage()).toBe('Failed to load clusters.');
  });

  it('should navigate to cluster detail', () => {
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));
    component.navigateToDetail('cluster-1');
    expect(router.navigate).toHaveBeenCalledWith(['/clusters', 'cluster-1']);
  });

  it('should not create cluster when name is empty', () => {
    component.newClusterName = '';
    component.onCreate();
    expect(clusterServiceSpy.create).not.toHaveBeenCalled();
  });

  it('should create cluster and reload on success', () => {
    const newCluster: Cluster = { ...mockClusters[0], id: 'cluster-2', name: 'Staging' };
    clusterServiceSpy.create.mockReturnValue(of(newCluster));

    component.newClusterName = 'Staging';
    component.onCreate();

    expect(clusterServiceSpy.create).toHaveBeenCalledWith({ name: 'Staging' });
    expect(component.creating()).toBe(false);
    expect(component.showCreateForm()).toBe(false);
    expect(component.newClusterName).toBe('');
    expect(messageSpy.success).toHaveBeenCalledWith('Cluster created');
  });

  it('should handle cluster creation error', () => {
    const httpError = new HttpErrorResponse({
      error: { error: 'Duplicate name' },
      status: 409,
      statusText: 'Conflict',
    });
    clusterServiceSpy.create.mockReturnValue(throwError(() => httpError));

    component.newClusterName = 'Staging';
    component.onCreate();

    expect(component.creating()).toBe(false);
    expect(messageSpy.error).toHaveBeenCalledWith('Duplicate name');
  });

  // VEZHA-23 N-F4: ng-zorro renders a message string through [innerHTML]; the backend's error text
  // can echo a name another user controls, so the toast gets it escaped.
  // Planted failure: route the create-error toast through getApiErrorMessage alone (raw).
  it('shows a hostile backend error text escaped in the create toast', () => {
    const hostile = '<img src=x onerror=alert(1)> "Staging" & \'x\'';
    const escaped = '&lt;img src=x onerror=alert(1)&gt; &quot;Staging&quot; &amp; &#39;x&#39;';
    clusterServiceSpy.create.mockReturnValue(
      throwError(() => new HttpErrorResponse({ error: { error: hostile }, status: 409, statusText: 'Conflict' })),
    );
    component.newClusterName = 'Staging';
    component.onCreate();
    expect(messageSpy.error).toHaveBeenLastCalledWith(escaped);
    expect(messageSpy.error.mock.calls.flat().join('')).not.toMatch(/[<>"']/);
  });

  it('should toggle create form visibility', () => {
    expect(component.showCreateForm()).toBe(false);
    component.showCreateForm.set(true);
    expect(component.showCreateForm()).toBe(true);
  });

  // VEZHA-169: a string `nzContent` is rendered as HTML, and a cluster name is text a user typed
  describe('the delete confirmation shows the cluster name as text', () => {
    it('escapes markup in the name', () => {
      component.confirmDelete({ ...mockClusters[0], name: '<img src=x onerror=alert(1)>"&\'' });

      const html = modalSpy.confirm.mock.calls[0][0].nzContent as string;
      expect(html).not.toMatch(/<img/i);
      expect(html).toContain('&lt;img src=x onerror=alert(1)&gt;&quot;&amp;&#39;');
    });

    it('shows an ordinary name unchanged', () => {
      component.confirmDelete(mockClusters[0]);

      expect(modalSpy.confirm.mock.calls[0][0].nzContent).toBe(
        'Are you sure you want to delete "Production"? This cannot be undone.',
      );
    });
  });
});
