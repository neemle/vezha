import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter, Router } from '@angular/router';
import { HttpErrorResponse } from '@angular/common/http';
import { of, throwError } from 'rxjs';
import { TranslateModule } from '@ngx-translate/core';
import { DashboardComponent } from './dashboard.component';
import { ClusterService } from '../../core/api/cluster.service';
import { IncidentService } from '../../core/api/incident.service';
import { Cluster } from '../../core/models/cluster.model';

describe('DashboardComponent', () => {
  let component: DashboardComponent;
  let fixture: ComponentFixture<DashboardComponent>;
  let clusterServiceSpy: any;
  let incidentServiceSpy: any;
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
    {
      id: 'cluster-2',
      ownerId: 'owner-1',
      name: 'Staging',
      offlineThresholdSeconds: 300,
      createdAt: '2024-02-01T00:00:00Z',
      selectedCharts: null,
      enabledCollectors: null,
    },
  ];

  beforeEach(async () => {
    clusterServiceSpy = { getAll: vi.fn(), getMyRole: vi.fn() };
    clusterServiceSpy.getAll.mockReturnValue(of(mockClusters));
    clusterServiceSpy.getMyRole.mockReturnValue(of({ role: 'Owner', isPlatformAdmin: false }));
    incidentServiceSpy = {
      getClusterStats: vi.fn().mockReturnValue(of({
        totalServers: 0,
        onlineServers: 0,
        unacknowledgedIncidents: 0,
        activeIncidents: 0,
      })),
    };

    await TestBed.configureTestingModule({
      imports: [DashboardComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: ClusterService, useValue: clusterServiceSpy },
        { provide: IncidentService, useValue: incidentServiceSpy },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(DashboardComponent);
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
    expect(component.loading()).toBe(false);
  });

  it('should have clusters after loading', () => {
    component.ngOnInit();
    expect(component.clusters().length).toBe(2);
  });

  it('should handle empty cluster list', () => {
    clusterServiceSpy.getAll.mockReturnValue(of([]));
    component.ngOnInit();
    expect(component.clusters()).toEqual([]);
    expect(component.loading()).toBe(false);
  });

  it('should set error message on HttpErrorResponse', () => {
    const httpError = new HttpErrorResponse({
      status: 500,
      statusText: 'Server Error',
    });
    clusterServiceSpy.getAll.mockReturnValue(throwError(() => httpError));

    component.ngOnInit();

    expect(component.errorMessage()).toBe('Failed to load clusters: Server Error');
    expect(component.loading()).toBe(false);
  });

  it('should set generic error for non-HTTP errors', () => {
    clusterServiceSpy.getAll.mockReturnValue(throwError(() => new Error('Unknown')));

    component.ngOnInit();

    expect(component.errorMessage()).toBe('Failed to load clusters.');
    expect(component.loading()).toBe(false);
  });

  it('should navigate to cluster detail', () => {
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));
    component.navigateToCluster('cluster-1');
    expect(router.navigate).toHaveBeenCalledWith(['/clusters', 'cluster-1']);
  });

  it('should navigate to servers and stop event propagation', () => {
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));
    const event = new Event('click');
    vi.spyOn(event, 'stopPropagation');

    component.navigateToServers('cluster-1', event);

    expect(event.stopPropagation).toHaveBeenCalled();
    expect(router.navigate).toHaveBeenCalledWith(['/clusters', 'cluster-1', 'servers']);
  });

  it('should navigate to incidents and stop event propagation', () => {
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));
    const event = new Event('click');
    vi.spyOn(event, 'stopPropagation');

    component.navigateToIncidents('cluster-1', event);

    expect(event.stopPropagation).toHaveBeenCalled();
    expect(router.navigate).toHaveBeenCalledWith(['/clusters', 'cluster-1', 'incidents']);
  });

  it('should navigate to audit and stop event propagation', () => {
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));
    const event = new Event('click');
    vi.spyOn(event, 'stopPropagation');

    component.navigateToAudit('cluster-1', event);

    expect(event.stopPropagation).toHaveBeenCalled();
    expect(router.navigate).toHaveBeenCalledWith(['/clusters', 'cluster-1', 'audit']);
  });

  // VEZHA-207: the Audit button of a cluster card is offered only to a caller the backend lets
  // read that cluster's audit (`get_audit_by_cluster`: Owner, Admin, platform admin, legacy
  // grant holder; 403 0x00070005 for a Viewer or Manager). The role is per cluster.
  describe('Audit button gating (VEZHA-207)', () => {
    type Answer = { role: string | null; isPlatformAdmin: boolean } | HttpErrorResponse;

    /** One my-role answer per cluster id; renders the dashboard. */
    function render(answers: Record<string, Answer>): void {
      clusterServiceSpy.getMyRole.mockImplementation((id: string) => {
        const answer = answers[id];
        return answer instanceof HttpErrorResponse ? throwError(() => answer) : of(answer);
      });
      component.ngOnInit();
      fixture.detectChanges();
    }

    const buttons = (): HTMLElement[] =>
      Array.from(fixture.nativeElement.querySelectorAll('[data-testid="dashboard-audit-button"]'));

    const role = (r: string | null, isPlatformAdmin = false): Answer => ({ role: r, isPlatformAdmin });

    it('shows the button to an Owner and an Admin, one per cluster', () => {
      render({ 'cluster-1': role('Owner'), 'cluster-2': role('Admin') });
      expect(clusterServiceSpy.getMyRole).toHaveBeenCalledWith('cluster-1');
      expect(clusterServiceSpy.getMyRole).toHaveBeenCalledWith('cluster-2');
      expect(buttons()).toHaveLength(2);
    });

    it('hides the button from a Manager and from a Viewer', () => {
      render({ 'cluster-1': role('Manager'), 'cluster-2': role('Viewer') });
      expect(component.canReadAudit('cluster-1')).toBe(false);
      expect(component.canReadAudit('cluster-2')).toBe(false);
      expect(buttons()).toHaveLength(0);
    });

    it('decides per cluster: Admin in one, Viewer in the other', () => {
      render({ 'cluster-1': role('Viewer'), 'cluster-2': role('Admin') });
      expect(component.canReadAudit('cluster-1')).toBe(false);
      expect(component.canReadAudit('cluster-2')).toBe(true);
      expect(buttons()).toHaveLength(1);
    });

    it('shows the button to a platform admin who is not a member', () => {
      render({ 'cluster-1': role(null, true), 'cluster-2': role(null, true) });
      expect(buttons()).toHaveLength(2);
    });

    it('shows the button to a legacy grant holder (my-role 403) and hides it on other failures', () => {
      render({
        'cluster-1': new HttpErrorResponse({ status: 403 }),
        'cluster-2': new HttpErrorResponse({ status: 500 }),
      });
      expect(component.canReadAudit('cluster-1')).toBe(true);
      expect(component.canReadAudit('cluster-2')).toBe(false);
      expect(buttons()).toHaveLength(1);
    });

    it('hides the button of a cluster whose role is not known', () => {
      expect(component.canReadAudit('cluster-unknown')).toBe(false);
    });
  });
});
