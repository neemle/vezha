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
    clusterServiceSpy = { getAll: vi.fn() };
    clusterServiceSpy.getAll.mockReturnValue(of(mockClusters));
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
});
