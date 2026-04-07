import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection, ComponentRef } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter, Router } from '@angular/router';
import { HttpErrorResponse } from '@angular/common/http';
import { of, throwError } from 'rxjs';
import { TranslateModule } from '@ngx-translate/core';
import { IncidentListComponent } from './incident-list.component';
import { IncidentService } from '../../core/api/incident.service';
import { Incident, IncidentListResponse } from '../../core/models/incident.model';

describe('IncidentListComponent', () => {
  let component: IncidentListComponent;
  let fixture: ComponentFixture<IncidentListComponent>;
  let componentRef: ComponentRef<IncidentListComponent>;
  let incidentServiceSpy: any;
  let router: Router;

  const mockIncidents: Incident[] = [
    {
      id: 'inc-1',
      clusterId: 'cluster-1',
      serverId: 'server-1',
      serverName: null,
      type: 'CPUHigh',
      severity: 'Critical',
      isGlobal: false,
      startedAt: '2024-01-01T00:00:00Z',
      endedAt: null,
      metadataJson: null,
      acknowledgedAt: null,
      acknowledgedBy: null,
      createdAt: '2024-01-01T00:00:00Z',
    },
    {
      id: 'inc-2',
      clusterId: 'cluster-1',
      serverId: null,
      serverName: null,
      type: 'MemoryHigh',
      severity: 'Warn',
      isGlobal: true,
      startedAt: '2024-01-01T00:00:00Z',
      endedAt: '2024-01-01T01:00:00Z',
      metadataJson: null,
      acknowledgedAt: null,
      acknowledgedBy: null,
      createdAt: '2024-01-01T00:00:00Z',
    },
  ];

  const mockListResponse: IncidentListResponse = {
    total: 2,
    page: 1,
    pageSize: 20,
    items: mockIncidents,
  };

  beforeEach(async () => {
    incidentServiceSpy = { getByCluster: vi.fn(), acknowledge: vi.fn() } as any;
    incidentServiceSpy.getByCluster.mockReturnValue(of(mockListResponse));

    await TestBed.configureTestingModule({
      imports: [IncidentListComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: IncidentService, useValue: incidentServiceSpy },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(IncidentListComponent);
    component = fixture.componentInstance;
    componentRef = fixture.componentRef;
    router = TestBed.inject(Router);

    componentRef.setInput('id', 'cluster-1');
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('should load incidents on init', () => {
    component.ngOnInit();
    expect(incidentServiceSpy.getByCluster).toHaveBeenCalledWith('cluster-1', 1, 20);
    expect(component.incidents()).toEqual(mockIncidents);
    expect(component.loading()).toBe(false);
  });

  it('should handle loading error with HttpErrorResponse', () => {
    const httpError = new HttpErrorResponse({ status: 500, statusText: 'Error' });
    incidentServiceSpy.getByCluster.mockReturnValue(throwError(() => httpError));

    component.ngOnInit();

    expect(component.errorMessage()).toBe('Failed to load incidents: Error');
    expect(component.loading()).toBe(false);
  });

  it('should handle loading error with generic error', () => {
    incidentServiceSpy.getByCluster.mockReturnValue(throwError(() => new Error('fail')));

    component.ngOnInit();

    expect(component.errorMessage()).toBe('Failed to load incidents.');
  });

  it('should handle empty incident list', () => {
    incidentServiceSpy.getByCluster.mockReturnValue(of({
      total: 0,
      page: 1,
      pageSize: 20,
      items: [],
    }));
    component.ngOnInit();
    expect(component.incidents()).toEqual([]);
  });

  it('should navigate to incident detail', () => {
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));
    component.navigateToDetail('inc-1');
    expect(router.navigate).toHaveBeenCalledWith(['/clusters', 'cluster-1', 'incidents', 'inc-1']);
  });
});
