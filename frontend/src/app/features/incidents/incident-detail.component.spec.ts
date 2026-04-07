import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection, ComponentRef } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { HttpErrorResponse } from '@angular/common/http';
import { of, throwError } from 'rxjs';
import { TranslateModule } from '@ngx-translate/core';
import { IncidentDetailComponent } from './incident-detail.component';
import { IncidentService } from '../../core/api/incident.service';
import { ClusterService } from '../../core/api/cluster.service';
import { Incident, IncidentEvent } from '../../core/models/incident.model';

describe('IncidentDetailComponent', () => {
  let component: IncidentDetailComponent;
  let fixture: ComponentFixture<IncidentDetailComponent>;
  let componentRef: ComponentRef<IncidentDetailComponent>;
  let incidentServiceSpy: any;
  let clusterServiceSpy: any;

  const mockIncident: Incident = {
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
  };

  const mockEvents: IncidentEvent[] = [
    {
      id: 'evt-1',
      eventType: 'Triggered',
      message: 'CPU exceeded 95%',
      createdAt: '2024-01-01T00:00:00Z',
    },
    {
      id: 'evt-2',
      eventType: 'Escalated',
      message: 'Notification sent',
      createdAt: '2024-01-01T00:05:00Z',
    },
  ];

  beforeEach(async () => {
    incidentServiceSpy = { getById: vi.fn(), getEvents: vi.fn(), getMetricSnapshots: vi.fn(), acknowledge: vi.fn() } as any;
    incidentServiceSpy.getMetricSnapshots.mockReturnValue(of([]));
    incidentServiceSpy.getById.mockReturnValue(of(mockIncident));
    incidentServiceSpy.getEvents.mockReturnValue(of(mockEvents));
    clusterServiceSpy = {
      getById: vi.fn().mockReturnValue(of({ id: 'cluster-1', name: 'Test Cluster', ownerId: 'u1', offlineThresholdSeconds: 60, createdAt: '', selectedCharts: null, enabledCollectors: null })),
    };

    await TestBed.configureTestingModule({
      imports: [IncidentDetailComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: IncidentService, useValue: incidentServiceSpy },
        { provide: ClusterService, useValue: clusterServiceSpy },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(IncidentDetailComponent);
    component = fixture.componentInstance;
    componentRef = fixture.componentRef;

    componentRef.setInput('clusterId', 'cluster-1');
    componentRef.setInput('id', 'inc-1');
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('should load incident and events on init', () => {
    component.ngOnInit();
    expect(incidentServiceSpy.getById).toHaveBeenCalledWith('cluster-1', 'inc-1');
    expect(incidentServiceSpy.getEvents).toHaveBeenCalledWith('cluster-1', 'inc-1');
    expect(component.incident()).toEqual(mockIncident);
    expect(component.events()).toEqual(mockEvents);
    expect(component.loading()).toBe(false);
    expect(component.eventsLoading()).toBe(false);
  });

  it('should handle incident loading error with HttpErrorResponse', () => {
    const httpError = new HttpErrorResponse({ status: 404, statusText: 'Not Found' });
    incidentServiceSpy.getById.mockReturnValue(throwError(() => httpError));

    component.ngOnInit();

    expect(component.errorMessage()).toBe('Failed to load incident: Not Found');
    expect(component.loading()).toBe(false);
  });

  it('should handle incident loading error with generic error', () => {
    incidentServiceSpy.getById.mockReturnValue(throwError(() => new Error('fail')));

    component.ngOnInit();

    expect(component.errorMessage()).toBe('Failed to load incident.');
  });

  it('should handle events loading error gracefully', () => {
    incidentServiceSpy.getEvents.mockReturnValue(throwError(() => new Error('fail')));

    component.ngOnInit();

    expect(component.eventsLoading()).toBe(false);
    expect(component.events()).toEqual([]);
  });

  it('should handle empty events list', () => {
    incidentServiceSpy.getEvents.mockReturnValue(of([]));

    component.ngOnInit();

    expect(component.events()).toEqual([]);
  });

  it('should handle incident with endedAt', () => {
    const resolved = { ...mockIncident, endedAt: '2024-01-01T01:00:00Z' };
    incidentServiceSpy.getById.mockReturnValue(of(resolved));

    component.ngOnInit();

    expect(component.incident()?.endedAt).toBe('2024-01-01T01:00:00Z');
  });

  it('should start with null incident', () => {
    expect(component.incident()).toBeNull();
  });

  it('should start with empty events', () => {
    expect(component.events()).toEqual([]);
  });
});
