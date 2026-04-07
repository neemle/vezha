import { TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { IncidentService } from './incident.service';
import { Incident, IncidentEvent } from '../models/incident.model';

describe('IncidentService', () => {
  let service: IncidentService;
  let httpTesting: HttpTestingController;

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

  const mockEvent: IncidentEvent = {
    id: 'evt-1',
    eventType: 'Triggered',
    message: 'CPU exceeded 95%',
    createdAt: '2024-01-01T00:00:00Z',
  };

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [
        provideZonelessChangeDetection(),
        provideHttpClient(),
        provideHttpClientTesting(),
      ],
    });

    service = TestBed.inject(IncidentService);
    httpTesting = TestBed.inject(HttpTestingController);
  });

  afterEach(() => {
    httpTesting.verify();
  });

  it('should create an instance', () => {
    expect(service).toBeTruthy();
  });

  describe('getByCluster', () => {
    it('should GET /api/clusters/:clusterId/incidents', () => {
      service.getByCluster('cluster-1').subscribe((incidents) => {
        expect(incidents).toEqual([mockIncident]);
      });

      const req = httpTesting.expectOne('/api/clusters/cluster-1/incidents');
      expect(req.request.method).toBe('GET');
      req.flush([mockIncident]);
    });

    it('should return empty array when no incidents', () => {
      service.getByCluster('cluster-1').subscribe((incidents) => {
        expect(incidents).toEqual([]);
      });

      const req = httpTesting.expectOne('/api/clusters/cluster-1/incidents');
      req.flush([]);
    });
  });

  describe('getById', () => {
    it('should GET /api/clusters/:clusterId/incidents/:id', () => {
      service.getById('cluster-1', 'inc-1').subscribe((incident) => {
        expect(incident).toEqual(mockIncident);
      });

      const req = httpTesting.expectOne('/api/clusters/cluster-1/incidents/inc-1');
      expect(req.request.method).toBe('GET');
      req.flush(mockIncident);
    });
  });

  describe('getEvents', () => {
    it('should GET /api/clusters/:clusterId/incidents/:id/events', () => {
      service.getEvents('cluster-1', 'inc-1').subscribe((events) => {
        expect(events).toEqual([mockEvent]);
      });

      const req = httpTesting.expectOne('/api/clusters/cluster-1/incidents/inc-1/events');
      expect(req.request.method).toBe('GET');
      req.flush([mockEvent]);
    });

    it('should return empty array when no events', () => {
      service.getEvents('cluster-1', 'inc-1').subscribe((events) => {
        expect(events).toEqual([]);
      });

      const req = httpTesting.expectOne('/api/clusters/cluster-1/incidents/inc-1/events');
      req.flush([]);
    });
  });
});
