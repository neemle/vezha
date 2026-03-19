import { TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { AuditService } from './audit.service';
import { AuditLogPage } from '../models/audit-log.model';

describe('AuditService', () => {
  let service: AuditService;
  let httpTesting: HttpTestingController;

  const mockPage: AuditLogPage = {
    total: 1,
    page: 1,
    pageSize: 50,
    items: [
      {
        id: 'log-1',
        clusterId: 'cluster-1',
        actorType: 'User',
        actorId: 'user-1',
        action: 'ServerAdmit',
        resourceType: 'Server',
        resourceId: 'server-1',
        metadataJson: null,
        ip: '10.0.0.1',
        createdAt: '2024-01-01T00:00:00Z',
      },
    ],
  };

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [
        provideZonelessChangeDetection(),
        provideHttpClient(),
        provideHttpClientTesting(),
      ],
    });

    service = TestBed.inject(AuditService);
    httpTesting = TestBed.inject(HttpTestingController);
  });

  afterEach(() => {
    httpTesting.verify();
  });

  it('should create an instance', () => {
    expect(service).toBeTruthy();
  });

  describe('getByCluster', () => {
    it('should GET /api/clusters/:clusterId/audit with default params', () => {
      service.getByCluster('cluster-1').subscribe((result) => {
        expect(result).toEqual(mockPage);
      });

      const req = httpTesting.expectOne(
        (r) => r.url === '/api/clusters/cluster-1/audit',
      );
      expect(req.request.method).toBe('GET');
      expect(req.request.params.get('page')).toBe('1');
      expect(req.request.params.get('pageSize')).toBe('50');
      expect(req.request.params.has('from')).toBe(false);
      expect(req.request.params.has('to')).toBe(false);
      req.flush(mockPage);
    });

    it('should pass custom page and pageSize', () => {
      service.getByCluster('cluster-1', 2, 25).subscribe();

      const req = httpTesting.expectOne(
        (r) => r.url === '/api/clusters/cluster-1/audit',
      );
      expect(req.request.params.get('page')).toBe('2');
      expect(req.request.params.get('pageSize')).toBe('25');
      req.flush(mockPage);
    });

    it('should include from parameter when provided', () => {
      service.getByCluster('cluster-1', 1, 50, '2024-01-01T00:00:00Z').subscribe();

      const req = httpTesting.expectOne(
        (r) => r.url === '/api/clusters/cluster-1/audit',
      );
      expect(req.request.params.get('from')).toBe('2024-01-01T00:00:00Z');
      expect(req.request.params.has('to')).toBe(false);
      req.flush(mockPage);
    });

    it('should include to parameter when provided', () => {
      service.getByCluster('cluster-1', 1, 50, undefined, '2024-12-31T23:59:59Z').subscribe();

      const req = httpTesting.expectOne(
        (r) => r.url === '/api/clusters/cluster-1/audit',
      );
      expect(req.request.params.has('from')).toBe(false);
      expect(req.request.params.get('to')).toBe('2024-12-31T23:59:59Z');
      req.flush(mockPage);
    });

    it('should include both from and to parameters when provided', () => {
      service.getByCluster('cluster-1', 1, 50, '2024-01-01T00:00:00Z', '2024-12-31T23:59:59Z').subscribe();

      const req = httpTesting.expectOne(
        (r) => r.url === '/api/clusters/cluster-1/audit',
      );
      expect(req.request.params.get('from')).toBe('2024-01-01T00:00:00Z');
      expect(req.request.params.get('to')).toBe('2024-12-31T23:59:59Z');
      req.flush(mockPage);
    });
  });
});
