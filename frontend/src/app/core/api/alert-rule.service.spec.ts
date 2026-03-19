import { TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { AlertRuleService } from './alert-rule.service';
import { AlertRule, CreateAlertRuleDto, UpdateAlertRuleDto } from '../models/alert-rule.model';

describe('AlertRuleService', () => {
  let service: AlertRuleService;
  let httpTesting: HttpTestingController;

  const mockRule: AlertRule = {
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
  };

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [
        provideZonelessChangeDetection(),
        provideHttpClient(),
        provideHttpClientTesting(),
      ],
    });

    service = TestBed.inject(AlertRuleService);
    httpTesting = TestBed.inject(HttpTestingController);
  });

  afterEach(() => {
    httpTesting.verify();
  });

  it('should create an instance', () => {
    expect(service).toBeTruthy();
  });

  describe('getMyRules', () => {
    it('should GET /api/alert-rules', () => {
      service.getMyRules().subscribe((rules) => {
        expect(rules).toEqual([mockRule]);
      });

      const req = httpTesting.expectOne('/api/alert-rules');
      expect(req.request.method).toBe('GET');
      req.flush([mockRule]);
    });

    it('should return empty array when no rules', () => {
      service.getMyRules().subscribe((rules) => {
        expect(rules).toEqual([]);
      });

      const req = httpTesting.expectOne('/api/alert-rules');
      req.flush([]);
    });
  });

  describe('getByCluster', () => {
    it('should GET /api/clusters/:clusterId/alert-rules', () => {
      service.getByCluster('cluster-1').subscribe((rules) => {
        expect(rules).toEqual([mockRule]);
      });

      const req = httpTesting.expectOne('/api/clusters/cluster-1/alert-rules');
      expect(req.request.method).toBe('GET');
      req.flush([mockRule]);
    });
  });

  describe('create', () => {
    it('should POST to /api/clusters/:clusterId/alert-rules', () => {
      const dto: CreateAlertRuleDto = {
        clusterId: 'cluster-1',
        metricKey: 'cpu.total_pct',
        comparator: 'Above',
        warnEnabled: true,
        warnThreshold: 80,
        critEnabled: true,
        critThreshold: 95,
      };

      service.create('cluster-1', dto).subscribe((rule) => {
        expect(rule).toEqual(mockRule);
      });

      const req = httpTesting.expectOne('/api/clusters/cluster-1/alert-rules');
      expect(req.request.method).toBe('POST');
      expect(req.request.body).toEqual(dto);
      req.flush(mockRule);
    });
  });

  describe('update', () => {
    it('should PUT to /api/clusters/:clusterId/alert-rules/:id', () => {
      const dto: UpdateAlertRuleDto = { warnThreshold: 85 };

      service.update('cluster-1', 'rule-1', dto).subscribe((rule) => {
        expect(rule).toEqual(mockRule);
      });

      const req = httpTesting.expectOne('/api/clusters/cluster-1/alert-rules/rule-1');
      expect(req.request.method).toBe('PUT');
      expect(req.request.body).toEqual(dto);
      req.flush(mockRule);
    });
  });

  describe('delete', () => {
    it('should DELETE /api/clusters/:clusterId/alert-rules/:id', () => {
      service.delete('cluster-1', 'rule-1').subscribe();

      const req = httpTesting.expectOne('/api/clusters/cluster-1/alert-rules/rule-1');
      expect(req.request.method).toBe('DELETE');
      req.flush(null);
    });
  });
});
