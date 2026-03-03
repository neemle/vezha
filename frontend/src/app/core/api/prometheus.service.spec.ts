import { TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { PrometheusService } from './prometheus.service';

describe('PrometheusService', () => {
  let service: PrometheusService;
  let httpTesting: HttpTestingController;

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [
        provideZonelessChangeDetection(),
        provideHttpClient(),
        provideHttpClientTesting(),
      ],
    });

    service = TestBed.inject(PrometheusService);
    httpTesting = TestBed.inject(HttpTestingController);
  });

  afterEach(() => {
    httpTesting.verify();
  });

  it('should create an instance', () => {
    expect(service).toBeTruthy();
  });

  describe('getMetrics', () => {
    it('should GET /api/prometheus/user/:userId as text', () => {
      const metricsText = '# HELP cpu_usage_total CPU usage\ncpu_usage_total{server="web-01"} 45.2';

      service.getMetrics('user-1').subscribe((text) => {
        expect(text).toBe(metricsText);
      });

      const req = httpTesting.expectOne('/api/prometheus/user/user-1?minutes=5');
      expect(req.request.method).toBe('GET');
      expect(req.request.responseType).toBe('text');
      req.flush(metricsText);
    });

    it('should handle empty metrics response', () => {
      service.getMetrics('user-1').subscribe((text) => {
        expect(text).toBe('');
      });

      const req = httpTesting.expectOne('/api/prometheus/user/user-1?minutes=5');
      req.flush('');
    });

    it('should propagate errors', () => {
      let errorCaught = false;

      service.getMetrics('user-1').subscribe({
        error: () => {
          errorCaught = true;
        },
      });

      const req = httpTesting.expectOne('/api/prometheus/user/user-1?minutes=5');
      req.flush('', { status: 404, statusText: 'Not Found' });

      expect(errorCaught).toBe(true);
    });
  });
});
