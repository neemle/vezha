import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection, signal } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { HttpErrorResponse } from '@angular/common/http';
import { of, throwError } from 'rxjs';
import { NzMessageService } from 'ng-zorro-antd/message';
import { PrometheusConfigComponent } from './prometheus-config.component';
import { PrometheusService } from '../../core/api/prometheus.service';
import { AuthService } from '../../core/auth/auth.service';

describe('PrometheusConfigComponent', () => {
  let component: PrometheusConfigComponent;
  let fixture: ComponentFixture<PrometheusConfigComponent>;
  let prometheusServiceSpy: any;
  let messageSpy: any;
  let authServiceStub: any;

  const mockUser = {
    id: 'user-1',
    email: 'acme@example.com',
    name: 'Acme Corp',
    isPlatformAdmin: false,
  };

  const mockMetrics = [
    '# HELP vezha_server_info Server metadata',
    '# TYPE vezha_server_info gauge',
    'vezha_server_info{server_id="s1",name="web-01"} 1',
    '',
    '# HELP vezha_host_cpu_pct Host metric cpu.pct',
    '# TYPE vezha_host_cpu_pct gauge',
    'vezha_host_cpu_pct{server_id="s1",server_name="web-01"} 45.2',
  ].join('\n');

  beforeEach(async () => {
    prometheusServiceSpy = { getMetrics: vi.fn() };
    messageSpy = { success: vi.fn(), error: vi.fn() };
    authServiceStub = {
      currentUser: signal(mockUser),
      isAuthenticated: signal(true),
      isPlatformAdmin: signal(false),
    };

    prometheusServiceSpy.getMetrics.mockReturnValue(of(mockMetrics));

    await TestBed.configureTestingModule({
      imports: [PrometheusConfigComponent],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: PrometheusService, useValue: prometheusServiceSpy },
        { provide: AuthService, useValue: authServiceStub },
        { provide: NzMessageService, useValue: messageSpy },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(PrometheusConfigComponent);
    component = fixture.componentInstance;
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('should compute scrape URL from current user', () => {
    expect(component.scrapeUrl()).toBe('/api/prometheus/user/user-1?minutes=5');
  });

  it('should auto-fetch metrics on init', () => {
    component.ngOnInit();
    expect(prometheusServiceSpy.getMetrics).toHaveBeenCalledWith('user-1');
  });

  it('should parse metrics into table rows', () => {
    component.ngOnInit();
    const rows = component.metrics();
    expect(rows.length).toBe(2);
    expect(rows[0].name).toBe('vezha_server_info');
    expect(rows[0].labels).toBe('server_id="s1",name="web-01"');
    expect(rows[0].value).toBe('1');
    expect(rows[0].type).toBe('gauge');
    expect(rows[0].help).toBe('Server metadata');
    expect(rows[1].name).toBe('vezha_host_cpu_pct');
    expect(rows[1].value).toBe('45.2');
  });

  it('should handle fetch error with HttpErrorResponse', () => {
    const httpError = new HttpErrorResponse({
      status: 403,
      statusText: 'Forbidden',
    });
    prometheusServiceSpy.getMetrics.mockReturnValue(
      throwError(() => httpError),
    );

    component.testScrape();

    expect(component.metricsError()).toBe(
      'Failed to fetch metrics: 403 Forbidden',
    );
    expect(component.metricsLoading()).toBe(false);
  });

  it('should handle fetch error with generic error', () => {
    prometheusServiceSpy.getMetrics.mockReturnValue(
      throwError(() => new Error('fail')),
    );

    component.testScrape();

    expect(component.metricsError()).toBe('Failed to fetch metrics.');
  });

  it('should show not authenticated error when no user', () => {
    authServiceStub.currentUser.set(null);

    component.testScrape();

    expect(component.metricsError()).toBe('Not authenticated');
    expect(prometheusServiceSpy.getMetrics).not.toHaveBeenCalled();
  });

  it('should clear previous state before loading', () => {
    component.metricsText.set('old');
    component.metricsError.set('old error');

    component.testScrape();

    expect(component.metricsError()).toBe('');
  });

  it('should copy URL to clipboard', async () => {
    const writeTextSpy = vi
      .fn()
      .mockReturnValue(Promise.resolve(undefined));
    Object.assign(navigator, {
      clipboard: { writeText: writeTextSpy },
    });

    component.copyUrl();

    expect(writeTextSpy).toHaveBeenCalled();
    expect(messageSpy.success).toHaveBeenCalledWith('URL copied to clipboard');
  });

  it('should start with metricsLoading false', () => {
    expect(component.metricsLoading()).toBe(false);
  });

  it('should start with empty metricsError', () => {
    expect(component.metricsError()).toBe('');
  });

  it('should parse metrics with no labels', () => {
    prometheusServiceSpy.getMetrics.mockReturnValue(
      of('vezha_user_servers_total 5\n'),
    );

    component.testScrape();

    const rows = component.metrics();
    expect(rows.length).toBe(1);
    expect(rows[0].name).toBe('vezha_user_servers_total');
    expect(rows[0].labels).toBe('');
    expect(rows[0].value).toBe('5');
  });
});
