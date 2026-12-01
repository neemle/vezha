import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection, signal } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { HttpErrorResponse } from '@angular/common/http';
import { of, throwError } from 'rxjs';
import { NzMessageService } from 'ng-zorro-antd/message';
import { TranslateModule } from '@ngx-translate/core';
import { PrometheusConfigComponent } from './prometheus-config.component';
import { PrometheusService } from '../../core/api/prometheus.service';
import { ClusterService } from '../../core/api/cluster.service';
import { ServerService } from '../../core/api/server.service';
import { AuthService } from '../../core/auth/auth.service';

describe('PrometheusConfigComponent', () => {
  let component: PrometheusConfigComponent;
  let fixture: ComponentFixture<PrometheusConfigComponent>;
  let prometheusServiceSpy: any;
  let clusterServiceSpy: any;
  let serverServiceSpy: any;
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
    prometheusServiceSpy = {
      getMetrics: vi.fn().mockReturnValue(of(mockMetrics)),
      getServerMetrics: vi.fn().mockReturnValue(of(mockMetrics)),
    };
    clusterServiceSpy = {
      getAll: vi.fn().mockReturnValue(of([
        { id: 'c1', ownerId: 'u1', name: 'Cluster1', offlineThresholdSeconds: 60, createdAt: '', selectedCharts: null, enabledCollectors: null },
      ])),
    };
    serverServiceSpy = {
      getByCluster: vi.fn().mockReturnValue(of([
        { id: 's1', clusterId: 'c1', name: 'web-01', hostname: 'web-01.test', os: 'Linux', pinnedIp: null, platformPaused: false, ingestMode: 'Active', createdAt: '', effectiveLicenseLevel: '360', alias: null, agentVersion: '0.2.0', latestAgentVersion: '0.2.0', arch: 'x86_64', lastIp: null },
      ])),
    };
    messageSpy = { success: vi.fn(), error: vi.fn() };
    authServiceStub = {
      currentUser: signal(mockUser),
      isAuthenticated: signal(true),
      isPlatformAdmin: signal(false),
    };

    await TestBed.configureTestingModule({
      imports: [PrometheusConfigComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: PrometheusService, useValue: prometheusServiceSpy },
        { provide: ClusterService, useValue: clusterServiceSpy },
        { provide: ServerService, useValue: serverServiceSpy },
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
    expect(component.scrapeUrl()).toContain('/api/prometheus/user/user-1?minutes=5');
  });

  it('should auto-fetch metrics on init', () => {
    component.ngOnInit();
    expect(clusterServiceSpy.getAll).toHaveBeenCalled();
    // After clusters load, server is selected and metrics fetched via getServerMetrics
    expect(prometheusServiceSpy.getServerMetrics).toHaveBeenCalledWith('s1', 5);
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
    prometheusServiceSpy.getServerMetrics.mockReturnValue(
      throwError(() => httpError),
    );

    // Select a server so testScrape calls getServerMetrics
    component.selectedServerId.set('s1');
    component.testScrape();

    expect(component.metricsError()).toBe(
      'Failed to fetch metrics: 403 Forbidden',
    );
    expect(component.metricsLoading()).toBe(false);
  });

  it('should handle fetch error with generic error', () => {
    prometheusServiceSpy.getServerMetrics.mockReturnValue(
      throwError(() => new Error('fail')),
    );

    component.selectedServerId.set('s1');
    component.testScrape();

    expect(component.metricsError()).toBe('Failed to fetch metrics.');
  });

  it('should show Select a server error when no user and no server', () => {
    authServiceStub.currentUser.set(null);

    component.testScrape();

    expect(component.metricsError()).toBe('Select a server');
    expect(prometheusServiceSpy.getMetrics).not.toHaveBeenCalled();
  });

  it('should clear previous state before loading', () => {
    component.metricsText.set('old');
    component.metricsError.set('old error');

    component.ngOnInit();

    expect(component.metricsError()).toBe('');
  });

  it('should copy URL to clipboard', async () => {
    const writeTextSpy = vi
      .fn()
      .mockReturnValue(Promise.resolve(undefined));
    // defineProperty, not assignment: the runner shares one jsdom across the spec files of a
    // worker, so navigator.clipboard may already exist as a read-only property (assigning to it
    // threw "Cannot assign to read only property 'clipboard'"). It is put back afterwards.
    const original = Object.getOwnPropertyDescriptor(navigator, 'clipboard');
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: writeTextSpy },
      configurable: true,
    });
    try {
      component.copyUrl();

      expect(writeTextSpy).toHaveBeenCalledWith(component.scrapeUrl());
      expect(messageSpy.success).toHaveBeenCalledWith('URL copied to clipboard');
    } finally {
      if (original) Object.defineProperty(navigator, 'clipboard', original);
      else Reflect.deleteProperty(navigator, 'clipboard');
    }
  });

  it('should start with metricsLoading false', () => {
    expect(component.metricsLoading()).toBe(false);
  });

  it('should start with empty metricsError', () => {
    expect(component.metricsError()).toBe('');
  });

  it('should parse metrics with no labels', () => {
    prometheusServiceSpy.getServerMetrics.mockReturnValue(
      of('vezha_user_servers_total 5\n'),
    );

    component.selectedServerId.set('s1');
    component.testScrape();

    const rows = component.metrics();
    expect(rows.length).toBe(1);
    expect(rows[0].name).toBe('vezha_user_servers_total');
    expect(rows[0].labels).toBe('');
    expect(rows[0].value).toBe('5');
  });
});
