import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection, ComponentRef } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { HttpErrorResponse } from '@angular/common/http';
import { of, throwError } from 'rxjs';
import { TranslateModule } from '@ngx-translate/core';
import { LiveViewComponent } from './live-view.component';
import { ServerService } from '../../core/api/server.service';
import { ClusterService } from '../../core/api/cluster.service';
import { Server } from '../../core/models/server.model';
import { Cluster } from '../../core/models/cluster.model';

describe('LiveViewComponent', () => {
  let component: LiveViewComponent;
  let fixture: ComponentFixture<LiveViewComponent>;
  let componentRef: ComponentRef<LiveViewComponent>;
  let serverServiceSpy: any;
  let clusterServiceSpy: any;

  const mockServer: Server = {
    id: 'server-1',
    clusterId: 'cluster-1',
    name: 'web-01',
    hostname: 'web-01.example.com',
    os: 'Linux',
    pinnedIp: '10.0.0.1',
    platformPaused: false,
    ingestMode: 'Active',
    createdAt: '2024-01-01T00:00:00Z',
    effectiveLicenseLevel: '720',
    alias: null,
    agentVersion: '0.2.0',
    latestAgentVersion: '0.2.0',
    arch: 'x86_64',
    lastIp: '10.0.0.1',
  };

  const mockCluster: Cluster = {
    id: 'cluster-1',
    ownerId: 'owner-1',
    name: 'Production',
    offlineThresholdSeconds: 60,
    createdAt: '2024-01-01T00:00:00Z',
    selectedCharts: null,
    enabledCollectors: null,
  };

  const inactiveServer: Server = {
    ...mockServer,
    ingestMode: 'Ignore',
  };

  beforeEach(async () => {
    serverServiceSpy = { getById: vi.fn() };
    clusterServiceSpy = { getById: vi.fn() };
    serverServiceSpy.getById.mockReturnValue(of(mockServer));
    clusterServiceSpy.getById.mockReturnValue(of(mockCluster));

    await TestBed.configureTestingModule({
      imports: [LiveViewComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: ServerService, useValue: serverServiceSpy },
        { provide: ClusterService, useValue: clusterServiceSpy },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(LiveViewComponent);
    component = fixture.componentInstance;
    componentRef = fixture.componentRef;

    componentRef.setInput('clusterId', 'cluster-1');
    componentRef.setInput('serverId', 'server-1');
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('should load server on init', () => {
    component.ngOnInit();
    expect(serverServiceSpy.getById).toHaveBeenCalledWith('cluster-1', 'server-1');
    expect(component.server()).toEqual(mockServer);
    expect(component.loading()).toBe(false);
  });

  it('should fetch cluster after server loads', () => {
    component.ngOnInit();
    expect(clusterServiceSpy.getById).toHaveBeenCalledWith('cluster-1');
  });

  it('should set maxPoints to 10 * offlineThresholdSeconds', () => {
    component.ngOnInit();
    expect(component.maxPoints()).toBe(600);
  });

  it('should resolve active chart groups from cluster', () => {
    component.ngOnInit();
    const groupIds = component.activeGroups().map(g => g.id);
    // null selectedCharts -> defaults: cpu, mem, net, disk_throughput
    expect(groupIds).toEqual(['cpu', 'mem', 'net', 'disk_throughput']);
  });

  it('should resolve custom chart groups when cluster has selectedCharts', () => {
    const customCluster: Cluster = { ...mockCluster, selectedCharts: ['cpu', 'fs'] };
    clusterServiceSpy.getById.mockReturnValue(of(customCluster));

    component.ngOnInit();

    const groupIds = component.activeGroups().map(g => g.id);
    expect(groupIds).toEqual(['cpu', 'fs']);
  });

  it('keeps the bar chart (SSL) a cluster selected, which the historical view drops (QA, VEZHA-208 S13a)', () => {
    clusterServiceSpy.getById.mockReturnValue(of({ ...mockCluster, selectedCharts: ['cpu', 'ssl', 'license'] }));

    component.ngOnInit();

    expect(component.activeGroups().map((g) => [g.id, g.chartType])).toEqual([
      ['cpu', undefined],
      ['ssl', 'bar'],
      ['license', undefined],
    ]);
  });

  it('should handle loading error with HttpErrorResponse', () => {
    const httpError = new HttpErrorResponse({ status: 404, statusText: 'Not Found' });
    serverServiceSpy.getById.mockReturnValue(throwError(() => httpError));

    component.ngOnInit();

    expect(component.errorMessage()).toBe('Failed to load server: Not Found');
    expect(component.loading()).toBe(false);
  });

  it('should handle loading error with generic error', () => {
    serverServiceSpy.getById.mockReturnValue(throwError(() => new Error('fail')));

    component.ngOnInit();

    expect(component.errorMessage()).toBe('Failed to load server.');
  });

  it('should start with null server', () => {
    expect(component.server()).toBeNull();
  });

  it('should start with loading false', () => {
    expect(component.loading()).toBe(false);
  });

  it('should start with empty error message', () => {
    expect(component.errorMessage()).toBe('');
  });

  it('should clean up charts on destroy', () => {
    // Component starts without charts, so ngOnDestroy should not throw
    expect(() => component.ngOnDestroy()).not.toThrow();
  });

  it('should handle inactive server', () => {
    serverServiceSpy.getById.mockReturnValue(of(inactiveServer));

    component.ngOnInit();

    expect(component.server()?.ingestMode).toBe('Ignore');
  });

  it('should fall back to defaults if cluster fetch fails', () => {
    clusterServiceSpy.getById.mockReturnValue(throwError(() => new Error('fail')));

    component.ngOnInit();

    const groupIds = component.activeGroups().map(g => g.id);
    expect(groupIds).toEqual(['cpu', 'mem', 'net', 'disk_throughput']);
  });
});
