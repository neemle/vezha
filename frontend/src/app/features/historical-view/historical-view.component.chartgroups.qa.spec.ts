import { TestBed } from '@angular/core/testing';
import { ComponentRef, provideZonelessChangeDetection } from '@angular/core';
import { NEVER, of, throwError } from 'rxjs';
import { TranslateModule } from '@ngx-translate/core';
import { HistoricalViewComponent } from './historical-view.component';
import { ServerService } from '../../core/api/server.service';
import { ClusterService } from '../../core/api/cluster.service';
import { AuthService } from '../../core/auth/auth.service';

/**
 * VEZHA-208 S13a QA: the chart groups the historical view activates. The S13a refactor changed
 * both `resolveChartGroups` calls of this view (the cluster's selection and the fallback when the
 * cluster cannot be read) and no spec of the view looked at the groups; plants on both lines
 * survived. The bar charts (SSL) stay out of the history, as before.
 */
const SERVER = { id: 's1', name: 'srv', hostname: 'srv.example', clusterId: 'c1' };

class SilentEventSource {
  onmessage: unknown = null;
  onerror: unknown = null;
  close(): void {}
}

describe('HistoricalViewComponent chart groups (VEZHA-208 S13a QA)', () => {
  async function activeIds(cluster: unknown): Promise<string[]> {
    vi.stubGlobal('EventSource', SilentEventSource);
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(null, { status: 500 })));
    await TestBed.configureTestingModule({
      imports: [HistoricalViewComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        { provide: ServerService, useValue: { getById: () => of(SERVER), getMetricsRange: () => NEVER } },
        { provide: ClusterService, useValue: { getById: () => cluster } },
        { provide: AuthService, useValue: { refreshSession: vi.fn().mockResolvedValue('denied'), login: vi.fn() } },
      ],
    }).compileComponents();
    const fixture = TestBed.createComponent(HistoricalViewComponent);
    const ref: ComponentRef<HistoricalViewComponent> = fixture.componentRef;
    ref.setInput('clusterId', 'c1');
    ref.setInput('serverId', 's1');
    fixture.detectChanges();
    await fixture.whenStable();
    return fixture.componentInstance.activeGroups().map((g) => g.id);
  }

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('draws the charts the cluster selected, in its order, without the bar chart and without unknown ids', async () => {
    const ids = await activeIds(
      of({ id: 'c1', offlineThresholdSeconds: 60, selectedCharts: ['mem_pct', 'ssl', 'cpu', 'bogus', 'license'] }),
    );
    expect(ids).toEqual(['mem_pct', 'cpu', 'license']);
  });

  it('draws the default charts when the cluster has no selection', async () => {
    const ids = await activeIds(of({ id: 'c1', offlineThresholdSeconds: 60, selectedCharts: null }));
    expect(ids).toEqual(['cpu', 'mem', 'net', 'disk_throughput']);
  });

  it('draws the default charts, without the bar chart, when the cluster cannot be read', async () => {
    const ids = await activeIds(throwError(() => new Error('down')));
    expect(ids).toEqual(['cpu', 'mem', 'net', 'disk_throughput']);
  });

  it('keeps no bar chart even when the selection is only bar charts', async () => {
    const ids = await activeIds(of({ id: 'c1', offlineThresholdSeconds: 60, selectedCharts: ['ssl'] }));
    expect(ids).toEqual([]);
  });
});
