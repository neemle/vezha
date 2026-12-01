import { ComponentFixture, TestBed } from '@angular/core/testing';
import { ComponentRef, provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { HttpErrorResponse } from '@angular/common/http';
import { ActivatedRoute, Router, convertToParamMap, provideRouter } from '@angular/router';
import { NEVER, Subject, of, throwError } from 'rxjs';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import en from '../../../../public/assets/i18n/en.json';
import { ClusterService } from '../../core/api/cluster.service';
import { ServerService } from '../../core/api/server.service';
import { HistoricalHostMetricDto, HistoricalMetricsResponse } from '../../core/models/historical-metrics.model';
import { Server } from '../../core/models/server.model';
import { MetricExplorerComponent } from './metric-explorer.component';
import { DOWNLOAD_TEXT_FILE } from './csv-export';

/** Chart.js needs a real canvas; jsdom has none, so the chart is a recorder. */
const made = vi.hoisted(() => ({ charts: [] as { config: unknown; destroyed: boolean }[] }));

vi.mock('chart.js', () => {
  class FakeChart {
    static register(): void {}
    destroyed = false;
    constructor(
      readonly canvas: unknown,
      readonly config: unknown,
    ) {
      made.charts.push(this);
    }
    destroy(): void {
      this.destroyed = true;
    }
  }
  return { Chart: FakeChart, Filler: {}, registerables: [] };
});

/** The file hand-off the page uses, recorded instead of starting a browser download. */
const download = vi.fn<(fileName: string, text: string, mime?: string) => void>();

const SERVER_1: Server = server('s1', 'web-01');
const SERVER_2: Server = server('s2', 'db-01');

function server(id: string, name: string): Server {
  return {
    id,
    clusterId: 'c1',
    name,
    hostname: `${name}.example.com`,
    os: 'Linux',
    pinnedIp: null,
    platformPaused: false,
    ingestMode: 'Active',
    createdAt: '2026-01-01T00:00:00Z',
    effectiveLicenseLevel: '720',
    alias: null,
    agentVersion: '1',
    latestAgentVersion: '1',
    arch: null,
    lastIp: null,
  };
}

/** Nine days of history, the newest sample at midnight UTC of 10 January. */
const SPAN = { earliest: '2026-01-01T00:00:00Z', latest: '2026-01-10T00:00:00Z' };

function row(bucket: string, metricKey: string, avg: number, min = avg - 1, max = avg + 1): HistoricalHostMetricDto {
  return { bucket, metricKey, avg, min, max };
}

const T1 = '2026-01-09T20:00:00Z';
const T2 = '2026-01-09T21:00:00Z';

function rows(keys: string[]): HistoricalHostMetricDto[] {
  return keys.flatMap((k, i) => [row(T1, k, 10 + i), row(T2, k, 20 + i)]);
}

function history(hostMetrics: HistoricalHostMetricDto[]): HistoricalMetricsResponse {
  return { intervalMinutes: 5, hostMetrics, processMetrics: null };
}

const DEFAULT_KEYS = ['cpu.total_pct', 'mem.free_pct', 'net.rx_kib_s', 'mysql.threads_running'];

describe('MetricExplorerComponent', () => {
  let fixture: ComponentFixture<MetricExplorerComponent>;
  let ref: ComponentRef<MetricExplorerComponent>;
  let serverSvc: Record<string, ReturnType<typeof vi.fn>>;
  let clusterSvc: Record<string, ReturnType<typeof vi.fn>>;
  let router: Router;
  let navigate: ReturnType<typeof vi.fn>;
  /** The route the page reads its query from; each case sets the query before it builds the page. */
  const routeStub = { snapshot: { queryParamMap: convertToParamMap({}) } };

  const el = (): HTMLElement => fixture.nativeElement as HTMLElement;
  const text = (): string => (el().textContent ?? '').replace(/\s+/g, ' ');
  const comp = (): Record<string, (...args: unknown[]) => unknown> =>
    fixture.componentInstance as unknown as Record<string, (...args: unknown[]) => unknown>;

  async function settle(): Promise<void> {
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();
  }

  /** Builds the page for the server `s1` of `c1`, with the query string `query`. */
  async function open(query: Record<string, string | string[]> = {}, withServer = true): Promise<void> {
    routeStub.snapshot.queryParamMap = convertToParamMap(query);
    fixture = TestBed.createComponent(MetricExplorerComponent);
    ref = fixture.componentRef;
    if (withServer) {
      ref.setInput('clusterId', 'c1');
      ref.setInput('serverId', 's1');
    }
    await settle();
  }

  const checkbox = (key: string): HTMLInputElement => {
    const found = Array.from(el().querySelectorAll<HTMLInputElement>('app-metric-picker input[type="checkbox"]')).find((b) =>
      b.closest('label')?.textContent?.includes(key),
    );
    if (!found) throw new Error(`no checkbox for ${key}`);
    return found;
  };
  const selectedKeysShown = (): string[] =>
    Array.from(el().querySelectorAll('app-series-table tbody .series-key')).map((c) => c.textContent as string);
  const chartLabels = (): string[] => {
    const last = made.charts[made.charts.length - 1];
    return last ? (last.config as { data: { datasets: { label: string }[] } }).data.datasets.map((d) => d.label) : [];
  };

  beforeEach(async () => {
    made.charts.length = 0;
    download.mockClear();
    serverSvc = {
      getById: vi.fn().mockReturnValue(of(SERVER_1)),
      getMetricsRange: vi.fn().mockReturnValue(of(SPAN)),
      getByCluster: vi.fn().mockReturnValue(of([SERVER_1, SERVER_2])),
      getHistoricalMetrics: vi.fn().mockReturnValue(of(history(rows(DEFAULT_KEYS)))),
    };
    clusterSvc = {
      getAll: vi.fn().mockReturnValue(
        of([{ id: 'c1', name: 'Production', ownerId: 'o', offlineThresholdSeconds: 60, createdAt: '', selectedCharts: null, enabledCollectors: null }]),
      ),
    };
    await TestBed.configureTestingModule({
      imports: [MetricExplorerComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideRouter([]),
        { provide: ActivatedRoute, useValue: routeStub },
        { provide: DOWNLOAD_TEXT_FILE, useValue: download },
        { provide: ServerService, useValue: serverSvc },
        { provide: ClusterService, useValue: clusterSvc },
      ],
    }).compileComponents();
    const translate = TestBed.inject(TranslateService);
    translate.setTranslation('en', en);
    translate.use('en');
    router = TestBed.inject(Router);
    navigate = vi.spyOn(router, 'navigate').mockResolvedValue(true) as unknown as ReturnType<typeof vi.fn>;
  });

  describe('without a server', () => {
    it('asks for a cluster and a server and loads nothing', async () => {
      await open({}, false);
      expect(text()).toContain('Choose a cluster and a server');
      expect(serverSvc['getById']).not.toHaveBeenCalled();
      expect(serverSvc['getHistoricalMetrics']).not.toHaveBeenCalled();
      expect(el().querySelector('app-metric-picker')).toBeNull();
    });

    it('lists the clusters, and the servers of the cluster picked', async () => {
      await open({}, false);
      expect(clusterSvc['getAll']).toHaveBeenCalled();
      comp()['onClusterPicked']('c1');
      await settle();
      expect(serverSvc['getByCluster']).toHaveBeenCalledWith('c1');
    });

    it('goes to the explorer of the server picked, keeping the query', async () => {
      await open({}, false);
      comp()['onClusterPicked']('c1');
      await settle();
      comp()['onServerPicked']('s2');
      expect(navigate).toHaveBeenCalledWith(['/clusters', 'c1', 'servers', 's2', 'explorer'], {
        queryParamsHandling: 'preserve',
      });
    });

    it('goes nowhere when no cluster is picked', async () => {
      await open({}, false);
      comp()['onServerPicked']('s2');
      expect(navigate).not.toHaveBeenCalled();
    });

    it('ignores the server list of a cluster the user has already left', async () => {
      const first = new Subject<Server[]>();
      serverSvc['getByCluster'].mockReturnValueOnce(first).mockReturnValueOnce(of([SERVER_2]));
      await open({}, false);
      comp()['onClusterPicked']('c1');
      await settle();
      comp()['onClusterPicked']('c2');
      await settle();
      first.next([SERVER_1]);
      await settle();
      expect(fixture.componentInstance.servers()).toEqual([SERVER_2]);
    });
  });

  describe('opening a server', () => {
    it('loads the server, its span and the default window of 6 hours at the finest fitting resolution', async () => {
      await open();
      expect(serverSvc['getById']).toHaveBeenCalledWith('c1', 's1');
      expect(serverSvc['getMetricsRange']).toHaveBeenCalledWith('c1', 's1');
      expect(serverSvc['getHistoricalMetrics']).toHaveBeenCalledWith(
        'c1',
        's1',
        1,
        '2026-01-09T18:00:00.000Z',
        '2026-01-10T00:00:00.000Z',
      );
      expect(text()).toContain('Metric Explorer: web-01');
      expect(text()).toContain('2 points per series at 1 min resolution.');
    });

    it('lists the keys the window holds, grouped by the catalog', async () => {
      await open();
      expect(fixture.componentInstance.availableKeys()).toEqual(['cpu.total_pct', 'mem.free_pct', 'mysql.threads_running', 'net.rx_kib_s']);
      const legends = Array.from(el().querySelectorAll('app-metric-picker legend')).map((l) => l.textContent?.replace(/\s+/g, ' ').trim());
      expect(legends).toEqual(['CPU (1)', 'Memory (1)', 'Network (1)', 'Mysql (1)']);
    });

    it('starts with CPU and memory chosen when the link names no metric, and draws them', async () => {
      await open();
      expect(fixture.componentInstance.selectedKeys()).toEqual(['cpu.total_pct', 'mem.free_pct']);
      expect(chartLabels()).toEqual(['cpu.total_pct', 'mem.free_pct']);
      expect(selectedKeysShown()).toEqual(['cpu.total_pct', 'mem.free_pct']);
    });

    it('starts with the first key it has when neither default exists', async () => {
      serverSvc['getHistoricalMetrics'].mockReturnValue(of(history(rows(['zz.value', 'aa.value']))));
      await open();
      expect(fixture.componentInstance.selectedKeys()).toEqual(['aa.value']);
    });

    it('sums up each series: min, average, max and last', async () => {
      await open();
      const first = el().querySelector('app-series-table tbody tr') as HTMLElement;
      const cells = Array.from(first.querySelectorAll('td.num')).map((c) => c.textContent?.trim());
      // buckets 10 and 20 (min 9 and 19, max 11 and 21): min 9, mean 15, max 21, last 20
      expect(cells).toEqual(['9', '15', '21', '20']);
    });

    it('draws a custom range of whole days cut to the history', async () => {
      await open({ range: 'custom', from: '2026-01-02', to: '2026-01-03' });
      const call = serverSvc['getHistoricalMetrics'].mock.calls[0];
      expect(call[2]).toBe(10);
      expect(new Date(call[3] as string).getDate()).toBe(2);
      expect(new Date(call[4] as string).getDate()).toBe(3);
    });

    it('replaces a preset the history cannot fill with the longest one that fits', async () => {
      serverSvc['getMetricsRange'].mockReturnValue(of({ earliest: '2026-01-09T20:00:00Z', latest: '2026-01-10T00:00:00Z' }));
      await open();
      expect(fixture.componentInstance.rangeId()).toBe('1h');
      expect(serverSvc['getHistoricalMetrics'].mock.calls[0][3]).toBe('2026-01-09T23:00:00.000Z');
    });

    it('takes the whole span as a custom range when even the shortest preset does not fit', async () => {
      serverSvc['getMetricsRange'].mockReturnValue(of({ earliest: '2026-01-09T23:30:00Z', latest: '2026-01-10T00:00:00Z' }));
      await open();
      expect(fixture.componentInstance.rangeId()).toBe('custom');
    });

    it('counts the presets back from now when the range call fails, and still loads', async () => {
      serverSvc['getMetricsRange'].mockReturnValue(throwError(() => new HttpErrorResponse({ status: 500 })));
      await open();
      const call = serverSvc['getHistoricalMetrics'].mock.calls[0];
      expect(Math.abs(Date.parse(call[4] as string) - Date.now())).toBeLessThan(60_000);
      expect(Date.parse(call[4] as string) - Date.parse(call[3] as string)).toBe(6 * 3_600_000);
    });
  });

  describe('the address (501.2.5)', () => {
    it('reads range, resolution and metrics from the query', async () => {
      await open({ range: '24h', res: '15', m: ['cpu.total_pct', 'net.rx_kib_s'] });
      expect(serverSvc['getHistoricalMetrics'].mock.calls[0][2]).toBe(15);
      expect(fixture.componentInstance.selectedKeys()).toEqual(['cpu.total_pct', 'net.rx_kib_s']);
      expect(fixture.componentInstance.rangeId()).toBe('24h');
    });

    it('falls back to the defaults for a hand-edited query, and drops hostile keys', async () => {
      await open({ range: 'forever', res: '9999', m: ['<script>alert(1)</script>', 'cpu.total_pct'] });
      expect(fixture.componentInstance.rangeId()).toBe('6h');
      expect(serverSvc['getHistoricalMetrics'].mock.calls[0][2]).toBe(1);
      expect(fixture.componentInstance.selectedKeys()).toEqual(['cpu.total_pct']);
    });

    it('writes the chosen metrics to the query when one is ticked, replacing the history entry', async () => {
      await open();
      navigate.mockClear();
      checkbox('net.rx_kib_s').click();
      await settle();
      const [commands, extras] = navigate.mock.calls.at(-1) as [unknown[], { queryParams: Record<string, unknown>; replaceUrl: boolean; queryParamsHandling: string }];
      expect(commands).toEqual([]);
      expect(extras.queryParams['m']).toEqual(['cpu.total_pct', 'mem.free_pct', 'net.rx_kib_s']);
      expect(extras.queryParams['range']).toBeNull();
      expect(extras.replaceUrl).toBe(true);
      expect(extras.queryParamsHandling).toBe('merge');
    });
  });

  describe('series', () => {
    it('adds a series when its box is ticked and drops it when unticked', async () => {
      await open();
      checkbox('net.rx_kib_s').click();
      await settle();
      expect(selectedKeysShown()).toEqual(['cpu.total_pct', 'mem.free_pct', 'net.rx_kib_s']);
      expect(chartLabels()).toEqual(['cpu.total_pct', 'mem.free_pct', 'net.rx_kib_s']);
      checkbox('net.rx_kib_s').click();
      await settle();
      expect(selectedKeysShown()).toEqual(['cpu.total_pct', 'mem.free_pct']);
    });

    it('gives each series its own colour and reuses a freed one', async () => {
      await open();
      const colors = fixture.componentInstance.seriesRows().map((r) => r.color);
      expect(new Set(colors).size).toBe(2);
      comp()['onRemoveKey']('cpu.total_pct');
      checkbox('net.rx_kib_s').click();
      await settle();
      const after = fixture.componentInstance.seriesRows();
      expect(after.map((r) => r.key)).toEqual(['mem.free_pct', 'net.rx_kib_s']);
      expect(after[1].color).toBe(colors[0]);
    });

    it('hides a series from the chart with the legend toggle and keeps it in the table', async () => {
      await open();
      comp()['onToggleVisible']('cpu.total_pct');
      await settle();
      expect(chartLabels()).toEqual(['mem.free_pct']);
      expect(selectedKeysShown()).toEqual(['cpu.total_pct', 'mem.free_pct']);
      comp()['onToggleVisible']('cpu.total_pct');
      await settle();
      expect(chartLabels()).toEqual(['cpu.total_pct', 'mem.free_pct']);
    });

    it('says so when every series is hidden, and draws no chart', async () => {
      await open();
      comp()['onToggleVisible']('cpu.total_pct');
      comp()['onToggleVisible']('mem.free_pct');
      await settle();
      expect(text()).toContain('Every chosen series is hidden');
      expect(el().querySelector('app-explorer-chart')).toBeNull();
    });

    it('clears the whole selection and says no metric is chosen', async () => {
      await open();
      comp()['onClearKeys']();
      await settle();
      expect(text()).toContain('No metric chosen');
      expect(el().querySelector('app-series-table')).toBeNull();
    });

    it('stops at 12 series', async () => {
      const keys = Array.from({ length: 14 }, (_, i) => `k.m${String(i).padStart(2, '0')}`);
      serverSvc['getHistoricalMetrics'].mockReturnValue(of(history(rows(keys))));
      await open({ m: keys.slice(0, 11) });
      checkbox('k.m11').click();
      await settle();
      expect(fixture.componentInstance.selectedKeys().length).toBe(12);
      expect(checkbox('k.m12').disabled).toBe(true);
      comp()['onToggleKey']({ key: 'k.m12', checked: true });
      await settle();
      expect(fixture.componentInstance.selectedKeys().length).toBe(12);
    });

    it('keeps a key from the link that the window has no data for, and says so', async () => {
      await open({ m: ['cpu.total_pct', 'old.metric'] });
      expect(text()).toContain('No data in this range');
      expect(chartLabels()).toEqual(['cpu.total_pct']);
    });

    it('overlays series of different units on separate axes', async () => {
      await open({ m: ['cpu.total_pct', 'net.rx_kib_s'] });
      const cfg = made.charts.at(-1)?.config as { options: { scales: Record<string, unknown> } };
      expect(Object.keys(cfg.options.scales)).toEqual(['x', 'y', 'y1']);
    });

    it('adds the minimum to maximum band on request', async () => {
      await open();
      const band = el().querySelector<HTMLInputElement>('.band-toggle input') as HTMLInputElement;
      band.click();
      await settle();
      expect(chartLabels()).toContain('cpu.total_pct max');
    });
  });

  describe('CSV export', () => {
    it('exports the visible series only, named after the server and the window', async () => {
      await open();
      comp()['onToggleVisible']('mem.free_pct');
      await settle();
      (Array.from(el().querySelectorAll('button')).find((b) => b.textContent?.includes('Export CSV')) as HTMLButtonElement).click();
      const [name, content] = download.mock.calls[0];
      expect(name).toBe('vezha-web-01-2026-01-09_2026-01-10.csv');
      expect((content as string).split('\r\n')[0]).toBe('time_utc,cpu.total_pct avg,cpu.total_pct min,cpu.total_pct max');
      expect(content as string).not.toContain('mem.free_pct');
    });

    it('is disabled with nothing to draw and exports nothing', async () => {
      await open();
      comp()['onClearKeys']();
      await settle();
      const button = Array.from(el().querySelectorAll('button')).find((b) => b.textContent?.includes('Export CSV')) as HTMLButtonElement;
      expect(button.disabled).toBe(true);
      comp()['exportCsv']();
      expect(download).not.toHaveBeenCalled();
    });

    it('hardens a hostile metric key in the file', async () => {
      serverSvc['getHistoricalMetrics'].mockReturnValue(of(history(rows(['=cmd|calc']))));
      await open({ m: [] });
      comp()['onToggleKey']({ key: '=cmd|calc', checked: true });
      await settle();
      comp()['exportCsv']();
      const content = download.mock.calls[0][1] as string;
      expect(content.split('\r\n')[0]).toContain("'=cmd|calc avg");
      expect(content.split('\r\n')[0]).not.toMatch(/(^|,)=cmd/);
    });
  });

  describe('states', () => {
    it('shows a loading status while the history loads, and a busy results region', async () => {
      serverSvc['getHistoricalMetrics'].mockReturnValue(NEVER);
      await open();
      expect(el().querySelector('.results [role="status"]')).not.toBeNull();
      expect(el().querySelector('.results')?.getAttribute('aria-busy')).toBe('true');
      expect(text()).toContain('Loading the history...');
      const load = Array.from(el().querySelectorAll('button')).find((b) => b.textContent?.includes('Load')) as HTMLButtonElement;
      expect(load.disabled).toBe(true);
    });

    it('shows a loading status while the server loads', async () => {
      serverSvc['getById'].mockReturnValue(NEVER);
      await open();
      expect(text()).toContain('Loading the server...');
    });

    it('says the server has no history, loads nothing and disables Load', async () => {
      serverSvc['getMetricsRange'].mockReturnValue(of({ earliest: null, latest: null }));
      await open();
      expect(text()).toContain('has not reported any metrics yet');
      expect(serverSvc['getHistoricalMetrics']).not.toHaveBeenCalled();
      const load = Array.from(el().querySelectorAll('button')).find((b) => b.textContent?.includes('Load')) as HTMLButtonElement;
      expect(load.disabled).toBe(true);
    });

    it('says there is no data for a window that holds none', async () => {
      serverSvc['getHistoricalMetrics'].mockReturnValue(of(history([])));
      await open();
      expect(text()).toContain('No data');
      expect(text()).toContain('reported nothing in this range');
      expect(el().querySelector('app-explorer-chart')).toBeNull();
    });

    it.each([
      [500, 'Failed to load the history.'],
      [403, 'You may not read the metrics'],
      [401, 'You may not read the metrics'],
      [404, 'This server was not found.'],
      [0, 'could not be reached'],
    ])('shows an alert for a history answer of %s, and retries on request', async (status, message) => {
      serverSvc['getHistoricalMetrics'].mockReturnValueOnce(throwError(() => new HttpErrorResponse({ status })));
      await open();
      const alert = el().querySelector('.results [role="alert"]') as HTMLElement;
      expect(alert.textContent).toContain(message);
      expect(el().querySelector('app-series-table')).toBeNull();
      (alert.querySelector('button') as HTMLButtonElement).click();
      await settle();
      expect(serverSvc['getHistoricalMetrics']).toHaveBeenCalledTimes(2);
      expect(el().querySelector('.results [role="alert"]')).toBeNull();
      expect(selectedKeysShown().length).toBeGreaterThan(0);
    });

    it('shows an alert when the server cannot be loaded, and retries the server', async () => {
      serverSvc['getById'].mockReturnValueOnce(throwError(() => new HttpErrorResponse({ status: 500 })));
      await open();
      const alert = el().querySelector('[role="alert"]') as HTMLElement;
      expect(alert.textContent).toContain('Failed to load the server.');
      expect(serverSvc['getHistoricalMetrics']).not.toHaveBeenCalled();
      (alert.querySelector('button') as HTMLButtonElement).click();
      await settle();
      expect(serverSvc['getById']).toHaveBeenCalledTimes(2);
      expect(serverSvc['getHistoricalMetrics']).toHaveBeenCalledTimes(1);
    });
  });

  describe('range and resolution within the API limits', () => {
    it('raises a resolution that is too fine for the range and says so', async () => {
      await open({ range: '7d', res: '1' });
      expect(serverSvc['getHistoricalMetrics'].mock.calls[0][2]).toBe(5);
      expect(text()).toContain('The resolution was raised to 5 min');
    });

    it.each(['1h', '6h', '24h', '7d'])('never asks the API for a resolution outside 1 to 60 minutes (range %s)', async (range) => {
      await open({ range, res: 'auto' });
      const minutes = serverSvc['getHistoricalMetrics'].mock.calls[0][2] as number;
      expect(minutes).toBeGreaterThanOrEqual(1);
      expect(minutes).toBeLessThanOrEqual(60);
    });

    it('disables the resolutions the range cannot take', async () => {
      await open({ range: '7d' });
      expect(comp()['resolutionDisabled'](1)).toBe(true);
      expect(comp()['resolutionDisabled'](5)).toBe(false);
      expect(comp()['resolutionDisabled'](60)).toBe(false);
    });

    it('disables the presets longer than the history', async () => {
      serverSvc['getMetricsRange'].mockReturnValue(of({ earliest: '2026-01-09T00:00:00Z', latest: '2026-01-10T00:00:00Z' }));
      await open({ range: '1h' });
      expect(comp()['presetDisabled'](24)).toBe(false);
      expect(comp()['presetDisabled'](168)).toBe(true);
      expect(comp()['presetDisabled'](2160)).toBe(true);
    });

    it('reloads with the new range when Load is pressed', async () => {
      await open();
      comp()['onRange']('24h');
      comp()['onResolution'](15);
      await settle();
      (Array.from(el().querySelectorAll('button')).find((b) => b.textContent?.includes('Load')) as HTMLButtonElement).click();
      await settle();
      const call = serverSvc['getHistoricalMetrics'].mock.calls.at(-1) as unknown[];
      expect(call[2]).toBe(15);
      expect(Date.parse(call[4] as string) - Date.parse(call[3] as string)).toBe(24 * 3_600_000);
    });

    it('refuses an unusable custom range: no request, an alert, Load disabled', async () => {
      await open({ range: 'custom', from: '2025-01-01', to: '2025-01-05' });
      expect(fixture.componentInstance.customInvalid()).toBe(true);
      expect(text()).toContain('The custom range is not usable');
      const load = Array.from(el().querySelectorAll('button')).find((b) => b.textContent?.includes('Load')) as HTMLButtonElement;
      expect(load.disabled).toBe(true);
      const calls = serverSvc['getHistoricalMetrics'].mock.calls.length;
      comp()['load']();
      expect(serverSvc['getHistoricalMetrics'].mock.calls.length).toBe(calls);
    });

    it('pulls a custom day outside the history back to the nearer bound', async () => {
      await open({ range: 'custom', from: '2026-01-02', to: '2026-01-03' });
      comp()['onCustomFrom']({ target: { value: '2020-01-01' } } as unknown as Event);
      comp()['onCustomTo']({ target: { value: '2099-01-01' } } as unknown as Event);
      expect(fixture.componentInstance.customFrom()).toBe(fixture.componentInstance.customMin());
      expect(fixture.componentInstance.customTo()).toBe(fixture.componentInstance.customMax());
      expect(fixture.componentInstance.customMin() < fixture.componentInstance.customMax()).toBe(true);
    });
  });

  describe('switching servers', () => {
    it('ignores the answer of the server left behind', async () => {
      const slowServer = new Subject<Server>();
      serverSvc['getById'].mockReturnValueOnce(slowServer).mockReturnValueOnce(of(SERVER_2));
      await open();
      ref.setInput('serverId', 's2');
      await settle();
      slowServer.next(SERVER_1);
      slowServer.complete();
      await settle();
      expect(fixture.componentInstance.server()?.id).toBe('s2');
      expect(text()).toContain('Metric Explorer: db-01');
    });

    it('drops the loaded data and the hidden flags of the previous server', async () => {
      await open();
      comp()['onToggleVisible']('cpu.total_pct');
      serverSvc['getHistoricalMetrics'].mockReturnValue(NEVER);
      ref.setInput('serverId', 's2');
      await settle();
      expect(fixture.componentInstance.dataset()).toBeNull();
      expect(fixture.componentInstance.hiddenKeys().size).toBe(0);
    });

    it('cancels the history request in flight when the view is destroyed', async () => {
      const pending = new Subject<HistoricalMetricsResponse>();
      serverSvc['getHistoricalMetrics'].mockReturnValue(pending);
      await open();
      expect(pending.observed).toBe(true);
      fixture.destroy();
      expect(pending.observed).toBe(false);
    });
  });

  describe('accessibility (WCAG 2.1 AA, structural)', () => {
    it('labels every control of the toolbar and groups them under a name', async () => {
      await open();
      const group = el().querySelector('.controls') as HTMLElement;
      expect(group.getAttribute('role')).toBe('group');
      expect(group.getAttribute('aria-label')).toBe('Server, range and resolution');
      for (const id of ['explorer-cluster', 'explorer-server', 'explorer-range', 'explorer-resolution']) {
        expect(el().querySelector(`label[for="${id}"]`), id).not.toBeNull();
      }
    });

    it('labels the date inputs of a custom range', async () => {
      await open({ range: 'custom', from: '2026-01-02', to: '2026-01-03' });
      expect(el().querySelector('label[for="explorer-from"]')?.textContent).toContain('From');
      expect(el().querySelector('input#explorer-from')?.getAttribute('type')).toBe('date');
      expect(el().querySelector('label[for="explorer-to"]')?.textContent).toContain('To');
    });

    it('gives the chart a text alternative and a table with the same numbers', async () => {
      await open();
      const canvas = el().querySelector('canvas') as HTMLCanvasElement;
      expect(canvas.getAttribute('role')).toBe('img');
      expect(canvas.getAttribute('aria-label')).toContain('Line chart of 2 series');
      expect(canvas.getAttribute('aria-label')).toContain('cpu.total_pct, mem.free_pct');
      expect(el().querySelector('app-series-table table')).not.toBeNull();
    });

    it('announces loading as a status and failures as an alert', async () => {
      serverSvc['getHistoricalMetrics'].mockReturnValueOnce(NEVER);
      await open();
      expect(el().querySelector('[role="status"]')).not.toBeNull();
    });

    it('has one h1 and puts nothing in the tab order out of sequence', async () => {
      await open();
      expect(el().querySelectorAll('h1').length).toBe(1);
      for (const node of Array.from(el().querySelectorAll('[tabindex]'))) {
        expect(Number(node.getAttribute('tabindex'))).toBeLessThanOrEqual(0);
      }
    });

    it('keeps every button named', async () => {
      await open();
      for (const b of Array.from(el().querySelectorAll('button'))) {
        const name = (b.getAttribute('aria-label') ?? b.textContent ?? '').trim();
        expect(name.length, b.outerHTML).toBeGreaterThan(0);
      }
    });
  });

  describe('responsive layout', () => {
    it('keeps the metric list and the results in one grid that the stylesheet stacks on a narrow screen', async () => {
      await open();
      expect(el().querySelector('.explorer-grid > aside.side')).not.toBeNull();
      expect(el().querySelector('.explorer-grid > section.results')).not.toBeNull();
    });
  });
});
