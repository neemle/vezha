import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { ActivatedRoute, Router, convertToParamMap, provideRouter } from '@angular/router';
import { NEVER, Subject, of } from 'rxjs';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import en from '../../../../public/assets/i18n/en.json';
import { ClusterService } from '../../core/api/cluster.service';
import { ServerService } from '../../core/api/server.service';
import { HistoricalHostMetricDto, HistoricalMetricsResponse } from '../../core/models/historical-metrics.model';
import { Server } from '../../core/models/server.model';
import { MetricExplorerComponent } from './metric-explorer.component';
import { DOWNLOAD_TEXT_FILE } from './csv-export';

/**
 * VEZHA-208 S13a QA: the explorer page against a hostile history answer (markup, formula and
 * prototype-name keys), against answers that arrive late or after the page is gone, and against
 * leaving a chart or a subscription behind.
 */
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

const SERVER: Server = {
  id: 's1',
  clusterId: 'c1',
  name: 'web-01',
  hostname: 'web-01.example.com',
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
const SPAN = { earliest: '2026-01-01T00:00:00Z', latest: '2026-01-10T00:00:00Z' };
const T1 = '2026-01-09T20:00:00Z';
const T2 = '2026-01-09T21:00:00Z';

function rows(keys: string[], base = 10): HistoricalHostMetricDto[] {
  return keys.flatMap((k, i) => [
    { bucket: T1, metricKey: k, avg: base + i, min: base + i - 1, max: base + i + 1 },
    { bucket: T2, metricKey: k, avg: base + 10 + i, min: base + 9 + i, max: base + 11 + i },
  ]);
}

function history(hostMetrics: HistoricalHostMetricDto[]): HistoricalMetricsResponse {
  return { intervalMinutes: 5, hostMetrics, processMetrics: null };
}

const HOSTILE = [
  '<script>alert(1)</script>',
  '"><img src=x onerror=alert(1)>',
  '=cmd|calc',
  '@SUM(1+1)',
  '__proto__',
  'constructor',
  '\u043a\u043b\u044e\u0447.\u0442\u0435\u0441\u0442',
  'a'.repeat(3000),
];

describe('MetricExplorerComponent (QA)', { timeout: 60_000 }, () => {
  let fixture: ComponentFixture<MetricExplorerComponent>;
  let serverSvc: Record<string, ReturnType<typeof vi.fn>>;
  let navigate: ReturnType<typeof vi.fn>;
  const download = vi.fn<(fileName: string, text: string, mime?: string) => void>();
  const routeStub = { snapshot: { queryParamMap: convertToParamMap({}) } };
  const el = (): HTMLElement => fixture.nativeElement as HTMLElement;

  async function settle(): Promise<void> {
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();
  }

  async function open(query: Record<string, string | string[]> = {}): Promise<void> {
    routeStub.snapshot.queryParamMap = convertToParamMap(query);
    fixture = TestBed.createComponent(MetricExplorerComponent);
    fixture.componentRef.setInput('clusterId', 'c1');
    fixture.componentRef.setInput('serverId', 's1');
    await settle();
  }

  beforeEach(async () => {
    made.charts.length = 0;
    download.mockClear();
    serverSvc = {
      getById: vi.fn().mockReturnValue(of(SERVER)),
      getMetricsRange: vi.fn().mockReturnValue(of(SPAN)),
      getByCluster: vi.fn().mockReturnValue(of([SERVER])),
      getHistoricalMetrics: vi.fn().mockReturnValue(of(history(rows(['cpu.total_pct', ...HOSTILE])))),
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
        { provide: ClusterService, useValue: { getAll: vi.fn().mockReturnValue(of([])) } },
      ],
    }).compileComponents();
    const translate = TestBed.inject(TranslateService);
    translate.setTranslation('en', en);
    translate.use('en');
    navigate = vi.spyOn(TestBed.inject(Router), 'navigate').mockResolvedValue(true) as unknown as ReturnType<typeof vi.fn>;
  });

  describe('a hostile history answer', () => {
    it('renders every key as text: no element is created from a key, in the picker, the table or the chart label', async () => {
      await open();
      const comp = fixture.componentInstance as unknown as { onToggleKey(t: { key: string; checked: boolean }): void };
      // the page limits the series to 12: tick the hostile ones that fit
      for (const key of HOSTILE.slice(0, 8)) comp.onToggleKey({ key, checked: true });
      await settle();

      expect(el().querySelector('script')).toBeNull();
      expect(el().querySelector('img')).toBeNull();
      expect(el().querySelector('[onerror]')).toBeNull();
      expect(Array.from(el().querySelectorAll('*')).some((n) => n.getAttributeNames().some((a) => a.startsWith('on')))).toBe(false);
      // (innerHTML still shows `<script>` inside quoted attribute values such as aria-label and
      // title: that is the serializer, not markup; the checks above are on the parsed DOM)
      // the text is there, escaped
      expect(el().textContent).toContain('<script>alert(1)</script>');
      expect(el().textContent).toContain('"><img src=x onerror=alert(1)>');
      // the canvas label is an attribute value: it carries the text, it does not break out of the attribute
      const canvas = el().querySelector('canvas') as HTMLCanvasElement;
      expect(canvas.getAttribute('aria-label')).toContain('<script>alert(1)</script>');
      expect(canvas.getAttributeNames().filter((a) => a.startsWith('on'))).toEqual([]);
    });

    it('gives the chart the keys as plain dataset labels (the canvas draws text, it never parses it)', async () => {
      await open();
      const comp = fixture.componentInstance as unknown as { onToggleKey(t: { key: string; checked: boolean }): void };
      comp.onToggleKey({ key: '<script>alert(1)</script>', checked: true });
      await settle();
      const last = made.charts[made.charts.length - 1].config as { data: { datasets: { label: string }[] } };
      expect(last.data.datasets.map((d) => d.label)).toContain('<script>alert(1)</script>');
    });

    it('keeps hostile keys out of the address and out of the export file name, and hardens them in the CSV', async () => {
      await open();
      const comp = fixture.componentInstance as unknown as {
        onToggleKey(t: { key: string; checked: boolean }): void;
        exportCsv(): void;
      };
      navigate.mockClear();
      comp.onToggleKey({ key: '=cmd|calc', checked: true });
      comp.onToggleKey({ key: '<script>alert(1)</script>', checked: true });
      await settle();
      const extras = navigate.mock.calls.at(-1)![1] as { queryParams: { m: string[] } };
      expect(extras.queryParams.m).toEqual(['cpu.total_pct']);
      comp.exportCsv();
      const [fileName, text] = download.mock.calls[0];
      expect(fileName).toMatch(/^[A-Za-z0-9][A-Za-z0-9._-]*\.csv$/);
      const header = text.split('\r\n')[0];
      expect(header).toContain("'=cmd|calc avg");
      expect(header).not.toMatch(/(^|,)=cmd/);
      expect(header).toContain('<script>alert(1)</script> avg');
    });

    it('does not pollute Object.prototype when the series are prototype member names', async () => {
      await open({ m: ['__proto__', 'constructor'] });
      expect(fixture.componentInstance.selectedKeys()).toEqual(['__proto__', 'constructor']);
      expect(fixture.componentInstance.seriesRows().every((r) => r.hasData)).toBe(true);
      expect(Object.keys({} as object)).toEqual([]);
      expect(({} as Record<string, unknown>)['stats']).toBeUndefined();
    });
  });

  describe('late answers and teardown', () => {
    it('shows the newest load when an older one answers last', async () => {
      const first = new Subject<HistoricalMetricsResponse>();
      const second = new Subject<HistoricalMetricsResponse>();
      serverSvc['getHistoricalMetrics'].mockReset().mockReturnValueOnce(of(history(rows(['cpu.total_pct'])))).mockReturnValueOnce(first).mockReturnValueOnce(second).mockReturnValue(NEVER);
      await open();
      const page = fixture.componentInstance;
      page.load();
      page.load();
      second.next(history(rows(['mem.free_pct'], 50)));
      await settle();
      first.next(history(rows(['net.rx_kib_s'], 70)));
      await settle();
      expect(page.availableKeys()).toEqual(['mem.free_pct']);
      expect(first.observed).toBe(false);
    });

    it('drops the answer of a window when the server is changed meanwhile', async () => {
      const slow = new Subject<HistoricalMetricsResponse>();
      serverSvc['getHistoricalMetrics'].mockReset().mockReturnValueOnce(of(history(rows(['cpu.total_pct'])))).mockReturnValueOnce(slow).mockReturnValue(NEVER);
      await open();
      fixture.componentInstance.load();
      expect(slow.observed).toBe(true);
      fixture.componentRef.setInput('serverId', 's2');
      await settle();
      expect(slow.observed).toBe(false);
    });

    it('drops the late answer of the old server when the new one has no history and so starts no load of its own', async () => {
      const slow = new Subject<HistoricalMetricsResponse>();
      serverSvc['getHistoricalMetrics'].mockReset().mockReturnValueOnce(of(history(rows(['cpu.total_pct'])))).mockReturnValueOnce(slow).mockReturnValue(NEVER);
      await open();
      fixture.componentInstance.load();
      serverSvc['getMetricsRange'].mockReturnValue(of({ earliest: null, latest: null }));
      fixture.componentRef.setInput('serverId', 's2');
      await settle();
      expect(slow.observed).toBe(false);
      slow.next(history(rows(['old.server_key'])));
      await settle();
      expect(fixture.componentInstance.availableKeys()).toEqual([]);
      expect(fixture.componentInstance.dataset()).toBeNull();
    });

    it('cancels the server and range requests in flight when the page is destroyed', async () => {
      const meta = new Subject<Server>();
      serverSvc['getById'].mockReturnValue(meta);
      await open();
      expect(meta.observed).toBe(true);
      fixture.destroy();
      expect(meta.observed).toBe(false);
    });

    it('leaves no subscription, no chart and no late write behind when the page is destroyed', async () => {
      const slow = new Subject<HistoricalMetricsResponse>();
      serverSvc['getHistoricalMetrics'].mockReset().mockReturnValueOnce(of(history(rows(['cpu.total_pct'])))).mockReturnValueOnce(slow).mockReturnValue(NEVER);
      await open();
      fixture.componentInstance.load();
      expect(slow.observed).toBe(true);
      fixture.destroy();
      expect(slow.observed).toBe(false);
      expect(made.charts.length).toBeGreaterThan(0);
      expect(made.charts.every((c) => c.destroyed)).toBe(true);
      navigate.mockClear();
      slow.next(history(rows(['cpu.total_pct'])));
      expect(navigate).not.toHaveBeenCalled();
    });

    it('does not keep one chart per toggle: only the last chart is alive', async () => {
      await open();
      const comp = fixture.componentInstance as unknown as { onToggleKey(t: { key: string; checked: boolean }): void };
      for (const key of ['=cmd|calc', '@SUM(1+1)', 'constructor', '__proto__']) {
        comp.onToggleKey({ key, checked: true });
        await settle();
      }
      const alive = made.charts.filter((c) => !c.destroyed);
      expect(alive.length).toBe(1);
    });
  });
});
