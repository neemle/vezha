import {
  Component,
  inject,
  signal,
  OnInit,
  OnDestroy,
  input,
  ElementRef,
  viewChildren,
  effect,
  computed,
  untracked,
} from '@angular/core';
import { Subscription } from 'rxjs';
import { FormsModule } from '@angular/forms';
import { NzCardModule } from 'ng-zorro-antd/card';
import { NzButtonModule } from 'ng-zorro-antd/button';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzSelectModule } from 'ng-zorro-antd/select';
import { NzProgressModule } from 'ng-zorro-antd/progress';
import { HttpErrorResponse } from '@angular/common/http';
import { TranslateModule } from '@ngx-translate/core';
import {
  Chart,
  ChartConfiguration,
  ChartDataset,
  Filler,
  registerables,
} from 'chart.js';
import { LoadingSpinnerComponent } from '../../shared/components';
import { EmptyStateComponent } from '../../shared/components';
import { ServerService } from '../../core/api/server.service';
import { ClusterService } from '../../core/api/cluster.service';
import { AuthService } from '../../core/auth/auth.service';
import { probeServerAccess, serverAccessProbeUrl } from '../../core/services/access-probe';
import { ThemeService } from '../../core/services/theme.service';
import { Server } from '../../core/models/server.model';
import { ChartGroupDef } from '../../core/models/chart-groups';
import { MetricCatalog } from '../../core/services/metric-catalog.service';
import {
  HistoricalHostMetricDto,
  HistoricalMetricsResponse,
  MetricsRangeResponse,
} from '../../core/models/historical-metrics.model';

Chart.register(...registerables, Filler);

const HOUR_MS = 3_600_000;

/** `selectedTimeRange` value of the custom from/to range (the presets are hour counts). */
export const CUSTOM_RANGE = 0;

/** `YYYY-MM-DD` of an instant in the viewer's time zone: the value format of a date input. */
function toDateInput(ms: number): string {
  const d = new Date(ms);
  const month = String(d.getMonth() + 1).padStart(2, '0');
  const day = String(d.getDate()).padStart(2, '0');
  return `${d.getFullYear()}-${month}-${day}`;
}

/** The local day of a `YYYY-MM-DD` value: its first millisecond, or its last one. */
function dayBound(value: string, end: boolean): number {
  const [y, m, d] = value.split('-').map(Number);
  return end
    ? new Date(y, m - 1, d, 23, 59, 59, 999).getTime()
    : new Date(y, m - 1, d, 0, 0, 0, 0).getTime();
}

interface BucketValues {
  avg: number;
  min: number;
  max: number;
}

interface IntervalOption {
  labelKey: string;
  value: number;
}

interface TimeRangeOption {
  labelKey: string;
  hours: number;
}

@Component({
  selector: 'app-historical-view',
  standalone: true,
  imports: [
    FormsModule,
    NzCardModule,
    NzButtonModule,
    NzIconModule,
    NzSelectModule,
    NzProgressModule,
    TranslateModule,
    LoadingSpinnerComponent,
    EmptyStateComponent,
  ],
  templateUrl: './historical-view.component.html',
  styleUrl: './historical-view.component.scss',
})
export class HistoricalViewComponent implements OnInit, OnDestroy {
  private readonly serverService = inject(ServerService);
  private readonly clusterService = inject(ClusterService);
  private readonly authService = inject(AuthService);
  private readonly themeService = inject(ThemeService);
  private readonly catalog = inject(MetricCatalog);

  readonly clusterId = input.required<string>();
  readonly serverId = input.required<string>();
  readonly chartCanvases =
    viewChildren<ElementRef<HTMLCanvasElement>>('chartCanvas');

  readonly server = signal<Server | null>(null);
  readonly loading = signal(false);
  readonly errorMessage = signal('');
  readonly fetching = signal(false);
  readonly noData = signal(false);
  /**
   * The stream ended without its `done` event after some data had been drawn (VEZHA-220: the
   * server ends the stream, with no `done`, when this user's access to the server is withdrawn
   * mid-history). The partial chart stays; this says it is not the whole history.
   */
  readonly incomplete = signal(false);
  readonly chartsReady = signal(false);
  readonly activeGroups = signal<ChartGroupDef[]>([]);
  readonly loadProgress = signal(0);

  /**
   * The span the server has history for (VEZHA-20), from `GET .../metrics-range`. `null` until the
   * answer arrives, and after a failed call: the presets then stay as they were (all enabled, no
   * custom range) and the history loads whole, as before.
   */
  readonly metricsRange = signal<MetricsRangeResponse | null>(null);
  /** `[earliest, latest]` in epoch milliseconds, or `null` when the server has no history. */
  readonly span = computed<{ from: number; to: number } | null>(() => {
    const range = this.metricsRange();
    if (!range?.earliest || !range.latest) return null;
    const from = new Date(range.earliest).getTime();
    const to = new Date(range.latest).getTime();
    return Number.isNaN(from) || Number.isNaN(to) ? null : { from, to };
  });
  /** The range call answered and the server has no history at all (both bounds null). */
  readonly noRange = computed(
    () => this.metricsRange() !== null && this.span() === null,
  );
  /** Bounds of the custom date inputs; empty when there is no span to constrain them to. */
  readonly customMin = computed(() => {
    const span = this.span();
    return span ? toDateInput(span.from) : '';
  });
  readonly customMax = computed(() => {
    const span = this.span();
    return span ? toDateInput(span.to) : '';
  });
  readonly customFrom = signal('');
  readonly customTo = signal('');
  /** The custom range is chosen but unusable: a day missing or `from` after `to`. */
  readonly customInvalid = computed(
    () =>
      this.selectedTimeRange() === CUSTOM_RANGE &&
      (!this.customFrom() ||
        !this.customTo() ||
        this.customFrom() > this.customTo()),
  );

  selectedInterval = 1;
  /** Hours of the preset, or `CUSTOM_RANGE`. */
  readonly selectedTimeRange = signal(1);

  readonly customRange = CUSTOM_RANGE;

  readonly intervalOptions: IntervalOption[] = [
    { labelKey: 'historical.1min', value: 1 },
    { labelKey: 'historical.5min', value: 5 },
    { labelKey: 'historical.15min', value: 15 },
    { labelKey: 'historical.30min', value: 30 },
    { labelKey: 'historical.1hour', value: 60 },
  ];

  readonly timeRangeOptions: TimeRangeOption[] = [
    { labelKey: 'historical.range1h', hours: 1 },
    { labelKey: 'historical.range6h', hours: 6 },
    { labelKey: 'historical.range24h', hours: 24 },
    { labelKey: 'historical.range7d', hours: 168 },
    { labelKey: 'historical.range30d', hours: 720 },
  ];

  private charts = new Map<string, Chart>();
  private eventSource: EventSource | null = null;
  private authRetried = false;
  private destroyed = false;
  private accumulatedMetrics: HistoricalHostMetricDto[] = [];
  /** The range call in flight, cancelled when the server changes and when the view is destroyed. */
  private rangeRequest: Subscription | null = null;

  constructor() {
    // The range belongs to ONE server: asked when the view opens and again when the route
    // parameters change under it (the component is reused), so an answer for the server left
    // behind can never set the range of the one now shown (VEZHA-20 QA).
    effect(() => {
      const clusterId = this.clusterId();
      const serverId = this.serverId();
      untracked(() => this.loadRange(clusterId, serverId));
    });

    effect(() => {
      this.themeService.resolved();
      this.updateChartTheme();
    });

    effect(() => {
      const canvases = this.chartCanvases();
      if (canvases.length > 0 && this.activeGroups().length > 0) {
        this.initChartsFromCanvases();
      }
    });
  }

  ngOnInit(): void {
    this.loadServer();
  }

  /** A preset longer than the history the server has cannot be chosen. */
  presetDisabled(hours: number): boolean {
    const span = this.span();
    return span !== null && hours * HOUR_MS > span.to - span.from;
  }

  onCustomFrom(event: Event): void {
    this.customFrom.set(this.clampedInput(event));
  }

  onCustomTo(event: Event): void {
    this.customTo.set(this.clampedInput(event));
  }

  /**
   * The day typed into the input, pulled into the history. The input is written back: when the
   * clamped day equals what the signal already holds nothing re-renders, and the input would keep
   * showing the day that was refused.
   */
  private clampedInput(event: Event): string {
    const el = event.target as HTMLInputElement;
    const day = this.clampDay(el.value);
    el.value = day;
    return day;
  }

  /** A day outside `[earliest, latest]` is pulled back to the nearer bound; an empty one stays empty. */
  private clampDay(value: string): string {
    if (!value) return '';
    const min = this.customMin();
    const max = this.customMax();
    if (min && value < min) return min;
    if (max && value > max) return max;
    return value;
  }

  private loadRange(clusterId: string, serverId: string): void {
    // the previous server's range (and its answer, if still on the way) is dropped
    this.rangeRequest?.unsubscribe();
    this.metricsRange.set(null);
    this.customFrom.set('');
    this.customTo.set('');
    this.selectedTimeRange.set(1);
    this.rangeRequest = this.serverService
      .getMetricsRange(clusterId, serverId)
      .subscribe({
        next: (range) => {
          this.metricsRange.set(range);
          if (this.span() === null) return;
          this.customFrom.set(this.customMin());
          this.customTo.set(this.customMax());
          // No preset fits a history shorter than the shortest one: start on the whole history.
          if (
            this.timeRangeOptions.every((opt) => this.presetDisabled(opt.hours))
          ) {
            this.selectedTimeRange.set(CUSTOM_RANGE);
          }
        },
        // The picker is an aid, not a gate: without the range the view works as it did.
        error: () => this.metricsRange.set(null),
      });
  }

  /**
   * The `[from, to]` the load asks for, in epoch milliseconds: the preset counted back from the
   * newest data, or the custom days (whole local days, cut to the history). `null` when the
   * range is unknown: the whole history is then loaded.
   */
  private requestedRange(): { from: number; to: number } | null {
    const span = this.span();
    if (!span) return null;
    const hours = this.selectedTimeRange();
    if (hours !== CUSTOM_RANGE) {
      return { from: span.to - hours * HOUR_MS, to: span.to };
    }
    return {
      from: Math.max(dayBound(this.customFrom(), false), span.from),
      to: Math.min(dayBound(this.customTo(), true), span.to),
    };
  }

  ngOnDestroy(): void {
    this.destroyed = true;
    this.rangeRequest?.unsubscribe();
    this.rangeRequest = null;
    this.closeEventSource();
    this.destroyCharts();
  }

  /** Loads the history; a stream refused for want of a session is retried once after a refresh. */
  loadData(): void {
    this.authRetried = false;
    this.openStream();
  }

  /**
   * The stream ended before any data. The browser hides the status of a refused EventSource, so
   * ask the server's detail route once: 401 means the access cookie is gone or expired. Then run
   * the app's normal path: refresh the session cookie and reopen the stream ONCE; if the refresh
   * is denied the session is over and the user goes to the login (the same as the HTTP
   * interceptor does for a 401). Any other answer keeps the plain load error.
   */
  private async recoverFromAuthFailure(): Promise<void> {
    if (this.authRetried || this.destroyed) return;
    this.authRetried = true;
    const verdict = await probeServerAccess(
      serverAccessProbeUrl(this.clusterId(), this.serverId()),
    );
    if (verdict !== 'unauthenticated' || this.destroyed) return;
    const outcome = await this.authService.refreshSession();
    if (this.destroyed) return;
    if (outcome === 'ok') {
      this.openStream();
    } else if (outcome === 'denied') {
      void this.authService.login();
    }
  }

  private openStream(): void {
    // a server with no history has nothing to load; a custom range that is not a range is refused
    if (this.noRange() || this.customInvalid()) return;
    this.closeEventSource();
    this.fetching.set(true);
    this.noData.set(false);
    this.incomplete.set(false);
    this.chartsReady.set(false);
    this.loadProgress.set(0);
    this.destroyCharts();
    this.accumulatedMetrics = [];

    // The session is the HttpOnly auth cookie: the stream route reads it (and ignores any
    // query-string credential), so no credential is read, kept or put in the URL here.
    const params = new URLSearchParams({
      intervalMinutes: this.selectedInterval.toString(),
    });
    const range = this.requestedRange();
    if (range) {
      params.set('from', new Date(range.from).toISOString());
      params.set('to', new Date(range.to).toISOString());
    }
    const url = `/api/clusters/${this.clusterId()}/servers/${this.serverId()}/historical-metrics-stream?${params.toString()}`;

    this.eventSource = new EventSource(url, { withCredentials: true });

    this.eventSource.onmessage = (event: MessageEvent) => {
      try {
        const data = JSON.parse(event.data) as {
          chunk: number;
          totalChunks: number;
          metrics: HistoricalHostMetricDto[];
          done: boolean;
        };

        if (data.done) {
          this.closeEventSource();
          this.fetching.set(false);
          this.loadProgress.set(100);
          if (this.accumulatedMetrics.length === 0) {
            this.noData.set(true);
          }
          return;
        }

        if (data.metrics && data.metrics.length > 0) {
          // The stream route reads `from` / `to` itself (VEZHA-20: the buckets with from <= bucket
          // <= to, the history the range picker offered). The chosen range is applied here as
          // well, as a safety net: only the buckets inside it are drawn, whatever the server sent.
          this.accumulatedMetrics.push(
            ...(range
              ? data.metrics.filter((m) => {
                  const at = new Date(m.bucket).getTime();
                  return at >= range.from && at <= range.to;
                })
              : data.metrics),
          );
        }

        const progress =
          data.totalChunks > 0
            ? Math.round(((data.chunk + 1) / data.totalChunks) * 100)
            : 0;
        this.loadProgress.set(progress);

        // Start rendering charts as soon as first data arrives
        if (this.accumulatedMetrics.length > 0) {
          this.chartsReady.set(true);
          const resp: HistoricalMetricsResponse = {
            intervalMinutes: this.selectedInterval,
            hostMetrics: [...this.accumulatedMetrics],
            processMetrics: null,
          };
          setTimeout(() => this.populateCharts(resp), 0);
        }
      } catch {
        // Ignore parse errors for SSE keep-alive or malformed events
      }
    };

    this.eventSource.onerror = () => {
      this.closeEventSource();
      this.fetching.set(false);
      if (this.accumulatedMetrics.length === 0) {
        this.errorMessage.set('Failed to load historical metrics.');
        void this.recoverFromAuthFailure();
      } else {
        // The stream closed with no `done` after data had arrived: the chart is partial. The
        // EventSource is closed above, so the browser does not reconnect and restart it.
        this.incomplete.set(true);
      }
    };
  }

  private closeEventSource(): void {
    if (this.eventSource) {
      this.eventSource.close();
      this.eventSource = null;
    }
  }

  private loadServer(): void {
    this.loading.set(true);
    this.errorMessage.set('');

    this.serverService.getById(this.clusterId(), this.serverId()).subscribe({
      next: (server) => {
        this.server.set(server);
        this.loading.set(false);
        this.clusterService.getById(server.clusterId).subscribe({
          next: (cluster) => {
            this.activeGroups.set(
              this.catalog.resolveChartGroups(cluster.selectedCharts).filter(
                (g) => g.chartType !== 'bar',
              ),
            );
          },
          error: () => {
            this.activeGroups.set(
              this.catalog.resolveChartGroups(null).filter(
                (g) => g.chartType !== 'bar',
              ),
            );
          },
        });
      },
      error: (err: unknown) => {
        this.loading.set(false);
        if (err instanceof HttpErrorResponse) {
          this.errorMessage.set(
            `Failed to load server: ${err.statusText}`,
          );
        } else {
          this.errorMessage.set('Failed to load server.');
        }
      },
    });
  }

  private populateCharts(resp: HistoricalMetricsResponse): void {
    this.initChartsFromCanvases();

    for (const group of this.activeGroups()) {
      const chart = this.charts.get(group.id);
      if (!chart) continue;

      const bucketMap = this.buildBucketMap(
        resp.hostMetrics,
        group,
      );
      const sortedBuckets = [...bucketMap.keys()].sort();
      const labels = sortedBuckets.map((b) => this.formatLabel(b));

      chart.data.labels = labels;

      let dsIdx = 0;
      for (const dsDef of group.datasets) {
        const key = dsDef.metricKey;
        const maxData = sortedBuckets.map(
          (b) => bucketMap.get(b)?.get(key)?.max ?? 0,
        );
        const minData = sortedBuckets.map(
          (b) => bucketMap.get(b)?.get(key)?.min ?? 0,
        );
        const avgData = sortedBuckets.map(
          (b) => bucketMap.get(b)?.get(key)?.avg ?? 0,
        );

        chart.data.datasets[dsIdx].data = maxData;
        chart.data.datasets[dsIdx + 1].data = minData;
        chart.data.datasets[dsIdx + 2].data = avgData;
        dsIdx += 3;
      }
      chart.update('none');
    }
  }

  private buildBucketMap(
    metrics: HistoricalHostMetricDto[],
    group: ChartGroupDef,
  ): Map<string, Map<string, BucketValues>> {
    const metricKeys = new Set(
      group.datasets.map((ds) => ds.metricKey),
    );
    const aggregateKeys = new Set(
      group.datasets
        .filter((ds) => ds.aggregate)
        .map((ds) => ds.metricKey),
    );
    const bucketMap = new Map<
      string,
      Map<string, BucketValues>
    >();

    for (const m of metrics) {
      if (!metricKeys.has(m.metricKey)) continue;
      let keyMap = bucketMap.get(m.bucket);
      if (!keyMap) {
        keyMap = new Map<string, BucketValues>();
        bucketMap.set(m.bucket, keyMap);
      }
      if (aggregateKeys.has(m.metricKey)) {
        const existing = keyMap.get(m.metricKey);
        if (existing) {
          existing.avg += m.avg;
          existing.min += m.min;
          existing.max += m.max;
        } else {
          keyMap.set(m.metricKey, {
            avg: m.avg,
            min: m.min,
            max: m.max,
          });
        }
      } else {
        keyMap.set(m.metricKey, {
          avg: m.avg,
          min: m.min,
          max: m.max,
        });
      }
    }
    return bucketMap;
  }

  private formatLabel(bucket: string): string {
    const d = new Date(bucket);
    return d.toLocaleString('en-US', {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      hour12: false,
    });
  }

  private initChartsFromCanvases(): void {
    const canvases = this.chartCanvases();
    if (!canvases.length) return;

    const groups = this.activeGroups();

    for (const canvas of canvases) {
      const el = canvas.nativeElement;
      const chartId = el.getAttribute('data-chart-id');
      if (!chartId || this.charts.has(chartId)) continue;

      const group = groups.find((g) => g.id === chartId);
      if (!group) continue;

      const datasets: ChartDataset[] = [];
      for (const ds of group.datasets) {
        datasets.push({
          label: `${ds.label} max`,
          data: [],
          borderColor: 'transparent',
          backgroundColor: `${ds.color}30`,
          fill: '+1',
          tension: 0.3,
          pointRadius: 0,
          borderWidth: 0,
        });
        datasets.push({
          label: `${ds.label} min`,
          data: [],
          borderColor: 'transparent',
          backgroundColor: 'transparent',
          fill: false,
          tension: 0.3,
          pointRadius: 0,
          borderWidth: 0,
        });
        datasets.push({
          label: ds.label,
          data: [],
          borderColor: ds.color,
          backgroundColor: `${ds.color}33`,
          fill: false,
          tension: 0.3,
          pointRadius: 0,
          borderWidth: 2,
        });
      }

      const config: ChartConfiguration = {
        type: 'line',
        data: { labels: [], datasets },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          animation: false,
          scales: {
            x: {
              display: true,
              grid: {
                color: this.getCssVar('--vzh-chart-grid'),
              },
              ticks: {
                color: this.getCssVar('--vzh-chart-tick'),
                maxTicksLimit: 10,
              },
            },
            y: {
              display: true,
              suggestedMin: group.yAxis?.suggestedMin,
              suggestedMax: group.yAxis?.suggestedMax,
              grid: {
                color: this.getCssVar('--vzh-chart-grid'),
              },
              ticks: {
                color: this.getCssVar('--vzh-chart-tick'),
              },
            },
          },
          plugins: {
            legend: {
              display: true,
              labels: {
                color: this.getCssVar('--vzh-chart-legend'),
                filter: (item) => {
                  const l = item.text ?? '';
                  return !l.endsWith(' max') && !l.endsWith(' min');
                },
              },
            },
            tooltip: {
              filter: (item) => {
                const l = item.dataset.label ?? '';
                return !l.endsWith(' max') && !l.endsWith(' min');
              },
            },
          },
        },
      };

      this.charts.set(chartId, new Chart(el, config));
    }
  }

  private updateChartTheme(): void {
    if (this.charts.size === 0) return;
    const grid = this.getCssVar('--vzh-chart-grid');
    const tick = this.getCssVar('--vzh-chart-tick');
    const legend = this.getCssVar('--vzh-chart-legend');

    for (const chart of this.charts.values()) {
      const scales = chart.options.scales ?? {};
      for (const axis of Object.values(scales)) {
        if (axis && typeof axis === 'object') {
          const a = axis as Record<string, unknown>;
          if (a['grid'] && typeof a['grid'] === 'object') {
            (a['grid'] as Record<string, unknown>)['color'] = grid;
          }
          if (a['ticks'] && typeof a['ticks'] === 'object') {
            (a['ticks'] as Record<string, unknown>)['color'] = tick;
          }
        }
      }
      const plugins = chart.options.plugins ?? {};
      const leg = plugins.legend;
      if (leg?.labels) {
        leg.labels.color = legend;
      }
      chart.update('none');
    }
  }

  private destroyCharts(): void {
    for (const chart of this.charts.values()) {
      chart.destroy();
    }
    this.charts.clear();
  }

  private getCssVar(name: string): string {
    return getComputedStyle(document.documentElement)
      .getPropertyValue(name)
      .trim();
  }
}
