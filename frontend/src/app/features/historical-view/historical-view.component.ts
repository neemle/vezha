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
} from '@angular/core';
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
import { ThemeService } from '../../core/services/theme.service';
import { Server } from '../../core/models/server.model';
import {
  ChartGroupDef,
  resolveChartGroups,
} from '../../core/models/chart-groups';
import {
  HistoricalHostMetricDto,
  HistoricalMetricsResponse,
} from '../../core/models/historical-metrics.model';

Chart.register(...registerables, Filler);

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

  selectedInterval = 1;
  selectedTimeRange = 1;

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
  private accumulatedMetrics: HistoricalHostMetricDto[] = [];

  constructor() {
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

  ngOnDestroy(): void {
    this.closeEventSource();
    this.destroyCharts();
  }

  loadData(): void {
    this.closeEventSource();
    this.fetching.set(true);
    this.noData.set(false);
    this.incomplete.set(false);
    this.chartsReady.set(false);
    this.loadProgress.set(0);
    this.destroyCharts();
    this.accumulatedMetrics = [];

    const token = this.authService.getAccessToken();
    if (!token) {
      this.errorMessage.set('Not authenticated');
      this.fetching.set(false);
      return;
    }

    const params = new URLSearchParams({
      intervalMinutes: this.selectedInterval.toString(),
      token,
    });
    const url = `/api/clusters/${this.clusterId()}/servers/${this.serverId()}/historical-metrics-stream?${params.toString()}`;

    this.eventSource = new EventSource(url);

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
          this.accumulatedMetrics.push(...data.metrics);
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
              resolveChartGroups(cluster.selectedCharts).filter(
                (g) => g.chartType !== 'bar',
              ),
            );
          },
          error: () => {
            this.activeGroups.set(
              resolveChartGroups(null).filter(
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
