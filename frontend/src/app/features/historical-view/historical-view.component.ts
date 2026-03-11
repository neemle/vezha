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
import { NzDatePickerModule } from 'ng-zorro-antd/date-picker';
import { NzSelectModule } from 'ng-zorro-antd/select';
import { HttpErrorResponse } from '@angular/common/http';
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

interface IntervalOption {
  label: string;
  value: number;
}

interface BucketValues {
  avg: number;
  min: number;
  max: number;
}

@Component({
  selector: 'app-historical-view',
  standalone: true,
  imports: [
    FormsModule,
    NzCardModule,
    NzButtonModule,
    NzIconModule,
    NzDatePickerModule,
    NzSelectModule,
    LoadingSpinnerComponent,
    EmptyStateComponent,
  ],
  templateUrl: './historical-view.component.html',
  styleUrl: './historical-view.component.scss',
})
export class HistoricalViewComponent implements OnInit, OnDestroy {
  private readonly serverService = inject(ServerService);
  private readonly clusterService = inject(ClusterService);
  private readonly themeService = inject(ThemeService);

  readonly serverId = input.required<string>();
  readonly chartCanvases =
    viewChildren<ElementRef<HTMLCanvasElement>>('chartCanvas');

  readonly server = signal<Server | null>(null);
  readonly loading = signal(false);
  readonly errorMessage = signal('');
  readonly fetching = signal(false);
  readonly noData = signal(false);
  readonly chartsReady = signal(false);
  readonly activeGroups = signal<ChartGroupDef[]>([]);

  dateRange: Date[] = [];
  selectedInterval = 5;
  metricsEarliest: Date | null = null;
  metricsLatest: Date | null = null;

  readonly intervalOptions: IntervalOption[] = [
    { label: '1 minute', value: 1 },
    { label: '5 minutes', value: 5 },
    { label: '15 minutes', value: 15 },
    { label: '30 minutes', value: 30 },
    { label: '1 hour', value: 60 },
  ];

  disabledDate = (current: Date): boolean => {
    if (!this.metricsEarliest || !this.metricsLatest) return false;
    const startOfDay = new Date(
      current.getFullYear(),
      current.getMonth(),
      current.getDate(),
    );
    const earliestDay = new Date(
      this.metricsEarliest.getFullYear(),
      this.metricsEarliest.getMonth(),
      this.metricsEarliest.getDate(),
    );
    const latestDay = new Date(
      this.metricsLatest.getFullYear(),
      this.metricsLatest.getMonth(),
      this.metricsLatest.getDate(),
    );
    return startOfDay < earliestDay || startOfDay > latestDay;
  };

  private charts = new Map<string, Chart>();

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
    const now = new Date();
    const oneHourAgo = new Date(now.getTime() - 3600_000);
    this.dateRange = [oneHourAgo, now];
    this.loadServer();
  }

  ngOnDestroy(): void {
    this.destroyCharts();
  }

  loadData(): void {
    if (this.dateRange.length < 2) return;

    const from = this.dateRange[0].toISOString();
    const to = this.dateRange[1].toISOString();

    this.fetching.set(true);
    this.noData.set(false);
    this.chartsReady.set(false);
    this.destroyCharts();

    this.serverService
      .getHistoricalMetrics(
        this.serverId(),
        from,
        to,
        this.selectedInterval,
      )
      .subscribe({
        next: (resp) => {
          this.fetching.set(false);
          if (!resp.hostMetrics || resp.hostMetrics.length === 0) {
            this.noData.set(true);
            return;
          }
          this.chartsReady.set(true);
          setTimeout(() => this.populateCharts(resp), 0);
        },
        error: (err: unknown) => {
          this.fetching.set(false);
          if (err instanceof HttpErrorResponse) {
            this.errorMessage.set(
              `Failed to load metrics: ${err.error?.error ?? err.statusText}`,
            );
          } else {
            this.errorMessage.set('Failed to load historical metrics.');
          }
        },
      });
  }

  private loadServer(): void {
    this.loading.set(true);
    this.errorMessage.set('');

    this.serverService.getById(this.serverId()).subscribe({
      next: (server) => {
        this.server.set(server);
        this.loading.set(false);
        this.loadMetricsRange();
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

  private loadMetricsRange(): void {
    this.serverService.getMetricsRange(this.serverId()).subscribe({
      next: (range) => {
        if (range.earliest) {
          this.metricsEarliest = new Date(range.earliest);
        }
        if (range.latest) {
          this.metricsLatest = new Date(range.latest);
        }
      },
    });
  }

  private populateCharts(resp: HistoricalMetricsResponse): void {
    this.initChartsFromCanvases();

    const isMultiDay = this.isMultiDayRange();

    for (const group of this.activeGroups()) {
      const chart = this.charts.get(group.id);
      if (!chart) continue;

      const bucketMap = this.buildBucketMap(
        resp.hostMetrics,
        group,
      );
      const sortedBuckets = [...bucketMap.keys()].sort();
      const labels = sortedBuckets.map((b) =>
        this.formatBucketLabel(b, isMultiDay),
      );

      chart.data.labels = labels;

      let dsIdx = 0;
      for (const dsDef of group.datasets) {
        const key = dsDef.metricKey;
        const avgData = sortedBuckets.map(
          (b) => bucketMap.get(b)?.get(key)?.avg ?? 0,
        );
        const minData = sortedBuckets.map(
          (b) => bucketMap.get(b)?.get(key)?.min ?? 0,
        );
        const maxData = sortedBuckets.map(
          (b) => bucketMap.get(b)?.get(key)?.max ?? 0,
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

  private isMultiDayRange(): boolean {
    if (this.dateRange.length < 2) return false;
    const from = this.dateRange[0];
    const to = this.dateRange[1];
    return (
      from.getFullYear() !== to.getFullYear() ||
      from.getMonth() !== to.getMonth() ||
      from.getDate() !== to.getDate()
    );
  }

  private formatBucketLabel(
    bucket: string,
    multiDay: boolean,
  ): string {
    const d = new Date(bucket);
    if (multiDay) {
      return d.toLocaleString('en-US', {
        month: 'short',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
        hour12: false,
      });
    }
    return d.toLocaleTimeString('en-US', { hour12: false });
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
          backgroundColor: `${ds.color}22`,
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
          label: `${ds.label} avg`,
          data: [],
          borderColor: ds.color,
          backgroundColor: `${ds.color}33`,
          fill: false,
          tension: 0.3,
          pointRadius: 1,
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
                  return item.text?.endsWith(' avg') ?? true;
                },
              },
            },
            tooltip: {
              filter: (item) => {
                return item.dataset.label?.endsWith(' avg') ?? true;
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
            (a['grid'] as Record<string, unknown>)['color'] =
              grid;
          }
          if (a['ticks'] && typeof a['ticks'] === 'object') {
            (a['ticks'] as Record<string, unknown>)['color'] =
              tick;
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
