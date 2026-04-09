import {
  Component,
  inject,
  signal,
  OnInit,
  OnDestroy,
  input,
  ElementRef,
  AfterViewInit,
  viewChildren,
  effect,
} from '@angular/core';
import { NzCardModule } from 'ng-zorro-antd/card';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzTagModule } from 'ng-zorro-antd/tag';
import { NzDividerModule } from 'ng-zorro-antd/divider';
import { NzListModule } from 'ng-zorro-antd/list';
import { HttpErrorResponse } from '@angular/common/http';
import { TranslateModule } from '@ngx-translate/core';
import {
  Chart,
  ChartConfiguration,
  ChartDataset,
  registerables,
} from 'chart.js';
import annotationPlugin, {
  AnnotationOptions,
  AnnotationTypeRegistry,
} from 'chartjs-plugin-annotation';
import { LoadingSpinnerComponent } from '../../shared/components';
import { EmptyStateComponent } from '../../shared/components';
import { RelativeTimePipe } from '../../shared/pipes';
import { IncidentService } from '../../core/api/incident.service';
import { ClusterService } from '../../core/api/cluster.service';
import { ThemeService } from '../../core/services/theme.service';
import {
  Incident,
  IncidentEvent,
  IncidentMetricSnapshot,
} from '../../core/models/incident.model';

Chart.register(...registerables, annotationPlugin);

const SERIES_COLORS = [
  '#4dd0e1', '#ff7043', '#66bb6a', '#ab47bc',
  '#ffa726', '#42a5f5', '#ec407a', '#26a69a',
];

interface MetricSeries {
  key: string;
  labelsJson: string | null;
  displayLabel: string;
  points: { time: Date; value: number }[];
}

@Component({
  selector: 'app-incident-detail',
  standalone: true,
  imports: [
    NzCardModule,
    NzIconModule,
    NzTagModule,
    NzDividerModule,
    NzListModule,
    TranslateModule,
    LoadingSpinnerComponent,
    EmptyStateComponent,
    RelativeTimePipe,
  ],
  templateUrl: './incident-detail.component.html',
  styleUrl: './incident-detail.component.scss',
})
export class IncidentDetailComponent
  implements OnInit, AfterViewInit, OnDestroy
{
  private readonly incidentService = inject(IncidentService);
  private readonly clusterService = inject(ClusterService);
  private readonly themeService = inject(ThemeService);

  readonly clusterId = input.required<string>();
  readonly id = input.required<string>();

  readonly metricCanvases =
    viewChildren<ElementRef<HTMLCanvasElement>>('metricCanvas');

  readonly incident = signal<Incident | null>(null);
  readonly events = signal<IncidentEvent[]>([]);
  readonly metricSeries = signal<MetricSeries[]>([]);
  readonly loading = signal(false);
  readonly eventsLoading = signal(false);
  readonly metricsLoading = signal(false);
  readonly errorMessage = signal('');
  readonly clusterName = signal<string>('');

  private charts: Chart[] = [];
  private chartsReady = false;

  constructor() {
    effect(() => {
      this.themeService.resolved();
      this.updateChartTheme();
    });

    effect(() => {
      const canvases = this.metricCanvases();
      if (canvases.length > 0 && !this.chartsReady) {
        this.initCharts();
      }
    });
  }

  ngOnInit(): void {
    this.loadIncident();
    this.loadEvents();
    this.loadClusterName();
    this.loadMetricSnapshots();
  }

  ngAfterViewInit(): void {
    this.initCharts();
  }

  ngOnDestroy(): void {
    for (const chart of this.charts) {
      chart.destroy();
    }
    this.charts = [];
  }

  private loadClusterName(): void {
    this.clusterService.getById(this.clusterId()).subscribe({
      next: (cluster) => {
        this.clusterName.set(cluster.name);
      },
    });
  }

  private loadIncident(): void {
    this.loading.set(true);
    this.errorMessage.set('');

    this.incidentService.getById(this.clusterId(), this.id()).subscribe({
      next: (incident) => {
        this.incident.set(incident);
        this.loading.set(false);
      },
      error: (err: unknown) => {
        this.loading.set(false);
        if (err instanceof HttpErrorResponse) {
          this.errorMessage.set(
            `Failed to load incident: ${err.statusText}`,
          );
        } else {
          this.errorMessage.set('Failed to load incident.');
        }
      },
    });
  }

  private loadEvents(): void {
    this.eventsLoading.set(true);

    this.incidentService.getEvents(this.clusterId(), this.id()).subscribe({
      next: (events) => {
        this.events.set(events);
        this.eventsLoading.set(false);
      },
      error: () => {
        this.eventsLoading.set(false);
      },
    });
  }

  private loadMetricSnapshots(): void {
    this.metricsLoading.set(true);

    this.incidentService
      .getMetricSnapshots(this.clusterId(), this.id())
      .subscribe({
        next: (snapshots) => {
          this.metricSeries.set(this.groupSnapshots(snapshots));
          this.metricsLoading.set(false);
          setTimeout(() => this.initCharts(), 0);
        },
        error: () => {
          this.metricsLoading.set(false);
        },
      });
  }

  private groupSnapshots(
    snapshots: IncidentMetricSnapshot[],
  ): MetricSeries[] {
    const map = new Map<string, MetricSeries>();

    for (const snap of snapshots) {
      const groupKey = `${snap.metricKey}::${snap.labelsJson ?? ''}`;
      let series = map.get(groupKey);
      if (!series) {
        series = {
          key: snap.metricKey,
          labelsJson: snap.labelsJson,
          displayLabel: this.buildDisplayLabel(snap),
          points: [],
        };
        map.set(groupKey, series);
      }
      series.points.push({
        time: new Date(snap.recordedAt),
        value: snap.metricValue,
      });
    }

    return Array.from(map.values());
  }

  private buildDisplayLabel(snap: IncidentMetricSnapshot): string {
    if (!snap.labelsJson) return snap.metricKey;
    try {
      const labels = JSON.parse(snap.labelsJson) as Record<string, string>;
      const parts = Object.entries(labels)
        .map(([k, v]) => `${k}=${v}`)
        .join(', ');
      return `${snap.metricKey} {${parts}}`;
    } catch {
      return snap.metricKey;
    }
  }

  private initCharts(): void {
    const canvases = this.metricCanvases();
    if (!canvases.length) return;

    const series = this.metricSeries();
    const incident = this.incident();

    for (let i = 0; i < canvases.length && i < series.length; i++) {
      const el = canvases[i].nativeElement;
      const idx = parseInt(el.getAttribute('data-series-idx') ?? '0', 10);
      if (idx >= series.length) continue;
      if (this.charts[idx]) continue;

      const s = series[idx];
      const chart = this.createSeriesChart(el, s, incident);
      this.charts[idx] = chart;
    }

    if (this.charts.filter(Boolean).length === series.length) {
      this.chartsReady = true;
    }
  }

  private createSeriesChart(
    canvas: HTMLCanvasElement,
    series: MetricSeries,
    incident: Incident | null,
  ): Chart {
    const labels = series.points.map((p) =>
      p.time.toLocaleTimeString('en-US', { hour12: false }),
    );
    const data = series.points.map((p) => p.value);
    const colorIdx =
      this.metricSeries().indexOf(series) % SERIES_COLORS.length;
    const color = SERIES_COLORS[colorIdx];

    const datasets: ChartDataset[] = [
      {
        label: series.displayLabel,
        data,
        borderColor: color,
        backgroundColor: `${color}33`,
        fill: true,
        tension: 0.3,
        pointRadius: 1,
      },
    ];

    const annotations: Record<
      string,
      AnnotationOptions<keyof AnnotationTypeRegistry>
    > = {};

    if (incident?.startedAt) {
      const startTime = new Date(incident.startedAt);
      const startLabel = startTime.toLocaleTimeString('en-US', {
        hour12: false,
      });
      if (labels.includes(startLabel)) {
        annotations['incidentStart'] = {
          type: 'line',
          xMin: startLabel,
          xMax: startLabel,
          borderColor: '#f44336',
          borderWidth: 2,
          borderDash: [6, 3],
          label: {
            display: true,
            content: 'Incident Start',
            position: 'start',
            backgroundColor: '#f44336',
            color: '#fff',
            font: { size: 10 },
          },
        };
      }
    }

    if (incident?.endedAt) {
      const endTime = new Date(incident.endedAt);
      const endLabel = endTime.toLocaleTimeString('en-US', {
        hour12: false,
      });
      if (labels.includes(endLabel)) {
        annotations['incidentEnd'] = {
          type: 'line',
          xMin: endLabel,
          xMax: endLabel,
          borderColor: '#4caf50',
          borderWidth: 2,
          borderDash: [6, 3],
          label: {
            display: true,
            content: 'Incident End',
            position: 'start',
            backgroundColor: '#4caf50',
            color: '#fff',
            font: { size: 10 },
          },
        };
      }
    }

    const threshold = this.extractThreshold(incident);
    if (threshold !== null) {
      annotations['threshold'] = {
        type: 'line',
        yMin: threshold,
        yMax: threshold,
        borderColor: '#ff9800',
        borderWidth: 2,
        borderDash: [4, 4],
        label: {
          display: true,
          content: `Threshold: ${threshold}`,
          position: 'end',
          backgroundColor: '#ff9800',
          color: '#fff',
          font: { size: 10 },
        },
      };
    }

    const config: ChartConfiguration = {
      type: 'line',
      data: { labels, datasets },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: false,
        scales: {
          x: {
            display: true,
            grid: { color: this.getCssVar('--vzh-chart-grid') },
            ticks: {
              color: this.getCssVar('--vzh-chart-tick'),
              maxTicksLimit: 10,
            },
          },
          y: {
            display: true,
            grid: { color: this.getCssVar('--vzh-chart-grid') },
            ticks: { color: this.getCssVar('--vzh-chart-tick') },
          },
        },
        plugins: {
          legend: {
            display: true,
            labels: { color: this.getCssVar('--vzh-chart-legend') },
          },
          annotation: { annotations },
        },
      },
    };

    return new Chart(canvas, config);
  }

  private extractThreshold(incident: Incident | null): number | null {
    if (!incident?.metadataJson) return null;
    try {
      const meta = JSON.parse(incident.metadataJson) as Record<
        string,
        unknown
      >;
      if (typeof meta['threshold'] === 'number') {
        return meta['threshold'];
      }
      return null;
    } catch {
      return null;
    }
  }

  private updateChartTheme(): void {
    if (!this.chartsReady) return;
    const grid = this.getCssVar('--vzh-chart-grid');
    const tick = this.getCssVar('--vzh-chart-tick');
    const legend = this.getCssVar('--vzh-chart-legend');

    for (const chart of this.charts) {
      if (!chart) continue;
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

  private getCssVar(name: string): string {
    return getComputedStyle(document.documentElement)
      .getPropertyValue(name)
      .trim();
  }
}
