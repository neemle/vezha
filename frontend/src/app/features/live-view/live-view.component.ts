import {
  Component,
  inject,
  signal,
  OnInit,
  OnDestroy,
  input,
  ElementRef,
  AfterViewInit,
  NgZone,
  viewChildren,
} from '@angular/core';
import { MatCardModule } from '@angular/material/card';
import { MatButtonModule } from '@angular/material/button';
import { MatIconModule } from '@angular/material/icon';
import { MatChipsModule } from '@angular/material/chips';
import { HttpErrorResponse } from '@angular/common/http';
import { Chart, ChartConfiguration, ChartDataset, registerables } from 'chart.js';
import { LoadingSpinnerComponent } from '../../shared/components/loading-spinner.component';
import { EmptyStateComponent } from '../../shared/components/empty-state.component';
import { ServerService } from '../../core/api/server.service';
import { ClusterService } from '../../core/api/cluster.service';
import { AuthService } from '../../core/auth/auth.service';
import { Server } from '../../core/models/server.model';
import { ChartGroupDef, resolveChartGroups } from '../../core/models/chart-groups';

Chart.register(...registerables);

// Palette for dynamically discovered cores
const CORE_COLORS = [
  '#4dd0e1', '#ff7043', '#66bb6a', '#ab47bc',
  '#ffa726', '#42a5f5', '#ec407a', '#26a69a',
  '#8d6e63', '#78909c', '#d4e157', '#29b6f6',
  '#ef5350', '#5c6bc0', '#9ccc65', '#ffca28',
];

interface MetricPoint {
  key: string;
  labels: Record<string, string> | null;
  value: number;
}

interface TelemetryEvent {
  seq: number;
  timestamp: string;
  metrics: MetricPoint[];
}

@Component({
  selector: 'app-live-view',
  standalone: true,
  imports: [
    MatCardModule,
    MatButtonModule,
    MatIconModule,
    MatChipsModule,
    LoadingSpinnerComponent,
    EmptyStateComponent,
  ],
  template: `
    <div class="page-container">
      @if (loading()) {
        <app-loading-spinner message="Loading server info..." />
      } @else if (errorMessage()) {
        <div class="error-message">{{ errorMessage() }}</div>
      } @else if (server()) {
        <div class="page-header">
          <h1>Live View: {{ server()!.name || server()!.hostname }}</h1>
          <mat-chip-set>
            <mat-chip [class.online]="connected()" [class.offline]="!connected()">
              {{ connected() ? 'Live' : 'Connecting...' }}
            </mat-chip>
            <mat-chip [class.active]="server()!.ingestMode === 'Active'"
                      [class.ignore]="server()!.ingestMode !== 'Active'">
              {{ server()!.ingestMode }}
            </mat-chip>
          </mat-chip-set>
        </div>

        @if (server()!.ingestMode !== 'Active') {
          <app-empty-state
            icon="pause_circle"
            title="Ingest is not active"
            message="This server is not actively ingesting telemetry. Live view data is unavailable." />
        } @else {
          <div class="charts-grid">
            @for (group of activeGroups(); track group.id) {
              <mat-card class="chart-card">
                <mat-card-header>
                  <mat-card-title>{{ group.title }}</mat-card-title>
                </mat-card-header>
                <mat-card-content>
                  <div class="chart-container">
                    <canvas [attr.data-chart-id]="group.id" #chartCanvas></canvas>
                  </div>
                </mat-card-content>
              </mat-card>
            }
          </div>
        }
      }
    </div>
  `,
  styles: `
    .charts-grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(500px, 1fr));
      gap: 16px;
    }

    .chart-card {
      padding: 8px;
    }

    .chart-container {
      position: relative;
      height: 250px;
      margin-top: 8px;
    }

    .online {
      --mdc-chip-label-text-color: #4caf50;
    }

    .offline {
      --mdc-chip-label-text-color: #ff9800;
    }

    .active {
      --mdc-chip-label-text-color: #4caf50;
    }

    .ignore {
      --mdc-chip-label-text-color: #ff9800;
    }
  `,
})
export class LiveViewComponent implements OnInit, AfterViewInit, OnDestroy {
  private readonly serverService = inject(ServerService);
  private readonly clusterService = inject(ClusterService);
  private readonly authService = inject(AuthService);
  private readonly zone = inject(NgZone);

  readonly serverId = input.required<string>();

  readonly chartCanvases = viewChildren<ElementRef<HTMLCanvasElement>>('chartCanvas');

  readonly server = signal<Server | null>(null);
  readonly loading = signal(false);
  readonly errorMessage = signal('');
  readonly connected = signal(false);
  readonly activeGroups = signal<ChartGroupDef[]>([]);
  readonly maxPoints = signal(600);

  private charts = new Map<string, Chart>();
  private eventSource: EventSource | null = null;
  private chartsReady = false;
  /** Tracks discovered cpu core indices for cpu_cores group */
  private knownCores = new Set<string>();

  ngOnInit(): void {
    this.loadServer();
  }

  ngAfterViewInit(): void {
    this.initCharts();
  }

  ngOnDestroy(): void {
    this.eventSource?.close();
    for (const chart of this.charts.values()) {
      chart.destroy();
    }
    this.charts.clear();
  }

  private loadServer(): void {
    this.loading.set(true);
    this.errorMessage.set('');

    this.serverService.getById(this.serverId()).subscribe({
      next: (server) => {
        this.server.set(server);
        this.loading.set(false);

        // Fetch cluster to get selectedCharts and offlineThresholdSeconds
        this.clusterService.getById(server.clusterId).subscribe({
          next: (cluster) => {
            this.maxPoints.set(10 * cluster.offlineThresholdSeconds);
            this.activeGroups.set(resolveChartGroups(cluster.selectedCharts));

            setTimeout(() => {
              this.initCharts();
              if (server.ingestMode === 'Active') {
                this.connectSSE();
              }
            }, 0);
          },
          error: () => {
            // Fallback to defaults if cluster fetch fails
            this.activeGroups.set(resolveChartGroups(null));
            setTimeout(() => {
              this.initCharts();
              if (server.ingestMode === 'Active') {
                this.connectSSE();
              }
            }, 0);
          },
        });
      },
      error: (err: unknown) => {
        this.loading.set(false);
        if (err instanceof HttpErrorResponse) {
          this.errorMessage.set(`Failed to load server: ${err.statusText}`);
        } else {
          this.errorMessage.set('Failed to load server.');
        }
      },
    });
  }

  private connectSSE(): void {
    const token = this.authService.getAccessToken();
    if (!token) return;

    const url = `/api/servers/${this.serverId()}/live-telemetry?token=${encodeURIComponent(token)}`;
    this.eventSource = new EventSource(url);

    this.eventSource.onopen = () => {
      this.zone.run(() => this.connected.set(true));
    };

    this.eventSource.onmessage = (event: MessageEvent) => {
      const data = JSON.parse(event.data as string) as TelemetryEvent;
      this.zone.run(() => this.pushTelemetry(data));
    };

    this.eventSource.onerror = () => {
      this.zone.run(() => this.connected.set(false));
    };
  }

  private pushTelemetry(event: TelemetryEvent): void {
    if (!this.chartsReady) return;

    const time = new Date(event.timestamp);
    const label = time.toLocaleTimeString('en-US', { hour12: false });
    const max = this.maxPoints();

    // Pre-aggregate metrics: for each metricKey, collect values (aggregate=sum, else last)
    const aggregated = new Map<string, number>();
    // For cpu_cores: collect per-core values keyed by "cpu.core_pct:<core_index>"
    const coreValues = new Map<string, number>();

    for (const m of event.metrics) {
      if (m.key === 'cpu.core_pct' && m.labels) {
        const coreId = m.labels['core'] ?? m.labels['cpu'] ?? '0';
        coreValues.set(coreId, m.value);
        continue;
      }
      const current = aggregated.get(m.key);
      if (current !== undefined) {
        aggregated.set(m.key, current + m.value);
      } else {
        aggregated.set(m.key, m.value);
      }
    }

    for (const group of this.activeGroups()) {
      const chart = this.charts.get(group.id);
      if (!chart) continue;

      if (group.id === 'cpu_cores') {
        this.pushCpuCores(chart, label, coreValues, max);
        continue;
      }

      const values: number[] = group.datasets.map(ds => aggregated.get(ds.metricKey) ?? 0);

      chart.data.labels!.push(label);
      for (let i = 0; i < values.length; i++) {
        chart.data.datasets[i].data.push(values[i]);
      }

      while (chart.data.labels!.length > max) {
        chart.data.labels!.shift();
        for (const ds of chart.data.datasets) {
          (ds.data as number[]).shift();
        }
      }

      chart.update('none');
    }
  }

  private pushCpuCores(chart: Chart, label: string, coreValues: Map<string, number>, max: number): void {
    // Discover new cores dynamically
    for (const coreId of coreValues.keys()) {
      if (!this.knownCores.has(coreId)) {
        this.knownCores.add(coreId);
        const colorIdx = chart.data.datasets.length % CORE_COLORS.length;
        chart.data.datasets.push({
          label: `Core ${coreId}`,
          data: new Array(chart.data.labels!.length).fill(null),
          borderColor: CORE_COLORS[colorIdx],
          backgroundColor: `${CORE_COLORS[colorIdx]}33`,
          fill: false,
          tension: 0.3,
          pointRadius: 0,
        } as ChartDataset);
      }
    }

    chart.data.labels!.push(label);
    for (const ds of chart.data.datasets) {
      const coreId = (ds.label as string).replace('Core ', '');
      (ds.data as (number | null)[]).push(coreValues.get(coreId) ?? null);
    }

    while (chart.data.labels!.length > max) {
      chart.data.labels!.shift();
      for (const ds of chart.data.datasets) {
        (ds.data as (number | null)[]).shift();
      }
    }

    chart.update('none');
  }

  private initCharts(): void {
    const canvases = this.chartCanvases();
    if (!canvases.length) return;

    const groups = this.activeGroups();

    for (const canvas of canvases) {
      const el = canvas.nativeElement;
      const chartId = el.getAttribute('data-chart-id');
      if (!chartId || this.charts.has(chartId)) continue;

      const group = groups.find(g => g.id === chartId);
      if (!group) continue;

      // cpu_cores starts with no datasets; they're added dynamically
      const datasets: ChartDataset[] = group.id === 'cpu_cores'
        ? []
        : group.datasets.map(ds => ({
            label: ds.label,
            data: [],
            borderColor: ds.color,
            backgroundColor: `${ds.color}33`,
            fill: group.fill ?? false,
            tension: 0.3,
            pointRadius: 0,
          }));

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
              grid: { color: 'rgba(255,255,255,0.05)' },
              ticks: { color: 'rgba(255,255,255,0.5)', maxTicksLimit: 8 },
            },
            y: {
              display: true,
              suggestedMin: group.yAxis?.suggestedMin,
              suggestedMax: group.yAxis?.suggestedMax,
              grid: { color: 'rgba(255,255,255,0.05)' },
              ticks: { color: 'rgba(255,255,255,0.5)' },
            },
          },
          plugins: {
            legend: { labels: { color: 'rgba(255,255,255,0.7)' } },
          },
        },
      };

      this.charts.set(chartId, new Chart(el, config));
    }

    if (this.charts.size === groups.length) {
      this.chartsReady = true;
    }
  }
}
