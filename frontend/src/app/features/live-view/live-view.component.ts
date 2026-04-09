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
  effect,
} from '@angular/core';
import { NzCardModule } from 'ng-zorro-antd/card';
import { NzButtonModule } from 'ng-zorro-antd/button';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzTagModule } from 'ng-zorro-antd/tag';
import { HttpErrorResponse } from '@angular/common/http';
import { TranslateModule } from '@ngx-translate/core';
import { Chart, ChartConfiguration, ChartDataset, registerables } from 'chart.js';
import { LoadingSpinnerComponent } from '../../shared/components';
import { EmptyStateComponent } from '../../shared/components';
import { ServerService } from '../../core/api/server.service';
import { ClusterService } from '../../core/api/cluster.service';
import { AuthService } from '../../core/auth/auth.service';
import { ThemeService } from '../../core/services/theme.service';
import { Server } from '../../core/models/server.model';
import { ChartGroupDef, resolveChartGroups } from '../../core/models/chart-groups';

Chart.register(...registerables);

// Palette for dynamically discovered cores
function generateCoreColors(count: number): string[] {
  const colors: string[] = [];
  for (let i = 0; i < count; i++) {
    const hue = (i * 137.508) % 360; // golden angle for max separation
    colors.push(`hsl(${hue}, 70%, 55%)`);
  }
  return colors;
}
const CORE_COLORS = generateCoreColors(128);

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

interface SslCertEntry {
  subject: string;
  days: number;
  path: string;
  issuer: string;
}

@Component({
  selector: 'app-live-view',
  standalone: true,
  imports: [
    NzCardModule,
    NzButtonModule,
    NzIconModule,
    NzTagModule,
    TranslateModule,
    LoadingSpinnerComponent,
    EmptyStateComponent,
  ],
  templateUrl: './live-view.component.html',
  styleUrl: './live-view.component.scss',
})
export class LiveViewComponent implements OnInit, AfterViewInit, OnDestroy {
  private readonly serverService = inject(ServerService);
  private readonly clusterService = inject(ClusterService);
  private readonly authService = inject(AuthService);
  private readonly themeService = inject(ThemeService);
  private readonly zone = inject(NgZone);

  readonly clusterId = input.required<string>();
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

  constructor() {
    effect(() => {
      this.themeService.resolved();
      this.updateChartTheme();
    });

    // Watch for canvas elements becoming available after Angular renders
    effect(() => {
      const canvases = this.chartCanvases();
      if (canvases.length > 0 && !this.chartsReady) {
        this.initCharts();
      }
    });
  }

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

    this.serverService.getById(this.clusterId(), this.serverId()).subscribe({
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

    const url = `/api/clusters/${this.clusterId()}/servers/${this.serverId()}/live-telemetry?token=${encodeURIComponent(token)}`;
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
    if (isNaN(time.getTime())) return; // skip events with invalid timestamps
    const label = time.toLocaleTimeString('en-US', { hour12: false });
    const max = this.maxPoints();

    // Pre-aggregate metrics: for each metricKey, collect values (aggregate=sum, else last)
    const aggregated = new Map<string, number>();
    // For cpu_cores: collect per-core values keyed by "cpu.core_pct:<core_index>"
    const coreValues = new Map<string, number>();

    // Collect SSL cert entries from labeled metrics
    const sslCerts: SslCertEntry[] = [];

    for (const m of event.metrics) {
      if (m.key === 'cpu.core_pct' && m.labels) {
        const coreId = m.labels['core'] ?? m.labels['cpu'] ?? '0';
        coreValues.set(coreId, m.value);
        continue;
      }
      if (m.key === 'ssl.days_until_expiry' && m.labels) {
        sslCerts.push({
          subject: m.labels['subject'] ?? m.labels['path'] ?? 'Unknown',
          days: m.value,
          path: m.labels['path'] ?? '',
          issuer: m.labels['issuer'] ?? '',
        });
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

      if (group.id === 'ssl') {
        this.pushSslCerts(chart, sslCerts);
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

  private pushSslCerts(chart: Chart, certs: SslCertEntry[]): void {
    if (certs.length === 0) return;

    // Sort by days ascending so most urgent certs appear at top
    certs.sort((a, b) => a.days - b.days);

    const labels = certs.map(c => c.subject);
    const values = certs.map(c => c.days);
    const colors = certs.map(c => {
      if (c.days < 7) return '#f44336';   // red — critical
      if (c.days < 30) return '#ff9800';  // orange — warning
      return '#66bb6a';                    // green — healthy
    });

    chart.data.labels = labels;
    const ds = chart.data.datasets[0];
    ds.data = values;
    (ds as unknown as Record<string, unknown>)['backgroundColor'] = colors;
    (ds as unknown as Record<string, unknown>)['borderColor'] = colors;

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

      const isBar = group.chartType === 'bar';

      // cpu_cores starts with no datasets; they're added dynamically
      // bar charts (SSL) start with one dataset, populated per-tick
      const datasets: ChartDataset[] = group.id === 'cpu_cores'
        ? []
        : isBar
          ? [{
              label: group.datasets[0]?.label ?? '',
              data: [],
              backgroundColor: [],
              borderColor: [],
              borderWidth: 1,
            }]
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
        type: isBar ? 'bar' : 'line',
        data: { labels: [], datasets },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          animation: false,
          indexAxis: isBar ? 'y' as const : undefined,
          scales: {
            x: {
              display: true,
              grid: { color: this.getCssVar('--vzh-chart-grid') },
              ticks: {
                color: this.getCssVar('--vzh-chart-tick'),
                maxTicksLimit: isBar ? undefined : 8,
              },
            },
            y: {
              display: true,
              suggestedMin: group.yAxis?.suggestedMin,
              suggestedMax: group.yAxis?.suggestedMax,
              grid: { color: this.getCssVar('--vzh-chart-grid') },
              ticks: { color: this.getCssVar('--vzh-chart-tick') },
            },
          },
          plugins: {
            legend: {
              display: !isBar,
              labels: { color: this.getCssVar('--vzh-chart-legend') },
            },
          },
        },
      };

      this.charts.set(chartId, new Chart(el, config));
    }

    if (this.charts.size > 0 && this.charts.size === groups.length) {
      this.chartsReady = true;
    }
  }

  private updateChartTheme(): void {
    if (!this.chartsReady) return;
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

  private getCssVar(name: string): string {
    return getComputedStyle(document.documentElement)
      .getPropertyValue(name)
      .trim();
  }
}
