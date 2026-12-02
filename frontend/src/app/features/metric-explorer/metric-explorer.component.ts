import {
  Component,
  OnDestroy,
  computed,
  effect,
  inject,
  input,
  signal,
  untracked,
} from '@angular/core';
import { HttpErrorResponse } from '@angular/common/http';
import { ActivatedRoute, Router } from '@angular/router';
import { FormsModule } from '@angular/forms';
import { Subscription, catchError, forkJoin, of } from 'rxjs';
import { TranslateModule } from '@ngx-translate/core';
import { NzButtonModule } from 'ng-zorro-antd/button';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzSelectModule } from 'ng-zorro-antd/select';
import { ClusterService } from '../../core/api/cluster.service';
import { ServerService } from '../../core/api/server.service';
import { Cluster } from '../../core/models/cluster.model';
import { MetricsRangeResponse } from '../../core/models/historical-metrics.model';
import { Server } from '../../core/models/server.model';
import { MetricCatalog } from '../../core/services/metric-catalog.service';
import { EmptyStateComponent, LoadingSpinnerComponent } from '../../shared/components';
import { ChartSeriesInput, nextColor } from './chart-config';
import { DOWNLOAD_TEXT_FILE, buildCsv, safeFileName } from './csv-export';
import { ExplorerDataset, buildDataset, seriesStats } from './explorer-series';
import {
  CUSTOM_RANGE_ID,
  DEFAULT_RANGE_ID,
  MAX_BUCKETS_PER_SERIES,
  MAX_SERIES,
  RANGE_PRESETS,
  RESOLUTIONS,
  ResolutionChoice,
  TimeWindow,
  allowedResolutions as allowedResolutionsFor,
  parseExplorerParams,
  presetDisabled,
  resolveResolution,
  toDateInput,
  toExplorerParams,
  windowFor,
} from './explorer-state';
import { ExplorerChartComponent } from './explorer-chart/explorer-chart.component';
import { MetricPickerComponent, MetricToggle } from './metric-picker/metric-picker.component';
import { SeriesRow, SeriesTableComponent } from './series-table/series-table.component';

/** Preselected when a server's first window loads and the link named no metric. */
const DEFAULT_PICK = ['cpu.total_pct', 'mem.free_pct'];

type Status = 'idle' | 'meta' | 'loading' | 'loaded' | 'error';

interface LoadedWindow extends TimeWindow {
  minutes: number;
  adjusted: boolean;
}

/**
 * VEZHA-208 S13a: the generic metric explorer. Pick a server, load a window of its history at a
 * resolution the API allows, search the metric keys the server reported in that window, overlay
 * any of them, toggle the legend, and export the visible series as CSV.
 *
 * What it can show: every key in the window's answer, grouped, labelled and unit-typed by the
 * metric catalog, an unlisted key by inference. What it cannot: the history API offers no list of
 * keys apart from an answer, so the keys are the ones the window holds (a key the server stopped
 * reporting before the window is not listed); labels are merged server-side (one series per key,
 * e.g. the mean over all network interfaces, not one per interface); and the finest resolution is
 * one minute (per-second history needs the storage tiers of slice S12).
 */
@Component({
  selector: 'app-metric-explorer',
  standalone: true,
  imports: [
    FormsModule,
    NzButtonModule,
    NzIconModule,
    NzSelectModule,
    TranslateModule,
    LoadingSpinnerComponent,
    EmptyStateComponent,
    MetricPickerComponent,
    SeriesTableComponent,
    ExplorerChartComponent,
  ],
  templateUrl: './metric-explorer.component.html',
  styleUrl: './metric-explorer.component.scss',
})
export class MetricExplorerComponent implements OnDestroy {
  private readonly serverService = inject(ServerService);
  private readonly clusterService = inject(ClusterService);
  private readonly router = inject(Router);
  private readonly route = inject(ActivatedRoute);
  private readonly catalog = inject(MetricCatalog);
  private readonly download = inject(DOWNLOAD_TEXT_FILE);

  /** Route parameters of `clusters/:clusterId/servers/:serverId/explorer`; empty on `/explorer`. */
  readonly clusterId = input('');
  readonly serverId = input('');

  protected readonly presets = RANGE_PRESETS;
  protected readonly resolutions = RESOLUTIONS;
  protected readonly customRangeId = CUSTOM_RANGE_ID;
  protected readonly maxSeries = MAX_SERIES;
  protected readonly maxBuckets = MAX_BUCKETS_PER_SERIES;

  // --- what is picked
  readonly clusters = signal<Cluster[]>([]);
  readonly servers = signal<Server[]>([]);
  readonly pickCluster = signal('');

  // --- the server and its history span
  readonly server = signal<Server | null>(null);
  readonly metricsRange = signal<MetricsRangeResponse | null>(null);
  readonly span = computed<TimeWindow | null>(() => {
    const range = this.metricsRange();
    if (!range?.earliest || !range.latest) return null;
    const from = Date.parse(range.earliest);
    const to = Date.parse(range.latest);
    return Number.isNaN(from) || Number.isNaN(to) ? null : { from, to };
  });
  /** The range call answered and the server has no history at all. */
  readonly noHistory = computed(() => this.metricsRange() !== null && this.span() === null);

  // --- range and resolution
  readonly rangeId = signal(DEFAULT_RANGE_ID);
  readonly customFrom = signal('');
  readonly customTo = signal('');
  readonly resolution = signal<ResolutionChoice>('auto');
  private readonly now = signal(Date.now());

  readonly window = computed(() =>
    windowFor(
      { id: this.rangeId(), from: this.customFrom(), to: this.customTo() },
      this.span(),
      this.now(),
    ),
  );
  readonly customInvalid = computed(
    () => this.rangeId() === CUSTOM_RANGE_ID && this.window() === null,
  );
  readonly resolved = computed(() => {
    const win = this.window();
    return win ? resolveResolution(this.resolution(), win.to - win.from) : null;
  });
  readonly allowedResolutions = computed(() => {
    const win = this.window();
    return win ? allowedResolutionsFor(win.to - win.from) : [...RESOLUTIONS];
  });
  readonly customMin = computed(() => (this.span() ? toDateInput(this.span()!.from) : ''));
  readonly customMax = computed(() => (this.span() ? toDateInput(this.span()!.to) : ''));

  // --- the loaded window
  readonly status = signal<Status>('idle');
  readonly errorKey = signal('');
  readonly dataset = signal<ExplorerDataset | null>(null);
  readonly loadedWindow = signal<LoadedWindow | null>(null);

  // --- the series
  readonly selectedKeys = signal<string[]>([]);
  readonly hiddenKeys = signal<ReadonlySet<string>>(new Set());
  readonly showBand = signal(false);
  private readonly colors = signal<ReadonlyMap<string, string>>(new Map());

  readonly availableKeys = computed(() => this.dataset()?.keys ?? []);

  readonly seriesRows = computed<SeriesRow[]>(() => {
    const dataset = this.dataset();
    const hidden = this.hiddenKeys();
    const colors = this.colors();
    return this.selectedKeys().map((key) => {
      const info = this.catalog.describe(key);
      const col = dataset?.columns.get(key);
      return {
        key,
        label: info.label,
        unitSymbol: info.unitSymbol,
        color: colors.get(key) ?? '',
        visible: !hidden.has(key),
        hasData: col !== undefined,
        stats: col ? seriesStats(col) : null,
      };
    });
  });

  /** The series drawn: selected, shown by the legend toggle, and present in the loaded window. */
  readonly chartSeries = computed<ChartSeriesInput[]>(() =>
    this.seriesRows()
      .filter((r) => r.visible && r.hasData)
      .map((r) => {
        const info = this.catalog.describe(r.key);
        return { key: r.key, unit: info.unit, unitSymbol: info.unitSymbol, color: r.color, chart: info.chart };
      }),
  );
  readonly chartKeysText = computed(() => this.chartSeries().map((s) => s.key).join(', '));

  /** Buckets per series of the loaded window, for the "N points" line. */
  readonly pointCount = computed(() => this.dataset()?.times.length ?? 0);

  private metaSub: Subscription | null = null;
  private loadSub: Subscription | null = null;

  constructor() {
    // The state of the address (range, resolution, metrics) is read once, before anything loads.
    const url = parseExplorerParams(this.route.snapshot.queryParamMap);
    this.rangeId.set(url.range.id);
    this.customFrom.set(url.range.from);
    this.customTo.set(url.range.to);
    this.resolution.set(url.resolution);
    for (const key of url.keys) this.addKey(key, false);

    this.clusterService.getAll().subscribe({
      next: (list) => this.clusters.set(list),
      error: () => this.clusters.set([]),
    });

    effect(() => {
      const cluster = this.clusterId();
      if (cluster) this.pickCluster.set(cluster);
    });
    effect(() => {
      const cluster = this.pickCluster();
      untracked(() => this.loadServers(cluster));
    });
    effect(() => {
      const cluster = this.clusterId();
      const server = this.serverId();
      untracked(() => this.openServer(cluster, server));
    });
  }

  ngOnDestroy(): void {
    this.metaSub?.unsubscribe();
    this.loadSub?.unsubscribe();
  }

  // --- the pickers

  protected onClusterPicked(clusterId: string): void {
    this.pickCluster.set(clusterId);
  }

  protected onServerPicked(serverId: string): void {
    const cluster = this.pickCluster();
    if (!cluster || !serverId) return;
    void this.router.navigate(['/clusters', cluster, 'servers', serverId, 'explorer'], {
      queryParamsHandling: 'preserve',
    });
  }

  protected serverName(server: Server): string {
    return server.name || server.hostname || server.id;
  }

  private loadServers(clusterId: string): void {
    if (!clusterId) {
      this.servers.set([]);
      return;
    }
    this.serverService.getByCluster(clusterId).subscribe({
      next: (list) => {
        // the answer of a cluster the user has left must not fill the list of the one now picked
        if (this.pickCluster() === clusterId) this.servers.set(list);
      },
      error: () => this.servers.set([]),
    });
  }

  // --- the server and its history

  private openServer(clusterId: string, serverId: string): void {
    this.metaSub?.unsubscribe();
    this.loadSub?.unsubscribe();
    this.server.set(null);
    this.metricsRange.set(null);
    this.dataset.set(null);
    this.loadedWindow.set(null);
    this.errorKey.set('');
    this.hiddenKeys.set(new Set());
    if (!clusterId || !serverId) {
      this.status.set('idle');
      return;
    }
    this.status.set('meta');
    this.metaSub = forkJoin({
      server: this.serverService.getById(clusterId, serverId),
      // The range is an aid, not a gate: without it the presets count back from now.
      range: this.serverService.getMetricsRange(clusterId, serverId).pipe(catchError(() => of(null))),
    }).subscribe({
      next: ({ server, range }) => {
        this.server.set(server);
        this.metricsRange.set(range);
        this.fitRangeToSpan();
        // no history, or a custom range from a link that the history does not cover: nothing to
        // load, and the page says why
        if (this.noHistory() || this.window() === null) {
          this.status.set('loaded');
          return;
        }
        this.load();
      },
      error: (err: unknown) => {
        this.errorKey.set(this.errorKeyFor(err, 'explorer.errorServer'));
        this.status.set('error');
      },
    });
  }

  /** A preset the history cannot fill is replaced: the longest one that fits, else the whole span. */
  private fitRangeToSpan(): void {
    const span = this.span();
    if (!span) return;
    if (this.customFrom() === '' || this.customTo() === '') {
      this.customFrom.set(toDateInput(span.from));
      this.customTo.set(toDateInput(span.to));
    }
    const id = this.rangeId();
    const preset = RANGE_PRESETS.find((p) => p.id === id);
    if (!preset || !presetDisabled(preset.hours, span)) return;
    const fits = [...RANGE_PRESETS].reverse().find((p) => !presetDisabled(p.hours, span));
    if (fits) {
      this.rangeId.set(fits.id);
    } else {
      this.rangeId.set(CUSTOM_RANGE_ID);
      this.customFrom.set(toDateInput(span.from));
      this.customTo.set(toDateInput(span.to));
    }
  }

  protected presetDisabled(hours: number): boolean {
    return presetDisabled(hours, this.span());
  }

  protected onRange(id: string): void {
    this.rangeId.set(id);
  }

  protected onResolution(choice: ResolutionChoice): void {
    this.resolution.set(choice);
  }

  protected onCustomFrom(event: Event): void {
    this.customFrom.set(this.clampDay((event.target as HTMLInputElement).value));
  }

  protected onCustomTo(event: Event): void {
    this.customTo.set(this.clampDay((event.target as HTMLInputElement).value));
  }

  /** A day outside the history is pulled back to the nearer bound; an empty one stays empty. */
  private clampDay(value: string): string {
    if (!value) return '';
    const min = this.customMin();
    const max = this.customMax();
    if (min && value < min) return min;
    if (max && value > max) return max;
    return value;
  }

  protected resolutionDisabled(minutes: number): boolean {
    return !this.allowedResolutions().includes(minutes);
  }

  /** Loads the chosen window at the resolution the range allows. */
  load(): void {
    const cluster = this.clusterId();
    const server = this.serverId();
    this.now.set(Date.now());
    const win = this.window();
    const res = this.resolved();
    if (!cluster || !server || !win || !res) return;
    this.loadSub?.unsubscribe();
    this.status.set('loading');
    this.errorKey.set('');
    this.loadSub = this.serverService
      .getHistoricalMetrics(
        cluster,
        server,
        res.minutes,
        new Date(win.from).toISOString(),
        new Date(win.to).toISOString(),
      )
      .subscribe({
        next: (response) => {
          this.dataset.set(buildDataset(response.hostMetrics ?? []));
          this.loadedWindow.set({ ...win, minutes: res.minutes, adjusted: res.adjusted });
          this.status.set('loaded');
          this.ensureDefaultSelection();
          this.syncUrl();
        },
        error: (err: unknown) => {
          this.dataset.set(null);
          this.loadedWindow.set(null);
          this.errorKey.set(this.errorKeyFor(err, 'explorer.errorLoad'));
          this.status.set('error');
        },
      });
  }

  /** Retries what failed: the server's details when they never arrived, else the window. */
  retry(): void {
    if (this.server() === null) this.openServer(this.clusterId(), this.serverId());
    else this.load();
  }

  private errorKeyFor(err: unknown, fallback: string): string {
    if (err instanceof HttpErrorResponse) {
      if (err.status === 401 || err.status === 403) return 'explorer.errorForbidden';
      if (err.status === 404) return 'explorer.errorNotFound';
      if (err.status === 0) return 'explorer.errorNetwork';
    }
    return fallback;
  }

  // --- the series

  private colorOf(key: string): string | undefined {
    return this.colors().get(key);
  }

  private addKey(key: string, sync = true): void {
    const selected = this.selectedKeys();
    if (selected.includes(key) || selected.length >= MAX_SERIES) return;
    const used = new Set(selected.map((k) => this.colorOf(k)).filter((c): c is string => !!c));
    this.colors.update((m) => new Map(m).set(key, nextColor(used)));
    this.selectedKeys.set([...selected, key]);
    if (sync) this.syncUrl();
  }

  private removeKey(key: string): void {
    if (!this.selectedKeys().includes(key)) return;
    this.selectedKeys.update((list) => list.filter((k) => k !== key));
    this.colors.update((m) => {
      const next = new Map(m);
      next.delete(key);
      return next;
    });
    this.hiddenKeys.update((set) => {
      const next = new Set(set);
      next.delete(key);
      return next;
    });
    this.syncUrl();
  }

  protected onToggleKey(toggle: MetricToggle): void {
    if (toggle.checked) this.addKey(toggle.key);
    else this.removeKey(toggle.key);
  }

  protected onRemoveKey(key: string): void {
    this.removeKey(key);
  }

  protected onClearKeys(): void {
    this.selectedKeys.set([]);
    this.colors.set(new Map());
    this.hiddenKeys.set(new Set());
    this.syncUrl();
  }

  /** The legend toggle: hides or shows a series without deselecting it. */
  protected onToggleVisible(key: string): void {
    this.hiddenKeys.update((set) => {
      const next = new Set(set);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }

  protected onBand(event: Event): void {
    this.showBand.set((event.target as HTMLInputElement).checked);
  }

  /** A first window with no metric chosen starts with CPU and memory, or the first key it has. */
  private ensureDefaultSelection(): void {
    if (this.selectedKeys().length > 0) return;
    const keys = this.availableKeys();
    const picks = DEFAULT_PICK.filter((k) => keys.includes(k));
    for (const key of picks.length > 0 ? picks : keys.slice(0, 1)) this.addKey(key, false);
  }

  // --- export and address

  protected exportCsv(): void {
    const dataset = this.dataset();
    const keys = this.chartSeries().map((s) => s.key);
    const win = this.loadedWindow();
    if (!dataset || keys.length === 0 || !win) return;
    const server = this.server();
    const label = server ? server.name || server.hostname : 'server';
    const day = (ms: number): string => new Date(ms).toISOString().slice(0, 10);
    this.download(
      safeFileName(`vezha-${label}-${day(win.from)}_${day(win.to)}`, 'csv'),
      buildCsv(dataset, keys),
    );
  }

  /** The address carries the range, the resolution and the metrics (501.2.5); a default is left out. */
  private syncUrl(): void {
    const params = toExplorerParams({
      range: { id: this.rangeId(), from: this.customFrom(), to: this.customTo() },
      resolution: this.resolution(),
      keys: this.selectedKeys(),
    });
    void this.router.navigate([], {
      relativeTo: this.route,
      queryParams: params,
      queryParamsHandling: 'merge',
      replaceUrl: true,
    });
  }
}
