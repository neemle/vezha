import {
  Component,
  inject,
  signal,
  OnInit,
  OnDestroy,
  input,
  NgZone,
  computed,
} from '@angular/core';
import { NzCardModule } from 'ng-zorro-antd/card';
import { NzButtonModule } from 'ng-zorro-antd/button';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzTagModule } from 'ng-zorro-antd/tag';
import { NzTableModule } from 'ng-zorro-antd/table';
import { NzGridModule } from 'ng-zorro-antd/grid';
import { NzMessageService } from 'ng-zorro-antd/message';
import { HttpErrorResponse } from '@angular/common/http';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import { DecimalPipe } from '@angular/common';
import { LoadingSpinnerComponent } from '../../shared/components';
import { EmptyStateComponent } from '../../shared/components';
import { ServerService } from '../../core/api/server.service';
import { AuthService } from '../../core/auth/auth.service';
import { Server } from '../../core/models/server.model';
import {
  WebErrorIpEntry,
  WebErrorScanResult,
  WebIpEndpointRow,
  WebIpEndpointsScanResult,
  WebIpReport,
} from '../../core/models/web-forensics.model';

interface WebTopUrl {
  path: string;
  count: number;
  avgTimeMs: number;
  bytes: number;
  status: number;
}

interface WebStatsEntry {
  serverType: string;
  vhost: string;
  requestsPerMin: number;
  status2xx: number;
  status3xx: number;
  status4xx: number;
  status5xx: number;
  avgResponseTimeMs: number;
  bytesSent: number;
  topByCount: WebTopUrl[];
  topByTime: WebTopUrl[];
}

@Component({
  selector: 'app-web-stats',
  standalone: true,
  imports: [
    NzCardModule,
    NzButtonModule,
    NzIconModule,
    NzTagModule,
    NzTableModule,
    NzGridModule,
    TranslateModule,
    DecimalPipe,
    LoadingSpinnerComponent,
    EmptyStateComponent,
  ],
  templateUrl: './web-stats.component.html',
  styleUrl: './web-stats.component.scss',
})
export class WebStatsComponent implements OnInit, OnDestroy {
  private readonly serverService = inject(ServerService);
  private readonly authService = inject(AuthService);
  private readonly zone = inject(NgZone);
  private readonly message = inject(NzMessageService);
  private readonly translate = inject(TranslateService);

  readonly clusterId = input.required<string>();
  readonly serverId = input.required<string>();

  readonly server = signal<Server | null>(null);
  readonly loading = signal(false);
  readonly errorMessage = signal('');
  readonly licenseError = signal(false);
  readonly connected = signal(false);
  readonly webStats = signal<WebStatsEntry[]>([]);
  readonly reportBusy = signal(false);
  readonly reportStage = signal<'' | 'scanning' | 'collecting' | 'building'>('');
  readonly reportProgress = signal<{ done: number; total: number } | null>(null);

  readonly hasTotalLicense = computed(
    () => this.server()?.effectiveLicenseLevel === 'Total',
  );

  private eventSource: EventSource | null = null;

  ngOnInit(): void {
    this.loadServer();
  }

  ngOnDestroy(): void {
    if (this.eventSource) {
      this.eventSource.onopen = null;
      this.eventSource.onmessage = null;
      this.eventSource.onerror = null;
      this.eventSource.close();
      this.eventSource = null;
    }
  }

  get currentStats(): WebStatsEntry | null {
    const ws = this.webStats();
    return ws.length > 0 ? ws[0] : null;
  }

  get errorRate(): number {
    const s = this.currentStats;
    if (!s || s.requestsPerMin === 0) return 0;
    return ((s.status4xx + s.status5xx) / s.requestsPerMin) * 100;
  }

  statusColor(status: number): string {
    if (status >= 200 && status < 300) return 'green';
    if (status >= 300 && status < 400) return 'blue';
    if (status >= 400 && status < 500) return 'orange';
    if (status >= 500) return 'red';
    return 'default';
  }

  formatBytes(bytes: number): string {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
    return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  }

  async generateErrorReport(): Promise<void> {
    const s = this.server();
    if (!s || this.reportBusy()) return;
    this.reportBusy.set(true);
    this.reportStage.set('scanning');
    this.reportProgress.set(null);
    try {
      // ── Stage 1: walk every rotated log file and merge error-IP aggregates.
      const errorsMerged = await this.runChunkedScan<WebErrorScanResult>(
        (fileIndex) =>
          this.serverService
            .scanWebErrorsFile(s.clusterId, s.id, fileIndex, 7)
            .toPromise(),
      );
      const mergedErrors = this.mergeErrorChunks(errorsMerged);
      if (mergedErrors.ips.length === 0) {
        this.message.info(this.translate.instant('webStats.errorReportEmpty'));
        return;
      }

      // ── Stage 2: walk the same files again with the offending IP list.
      this.reportStage.set('collecting');
      this.reportProgress.set(null);
      const ips = mergedErrors.ips.map((e) => e.ip);
      const endpointChunks = await this.runChunkedScan<WebIpEndpointsScanResult>(
        (fileIndex) =>
          this.serverService
            .scanWebIpEndpointsFile(s.clusterId, s.id, ips, fileIndex, 7)
            .toPromise(),
      );
      const mergedEndpoints = this.mergeEndpointChunks(endpointChunks, ips);

      this.reportStage.set('building');
      this.reportProgress.set(null);
      await this.buildPdf(s, mergedErrors, mergedEndpoints);
    } catch (err) {
      const hint = err instanceof HttpErrorResponse && err.error?.message
        ? err.error.message
        : this.translate.instant('webStats.errorReportFailed');
      this.message.error(hint);
    } finally {
      this.reportBusy.set(false);
      this.reportStage.set('');
      this.reportProgress.set(null);
    }
  }

  /**
   * Drives the agent's chunked-scan contract: one call per rotated log file,
   * stopping when the agent sets `done: true`. Each invocation fits inside
   * the default 30s command budget so there is no special timeout to tune.
   */
  private async runChunkedScan<T extends { done: boolean; fileIndex: number; totalFiles: number }>(
    call: (fileIndex: number) => Promise<T | undefined>,
  ): Promise<T[]> {
    const out: T[] = [];
    let idx = 0;
    // Hard safety bound: a host would have to rotate logs 512 times within
    // the retention window for this to trip, which is effectively impossible.
    // It exists only so a buggy agent response can't spin forever.
    const MAX_ITER = 512;
    for (let iter = 0; iter < MAX_ITER; iter += 1) {
      const chunk = await call(idx);
      if (!chunk) break;
      out.push(chunk);
      if (chunk.totalFiles > 0) {
        this.reportProgress.set({
          done: Math.min(idx + 1, chunk.totalFiles),
          total: chunk.totalFiles,
        });
      }
      if (chunk.done) break;
      idx = chunk.fileIndex + 1;
    }
    return out;
  }

  /** Merge per-file error aggregates into a single result for the PDF cover page. */
  private mergeErrorChunks(chunks: WebErrorScanResult[]): WebErrorScanResult {
    const base: WebErrorScanResult = {
      days: chunks[0]?.days ?? 7,
      cutoff: chunks[0]?.cutoff ?? '',
      fileIndex: 0,
      totalFiles: chunks[0]?.totalFiles ?? 0,
      done: true,
      filePath: null,
      scannedLines: 0,
      errorLines: 0,
      ips: [],
    };
    const byIp = new Map<string, WebErrorIpEntry>();
    const scannedFiles: string[] = [];
    for (const chunk of chunks) {
      base.scannedLines += chunk.scannedLines;
      base.errorLines += chunk.errorLines;
      if (chunk.filePath) scannedFiles.push(chunk.filePath);
      for (const ip of chunk.ips) {
        const existing = byIp.get(ip.ip);
        if (!existing) {
          byIp.set(ip.ip, {
            ...ip,
            topStatuses: [...ip.topStatuses],
          });
          continue;
        }
        existing.total += ip.total;
        existing.count4xx += ip.count4xx;
        existing.count5xx += ip.count5xx;
        existing.firstSeen = this.minIso(existing.firstSeen, ip.firstSeen);
        existing.lastSeen = this.maxIso(existing.lastSeen, ip.lastSeen);
        existing.topStatuses = this.mergeStatusBuckets(existing.topStatuses, ip.topStatuses);
      }
    }
    const merged = Array.from(byIp.values()).sort((a, b) => b.total - a.total);
    return {
      ...base,
      ips: merged,
      // Abuse scannedFiles to surface provenance on the PDF cover without
      // changing the model shape.
      // (The PDF renderer already defends against missing values.)
      filePath: scannedFiles.slice(0, 4).join(', ') || null,
    };
  }

  private mergeEndpointChunks(
    chunks: WebIpEndpointsScanResult[],
    orderedIps: string[],
  ): WebIpEndpointsScanResult {
    const byIp = new Map<string, Map<string, WebIpEndpointRow>>();
    let scanned = 0;
    let matched = 0;
    let total = 0;
    let cutoff = '';
    let days = 7;
    for (const chunk of chunks) {
      scanned += chunk.scannedLines;
      matched += chunk.matchedLines;
      total = chunk.totalFiles;
      cutoff = chunk.cutoff;
      days = chunk.days;
      for (const report of chunk.reports) {
        let rowMap = byIp.get(report.ip);
        if (!rowMap) {
          rowMap = new Map();
          byIp.set(report.ip, rowMap);
        }
        for (const row of report.endpoints) {
          const key = `${row.method} ${row.path}`;
          const existing = rowMap.get(key);
          if (!existing) {
            rowMap.set(key, { ...row, statuses: [...row.statuses] });
            continue;
          }
          existing.count += row.count;
          existing.firstSeen = this.minIso(existing.firstSeen, row.firstSeen);
          existing.lastSeen = this.maxIso(existing.lastSeen, row.lastSeen);
          existing.statuses = this.mergeStatusBuckets(existing.statuses, row.statuses);
          existing.topStatus = existing.statuses[0]?.status ?? existing.topStatus;
        }
      }
    }
    // Preserve the order the cover page uses (offenders sorted by total hits).
    const reports: WebIpReport[] = orderedIps.map((ip) => {
      const rows = Array.from(byIp.get(ip)?.values() ?? []).sort(
        (a, b) => b.count - a.count,
      );
      return {
        ip,
        totalRequests: rows.reduce((sum, r) => sum + r.count, 0),
        endpoints: rows,
      };
    });
    return {
      days,
      cutoff,
      fileIndex: 0,
      totalFiles: total,
      done: true,
      filePath: null,
      scannedLines: scanned,
      matchedLines: matched,
      reports,
    };
  }

  private mergeStatusBuckets(
    a: { status: number; count: number }[],
    b: { status: number; count: number }[],
  ): { status: number; count: number }[] {
    const map = new Map<number, number>();
    for (const s of a) map.set(s.status, (map.get(s.status) ?? 0) + s.count);
    for (const s of b) map.set(s.status, (map.get(s.status) ?? 0) + s.count);
    return Array.from(map, ([status, count]) => ({ status, count })).sort(
      (x, y) => y.count - x.count,
    );
  }

  private minIso(a: string | null, b: string | null): string | null {
    if (!a) return b;
    if (!b) return a;
    return a <= b ? a : b;
  }

  private maxIso(a: string | null, b: string | null): string | null {
    if (!a) return b;
    if (!b) return a;
    return a >= b ? a : b;
  }

  private async buildPdf(
    server: Server,
    errors: WebErrorScanResult,
    endpoints: WebIpEndpointsScanResult,
  ): Promise<void> {
    // Lazy-load so the PDF bundle stays out of the initial page chunk.
    const [{ jsPDF }, autoTableModule] = await Promise.all([
      import('jspdf'),
      import('jspdf-autotable'),
    ]);
    const autoTable = (autoTableModule as unknown as {
      default: (doc: unknown, opts: unknown) => void;
    }).default;

    const doc = new jsPDF({ unit: 'pt', format: 'a4' });
    const identity = server.alias || server.name || server.hostname;
    const generatedAt = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';

    doc.setFontSize(16);
    doc.text(`Web access log forensics — ${identity}`, 40, 40);
    doc.setFontSize(10);
    doc.text(
      `Window: last ${errors.days} day(s), since ${errors.cutoff}`,
      40,
      58,
    );
    doc.text(
      `Scanned ${errors.scannedLines.toLocaleString()} log lines · ${errors.errorLines.toLocaleString()} 4xx/5xx hits · ${errors.ips.length} unique error IPs`,
      40,
      72,
    );
    doc.text(`Generated: ${generatedAt}`, 40, 86);
    if (errors.filePath) {
      doc.text(`Sources: ${errors.filePath}`, 40, 100);
    }
    doc.text(
      `Log files scanned: ${errors.totalFiles}`,
      40,
      errors.filePath ? 114 : 100,
    );

    // Summary table: IPs with error counts
    autoTable(doc, {
      startY: errors.filePath ? 130 : 116,
      head: [['IP', 'Total', '4xx', '5xx', 'First seen', 'Last seen', 'Top statuses']],
      body: errors.ips.map((ip) => [
        ip.ip,
        ip.total.toString(),
        ip.count4xx.toString(),
        ip.count5xx.toString(),
        this.shortTime(ip.firstSeen),
        this.shortTime(ip.lastSeen),
        ip.topStatuses.map((s) => `${s.status}×${s.count}`).join(' '),
      ]),
      styles: { fontSize: 8, cellPadding: 3 },
      headStyles: { fillColor: [230, 80, 50] },
      columnStyles: { 0: { cellWidth: 110 }, 6: { cellWidth: 130 } },
    });

    // Per-IP endpoint detail pages
    for (const report of endpoints.reports) {
      if (report.endpoints.length === 0) continue;
      doc.addPage();
      doc.setFontSize(14);
      doc.text(`IP ${report.ip}`, 40, 40);
      doc.setFontSize(10);
      doc.text(
        `${report.totalRequests.toLocaleString()} requests over ${endpoints.days} day(s) to ${report.endpoints.length} endpoint(s)`,
        40,
        58,
      );
      autoTable(doc, {
        startY: 74,
        head: [['Method', 'Path', 'Count', 'Status breakdown', 'First', 'Last']],
        body: report.endpoints.map((row) => [
          row.method,
          row.path.length > 80 ? `${row.path.slice(0, 77)}…` : row.path,
          row.count.toString(),
          row.statuses.map((s) => `${s.status}×${s.count}`).join(' '),
          this.shortTime(row.firstSeen),
          this.shortTime(row.lastSeen),
        ]),
        styles: { fontSize: 8, cellPadding: 3 },
        headStyles: { fillColor: [50, 100, 200] },
        columnStyles: {
          0: { cellWidth: 50 },
          1: { cellWidth: 220 },
          2: { cellWidth: 45 },
          3: { cellWidth: 110 },
        },
      });
    }

    const safeName = identity.replace(/[^a-z0-9_.-]+/gi, '_');
    const stamp = new Date().toISOString().slice(0, 10);
    doc.save(`web-errors-${safeName}-${stamp}.pdf`);
  }

  private shortTime(iso: string | null): string {
    if (!iso) return '';
    // Keep yyyy-mm-dd HH:MM for compact PDF cells.
    return iso.replace('T', ' ').slice(0, 16);
  }

  private loadServer(): void {
    this.loading.set(true);
    this.errorMessage.set('');

    this.serverService
      .getById(this.clusterId(), this.serverId())
      .subscribe({
        next: (server) => {
          this.server.set(server);
          this.loading.set(false);
          this.connectSSE();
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

    const base = `/api/clusters/${this.clusterId()}/servers/${this.serverId()}/live-telemetry`;
    const url = `${base}?includeWebStats=true&token=${encodeURIComponent(token)}`;
    this.eventSource = new EventSource(url);

    this.eventSource.onopen = () => {
      this.zone.run(() => this.connected.set(true));
    };

    this.eventSource.onmessage = (event: MessageEvent) => {
      const data = JSON.parse(event.data as string) as {
        webStats?: WebStatsEntry[];
      };
      if (data.webStats) {
        this.zone.run(() => this.webStats.set(data.webStats!));
      }
    };

    this.eventSource.onerror = () => {
      this.zone.run(() => {
        this.connected.set(false);
        if (this.eventSource?.readyState === EventSource.CLOSED) {
          this.licenseError.set(true);
        }
      });
    };
  }
}
