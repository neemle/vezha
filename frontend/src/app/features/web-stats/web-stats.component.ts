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
import { Subscription } from 'rxjs';
import { LoadingSpinnerComponent } from '../../shared/components';
import { EmptyStateComponent } from '../../shared/components';
import { ClusterService } from '../../core/api/cluster.service';
import { ServerService } from '../../core/api/server.service';
import { ClosedStreamExplainer } from '../../core/services/closed-stream-explainer';
import { Server } from '../../core/models/server.model';
import { MyRole, roleAllows, SERVER_MANAGER_ROLES } from '../../core/utils/server-roles';
import { getApiErrorMessage } from '../../core/utils/type-guards';
import { escapeHtml } from '../../core/utils/escape-html';
import {
  ForensicStatusResponse,
  WebForensicReport,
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

const STATUS_POLL_MS = 2000;
/** Bounded so a single command round-trip stays small. Matches the agent cap. */
const FETCH_CHUNK_BYTES = 256 * 1024;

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
  private readonly zone = inject(NgZone);
  private readonly message = inject(NzMessageService);
  private readonly translate = inject(TranslateService);
  private readonly clusterService = inject(ClusterService);

  readonly clusterId = input.required<string>();
  readonly serverId = input.required<string>();

  readonly server = signal<Server | null>(null);
  readonly loading = signal(false);
  readonly errorMessage = signal('');
  readonly licenseError = signal(false);
  /** VEZHA-221: the live stream was refused because access to the server was revoked. */
  readonly accessRevoked = signal(false);
  private readonly closedStream = new ClosedStreamExplainer();
  readonly connected = signal(false);
  readonly webStats = signal<WebStatsEntry[]>([]);
  readonly reportBusy = signal(false);
  readonly reportStage = signal<'' | 'starting' | 'scanning' | 'downloading' | 'building'>('');
  readonly reportProgress = signal<{ done: number; total: number } | null>(null);

  readonly hasTotalLicense = computed(
    () => this.server()?.effectiveLicenseLevel === 'Total',
  );

  /** The caller's role in this cluster (`my-role`): null while it loads and when it cannot be
   *  read, so the report button stays hidden (fail closed) until it is known (VEZHA-211). */
  private readonly myRole = signal<MyRole | null>(null);
  /** Starting a forensic report (a log scan of up to 30 days on the host) and deleting it:
   *  Owner, Admin or Manager (`verify_server_forensics_write_access`, 0x000B000B). */
  readonly canRunForensics = computed(() => roleAllows(this.myRole(), SERVER_MANAGER_ROLES));
  private roleSub: Subscription | null = null;

  private eventSource: EventSource | null = null;

  ngOnInit(): void {
    this.roleSub = this.clusterService.getMyRole(this.clusterId()).subscribe({
      next: (me) => this.myRole.set(me),
      error: () => this.myRole.set(null),
    });
    this.loadServer();
  }

  ngOnDestroy(): void {
    this.roleSub?.unsubscribe();
    this.closedStream.destroy();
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
    this.reportStage.set('starting');
    this.reportProgress.set(null);
    let reportId: string | null = null;
    try {
      // ── Stage 1: start the background scan ──
      const started = await this.serverService
        .startForensicReport(s.clusterId, s.id, 7)
        .toPromise();
      reportId = started?.reportId ?? null;
      if (!reportId) {
        throw new Error('Agent did not return a report id');
      }

      // ── Stage 2: poll status until done ──
      this.reportStage.set('scanning');
      const finalStatus = await this.pollUntilDone(s, reportId);
      const sizeBytes = finalStatus.sizeBytes ?? 0;
      if (sizeBytes === 0) {
        this.message.info(this.translate.instant('webStats.errorReportEmpty'));
        return;
      }

      // ── Stage 3: stream chunks ──
      this.reportStage.set('downloading');
      this.reportProgress.set({ done: 0, total: sizeBytes });
      const bytes = await this.fetchAllChunks(s, reportId, sizeBytes);
      const jsonText = new TextDecoder('utf-8').decode(bytes);
      const payload: WebForensicReport = JSON.parse(jsonText);
      if (!payload.ips || payload.ips.length === 0) {
        this.message.info(this.translate.instant('webStats.errorReportEmpty'));
        return;
      }

      // ── Stage 4: render PDF ──
      this.reportStage.set('building');
      this.reportProgress.set(null);
      await this.buildPdf(s, payload);
    } catch (err) {
      // Log the raw error so ops has something to paste into a bug report
      // instead of the generic "failed" toast.
      console.error('[web-stats] forensic report failed', err);
      const fallback = this.translate.instant('webStats.errorReportFailed');
      let hint = fallback;
      if (err instanceof HttpErrorResponse) {
        // The API answers `{ error, code }` (VEZHA-211: it was read from `error.message`, which
        // the backend never sends, so a refusal showed only the generic text). A body without a
        // text keeps the fallback alone.
        const text = getApiErrorMessage(err.error, '');
        if (text) hint = `${fallback}: ${text}`;
      } else if (err instanceof Error && err.message) {
        hint = `${fallback}: ${err.message}`;
      }
      // `hint` can carry text the agent reported (a scan error, a JSON parse error quoting its
      // payload) and a message renders a string as HTML: escape it at the sink
      this.message.error(escapeHtml(hint), { nzDuration: 8000 });
    } finally {
      // Always try to free the temp file. Best-effort.
      if (reportId) {
        try {
          await this.serverService
            .deleteForensicReport(s.clusterId, s.id, reportId)
            .toPromise();
        } catch {
          /* ignore — the agent reaps stale files on its own */
        }
      }
      this.reportBusy.set(false);
      this.reportStage.set('');
      this.reportProgress.set(null);
    }
  }

  private async pollUntilDone(
    s: Server,
    reportId: string,
  ): Promise<ForensicStatusResponse> {
    // The scan is unbounded on size but runs in the background. Polling
    // is cheap (one command round-trip) and surfaces live progress.
    for (;;) {
      const status = await this.serverService
        .getForensicReportStatus(s.clusterId, s.id, reportId)
        .toPromise();
      if (!status) throw new Error('empty status response');
      if (status.status === 'error') {
        throw new Error(status.error ?? 'scan failed');
      }
      if (status.status === 'unknown') {
        throw new Error('agent does not know this report id');
      }
      if (status.progress && status.progress.filesTotal > 0) {
        this.reportProgress.set({
          done: status.progress.filesDone,
          total: status.progress.filesTotal,
        });
      }
      if (status.status === 'done') return status;
      await new Promise((r) => setTimeout(r, STATUS_POLL_MS));
    }
  }

  private async fetchAllChunks(
    s: Server,
    reportId: string,
    totalBytes: number,
  ): Promise<Uint8Array> {
    const parts: Uint8Array[] = [];
    let offset = 0;
    // Cap iterations as a cheap circuit-breaker for a misbehaving agent.
    const maxIter = Math.ceil(totalBytes / FETCH_CHUNK_BYTES) + 4;
    for (let i = 0; i < maxIter; i += 1) {
      const chunk = await this.serverService
        .fetchForensicReportChunk(s.clusterId, s.id, reportId, offset, FETCH_CHUNK_BYTES)
        .toPromise();
      if (!chunk) throw new Error('empty chunk response');
      const bytes = this.decodeBase64(chunk.data);
      parts.push(bytes);
      offset += chunk.bytesRead;
      if (chunk.totalBytes > 0) {
        this.reportProgress.set({ done: offset, total: chunk.totalBytes });
      }
      if (chunk.eof) break;
      if (chunk.bytesRead === 0) {
        throw new Error('agent returned a zero-length chunk before EOF');
      }
    }
    // Concatenate into a single buffer.
    let size = 0;
    for (const p of parts) size += p.byteLength;
    const out = new Uint8Array(size);
    let pos = 0;
    for (const p of parts) {
      out.set(p, pos);
      pos += p.byteLength;
    }
    return out;
  }

  private decodeBase64(b64: string): Uint8Array {
    const binary = atob(b64);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  }

  private async buildPdf(server: Server, payload: WebForensicReport): Promise<void> {
    // Lazy-load so the PDF bundle stays out of the initial page chunk. We
    // resolve the autoTable function defensively: jspdf-autotable ships as
    // a UMD bundle whose ESM/CJS interop surface varies across bundlers —
    // dynamic import() may hand us the function directly, under `.default`,
    // or under `.default.default` depending on the tooling path.
    const [jspdfMod, autoTableModRaw] = await Promise.all([
      import('jspdf'),
      import('jspdf-autotable'),
    ]);
    const jsPDF = (jspdfMod as { jsPDF?: typeof import('jspdf').jsPDF }).jsPDF
      ?? (jspdfMod as unknown as { default: typeof import('jspdf').jsPDF }).default;
    const autoTableMod = autoTableModRaw as unknown as {
      default?: unknown;
    };
    const autoTableCandidate =
      typeof autoTableMod === 'function'
        ? autoTableMod
        : (autoTableMod.default as { default?: unknown } | undefined)?.default
            ?? autoTableMod.default
            ?? autoTableMod;
    const autoTable = autoTableCandidate as (doc: unknown, opts: unknown) => void;
    if (typeof autoTable !== 'function') {
      throw new Error(
        'jspdf-autotable did not expose a callable default export; '
        + `got typeof=${typeof autoTable}`,
      );
    }

    const doc = new jsPDF({ unit: 'pt', format: 'a4' });
    const identity = server.alias || server.name || server.hostname;
    const generatedAt = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';

    doc.setFontSize(16);
    doc.text(`Web access log forensics — ${identity}`, 40, 40);
    doc.setFontSize(10);
    doc.text(
      `Window: last ${payload.days} day(s), since ${payload.cutoff}`,
      40,
      58,
    );
    doc.text(
      `Scanned ${payload.scannedLines.toLocaleString()} log lines · ${payload.errorLines.toLocaleString()} 4xx/5xx hits · ${payload.ips.length} unique error IPs`,
      40,
      72,
    );
    doc.text(`Generated: ${generatedAt}`, 40, 86);
    const sourcesLine = payload.filesScanned?.length
      ? `Sources: ${payload.filesScanned.slice(0, 4).join(', ')}${
          payload.filesScanned.length > 4 ? ` (+${payload.filesScanned.length - 4} more)` : ''
        }`
      : '';
    if (sourcesLine) {
      doc.text(sourcesLine, 40, 100);
    }
    doc.text(
      `Log files scanned: ${payload.filesScanned?.length ?? 0}`,
      40,
      sourcesLine ? 114 : 100,
    );

    autoTable(doc, {
      startY: sourcesLine ? 130 : 116,
      head: [['IP', 'Total', '4xx', '5xx', 'First seen', 'Last seen', 'Top statuses']],
      body: payload.ips.map((ip) => [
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

    for (const report of payload.reports ?? []) {
      if (!report.endpoints || report.endpoints.length === 0) continue;
      doc.addPage();
      doc.setFontSize(14);
      doc.text(`IP ${report.ip}`, 40, 40);
      doc.setFontSize(10);
      doc.text(
        `${report.totalRequests.toLocaleString()} requests over ${payload.days} day(s) to ${report.endpoints.length} endpoint(s)`,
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
    if (typeof EventSource === 'undefined') return;
    const base = `/api/clusters/${this.clusterId()}/servers/${this.serverId()}/live-telemetry`;
    const url = `${base}?includeWebStats=true`;
    this.eventSource = new EventSource(url, { withCredentials: true });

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
          void this.explainClosedStream();
        }
      });
    };
  }

  /**
   * VEZHA-221: the EventSource ended CLOSED. Ask the server's detail route
   * once whether access was revoked; anything else keeps the licence message.
   */
  private async explainClosedStream(): Promise<void> {
    const verdict = await this.closedStream.explain(this.clusterId(), this.serverId());
    if (verdict === null) return;
    this.zone.run(() => {
      if (verdict === 'revoked') this.accessRevoked.set(true);
      else this.licenseError.set(true);
    });
  }
}
