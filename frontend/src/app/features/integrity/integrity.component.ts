import {
  Component,
  computed,
  inject,
  input,
  OnDestroy,
  OnInit,
  signal,
} from '@angular/core';
import { FormsModule } from '@angular/forms';
import { HttpErrorResponse } from '@angular/common/http';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import { DecimalPipe } from '@angular/common';
import { NzCardModule } from 'ng-zorro-antd/card';
import { NzButtonModule } from 'ng-zorro-antd/button';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzInputModule } from 'ng-zorro-antd/input';
import { NzTagModule } from 'ng-zorro-antd/tag';
import { NzTableModule } from 'ng-zorro-antd/table';
import { NzTabsModule } from 'ng-zorro-antd/tabs';
import { NzRadioModule } from 'ng-zorro-antd/radio';
import { NzModalService } from 'ng-zorro-antd/modal';
import { NzMessageService } from 'ng-zorro-antd/message';
import { LoadingSpinnerComponent } from '../../shared/components';
import { EmptyStateComponent } from '../../shared/components';
import { ServerService } from '../../core/api/server.service';
import { Server } from '../../core/models/server.model';
import {
  IntegrityDiffReport,
  IntegritySnapshot,
  IntegrityWatchStatus,
} from '../../core/models/integrity.model';

const STATUS_POLL_MS = 2000;
const FETCH_CHUNK_BYTES = 256 * 1024;

@Component({
  selector: 'app-integrity',
  standalone: true,
  imports: [
    FormsModule,
    TranslateModule,
    DecimalPipe,
    NzCardModule,
    NzButtonModule,
    NzIconModule,
    NzInputModule,
    NzTagModule,
    NzTableModule,
    NzTabsModule,
    NzRadioModule,
    LoadingSpinnerComponent,
    EmptyStateComponent,
  ],
  templateUrl: './integrity.component.html',
  styleUrl: './integrity.component.scss',
})
export class IntegrityComponent implements OnInit, OnDestroy {
  private readonly serverService = inject(ServerService);
  private readonly modal = inject(NzModalService);
  private readonly message = inject(NzMessageService);
  private readonly translate = inject(TranslateService);

  readonly clusterId = input.required<string>();
  readonly serverId = input.required<string>();

  readonly server = signal<Server | null>(null);
  readonly loading = signal(true);
  readonly errorMessage = signal('');
  readonly licenseError = signal(false);

  readonly watch = signal<IntegrityWatchStatus | null>(null);
  readonly snapshots = signal<IntegritySnapshot[]>([]);
  readonly pathInput = signal('');
  readonly editingPath = signal(false);
  readonly savingPath = signal(false);

  readonly fromTs = signal<string>('baseline');
  readonly toTs = signal<string>('');

  readonly diffBusy = signal(false);
  readonly diffStage = signal<'' | 'starting' | 'running' | 'downloading'>('');
  readonly diff = signal<IntegrityDiffReport | null>(null);

  readonly runningSnapshot = signal(false);
  private pollTimer: number | null = null;

  readonly hasLicenseTotal = computed(
    () => this.server()?.effectiveLicenseLevel === 'Total',
  );

  ngOnInit(): void {
    this.bootstrap();
  }

  ngOnDestroy(): void {
    if (this.pollTimer !== null) {
      clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
  }

  private async bootstrap(): Promise<void> {
    this.loading.set(true);
    try {
      const srv = await this.serverService
        .getById(this.clusterId(), this.serverId())
        .toPromise();
      this.server.set(srv ?? null);
      if (!this.hasLicenseTotal()) {
        this.licenseError.set(true);
        return;
      }
      await this.refreshWatch();
      await this.refreshSnapshots();
    } catch (err) {
      this.errorMessage.set(this.humanError(err));
    } finally {
      this.loading.set(false);
    }
  }

  private async refreshWatch(): Promise<void> {
    const w = await this.serverService
      .getIntegrityWatch(this.clusterId(), this.serverId())
      .toPromise();
    this.watch.set(w ?? null);
    if (w?.path) {
      this.pathInput.set(w.path);
    }
  }

  private async refreshSnapshots(): Promise<void> {
    const list = await this.serverService
      .listIntegritySnapshots(this.clusterId(), this.serverId())
      .toPromise();
    const snaps = list?.snapshots ?? [];
    this.snapshots.set(snaps);
    // Default selection: baseline (from) → latest rolling (to).
    if (snaps.length > 0 && !this.toTs()) {
      const firstNonBaseline = snaps.find((s) => !s.isBaseline);
      if (firstNonBaseline) {
        this.toTs.set(firstNonBaseline.timestamp);
      }
    }
  }

  // ── Watch management ──

  startEditPath(): void {
    this.pathInput.set(this.watch()?.path ?? '');
    this.editingPath.set(true);
  }

  cancelEditPath(): void {
    this.editingPath.set(false);
    this.pathInput.set(this.watch()?.path ?? '');
  }

  async saveWatchPath(): Promise<void> {
    const path = this.pathInput().trim();
    if (!path) return;
    this.savingPath.set(true);
    try {
      const res = await this.serverService
        .setIntegrityWatch(this.clusterId(), this.serverId(), path)
        .toPromise();
      if (!res || res.ok === false) {
        this.message.error(res?.error ?? 'Failed to set watch');
        return;
      }
      this.message.success(this.translate.instant('integrity.save'));
      this.editingPath.set(false);
      await this.refreshWatch();
      await this.refreshSnapshots();
    } catch (err) {
      this.message.error(this.humanError(err));
    } finally {
      this.savingPath.set(false);
    }
  }

  confirmRemoveWatch(): void {
    this.modal.confirm({
      nzTitle: this.translate.instant('integrity.removeWatch'),
      nzContent: this.translate.instant('integrity.removeWatchConfirm'),
      nzOkText: this.translate.instant('integrity.removeWatch'),
      nzOkDanger: true,
      nzOnOk: async () => {
        try {
          await this.serverService
            .deleteIntegrityWatch(this.clusterId(), this.serverId())
            .toPromise();
          this.watch.set({ configured: false });
          this.snapshots.set([]);
          this.diff.set(null);
          this.pathInput.set('');
        } catch (err) {
          this.message.error(this.humanError(err));
        }
      },
    });
  }

  confirmResetBaseline(): void {
    this.modal.confirm({
      nzTitle: this.translate.instant('integrity.resetBaseline'),
      nzContent: this.translate.instant('integrity.resetBaselineConfirm'),
      nzOkText: this.translate.instant('integrity.resetBaseline'),
      nzOkDanger: true,
      nzOnOk: async () => {
        try {
          await this.serverService
            .resetIntegrityBaseline(this.clusterId(), this.serverId())
            .toPromise();
          this.diff.set(null);
          this.toTs.set('');
          await this.refreshWatch();
          await this.refreshSnapshots();
        } catch (err) {
          this.message.error(this.humanError(err));
        }
      },
    });
  }

  // ── Manual snapshot trigger ──

  async runSnapshotNow(): Promise<void> {
    if (this.runningSnapshot()) return;
    this.runningSnapshot.set(true);
    try {
      const res = await this.serverService
        .runIntegritySnapshotNow(this.clusterId(), this.serverId())
        .toPromise();
      if (res?.busy) {
        this.message.warning(this.translate.instant('integrity.snapshotAlreadyRunning'));
      } else if (res?.started) {
        this.message.success(this.translate.instant('integrity.snapshotStarted'));
        this.schedulePolling();
      }
    } catch (err) {
      this.message.error(this.humanError(err));
    } finally {
      this.runningSnapshot.set(false);
    }
  }

  /** Re-fetch the snapshot list every 15s for up to 3 minutes after a
   *  manual trigger. Big-directory walks (120k+ files) can take a while
   *  and the scheduler runs on its own thread, so polling is the simplest
   *  way to surface "done". Cancels any prior timer to avoid overlap. */
  private schedulePolling(): void {
    if (this.pollTimer !== null) {
      clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
    const startCount = this.snapshots().length;
    const deadline = Date.now() + 3 * 60 * 1000;
    this.pollTimer = setInterval(() => {
      if (Date.now() > deadline) {
        if (this.pollTimer !== null) {
          clearInterval(this.pollTimer);
          this.pollTimer = null;
        }
        return;
      }
      this.refreshSnapshots().then(() => {
        if (this.snapshots().length > startCount && this.pollTimer !== null) {
          clearInterval(this.pollTimer);
          this.pollTimer = null;
          this.message.success(this.translate.instant('integrity.snapshotReady'));
        }
      }).catch(() => { /* silent — next tick will retry */ });
    }, 15_000) as unknown as number;
  }

  // ── Diff lifecycle ──

  async generateDiff(): Promise<void> {
    if (this.diffBusy()) return;
    const from = this.fromTs();
    const to = this.toTs();
    if (!from || !to) {
      this.message.warning('Select both snapshots');
      return;
    }
    this.diffBusy.set(true);
    this.diffStage.set('starting');
    this.diff.set(null);
    let reportId: string | null = null;
    try {
      const started = await this.serverService
        .startIntegrityDiff(this.clusterId(), this.serverId(), from, to)
        .toPromise();
      reportId = started?.reportId ?? null;
      if (!reportId) throw new Error('agent did not return a report id');

      this.diffStage.set('running');
      const done = await this.pollDiffStatus(reportId);
      if ((done.sizeBytes ?? 0) === 0) {
        this.diff.set({
          from, to,
          addedCount: 0, changedCount: 0, deletedCount: 0,
          added: [], changed: [], deleted: [],
        });
        return;
      }

      this.diffStage.set('downloading');
      const bytes = await this.fetchAllChunks(reportId, done.sizeBytes ?? 0);
      const text = new TextDecoder('utf-8').decode(bytes);
      const payload: IntegrityDiffReport = JSON.parse(text);
      this.diff.set(payload);
    } catch (err) {
      console.error('[integrity] diff failed', err);
      const hint = this.humanError(err);
      this.message.error(
        `${this.translate.instant('integrity.diffFailed')}: ${hint}`,
        { nzDuration: 8000 },
      );
    } finally {
      if (reportId) {
        try {
          await this.serverService
            .deleteIntegrityDiff(this.clusterId(), this.serverId(), reportId)
            .toPromise();
        } catch {
          /* best effort */
        }
      }
      this.diffBusy.set(false);
      this.diffStage.set('');
    }
  }

  private async pollDiffStatus(reportId: string) {
    for (;;) {
      const status = await this.serverService
        .getIntegrityDiffStatus(this.clusterId(), this.serverId(), reportId)
        .toPromise();
      if (!status) throw new Error('empty status');
      if (status.status === 'error') throw new Error(status.error ?? 'scan failed');
      if (status.status === 'unknown') throw new Error('agent lost the report');
      if (status.status === 'done') return status;
      await new Promise((r) => setTimeout(r, STATUS_POLL_MS));
    }
  }

  private async fetchAllChunks(reportId: string, totalBytes: number): Promise<Uint8Array> {
    const parts: Uint8Array[] = [];
    let offset = 0;
    const maxIter = Math.ceil(totalBytes / FETCH_CHUNK_BYTES) + 4;
    for (let i = 0; i < maxIter; i += 1) {
      const chunk = await this.serverService
        .fetchIntegrityDiffChunk(
          this.clusterId(), this.serverId(), reportId, offset, FETCH_CHUNK_BYTES,
        )
        .toPromise();
      if (!chunk) throw new Error('empty chunk');
      const bin = atob(chunk.data);
      const bytes = new Uint8Array(bin.length);
      for (let j = 0; j < bin.length; j += 1) bytes[j] = bin.charCodeAt(j);
      parts.push(bytes);
      offset += chunk.bytesRead;
      if (chunk.eof) break;
      if (chunk.bytesRead === 0) throw new Error('zero-length chunk before EOF');
    }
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

  // ── PDF export (same defensive jspdf-autotable pattern as forensic) ──

  async exportPdf(): Promise<void> {
    const d = this.diff();
    const srv = this.server();
    if (!d || !srv) return;
    try {
      const [jspdfMod, autoTableModRaw] = await Promise.all([
        import('jspdf'),
        import('jspdf-autotable'),
      ]);
      const jsPDF = (jspdfMod as { jsPDF?: typeof import('jspdf').jsPDF }).jsPDF
        ?? (jspdfMod as unknown as { default: typeof import('jspdf').jsPDF }).default;
      const autoTableMod = autoTableModRaw as unknown as { default?: unknown };
      const cand = typeof autoTableMod === 'function'
        ? autoTableMod
        : (autoTableMod.default as { default?: unknown } | undefined)?.default
            ?? autoTableMod.default
            ?? autoTableMod;
      const autoTable = cand as (doc: unknown, opts: unknown) => void;
      if (typeof autoTable !== 'function') {
        throw new Error('jspdf-autotable default export was not callable');
      }

      const doc = new jsPDF({ unit: 'pt', format: 'a4' });
      const identity = srv.alias || srv.name || srv.hostname;
      const stamp = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';

      doc.setFontSize(16);
      doc.text(`Directory integrity diff — ${identity}`, 40, 40);
      doc.setFontSize(10);
      doc.text(`From: ${d.from}`, 40, 60);
      doc.text(`To:   ${d.to}`, 40, 74);
      doc.text(
        `Added ${d.addedCount} · Changed ${d.changedCount} · Deleted ${d.deletedCount}`,
        40, 88,
      );
      doc.text(`Generated: ${stamp}`, 40, 102);

      let y = 124;
      if (d.added.length) {
        doc.setFontSize(12);
        doc.text('Added', 40, y); y += 6;
        autoTable(doc, {
          startY: y,
          head: [['Path', 'Size', 'Hash']],
          body: d.added.map((a) => [a.path, a.size.toString(), a.hash.slice(0, 16) + '…']),
          styles: { fontSize: 8, cellPadding: 3 },
          headStyles: { fillColor: [60, 160, 80] },
          columnStyles: { 0: { cellWidth: 340 }, 1: { cellWidth: 60 } },
        });
        y = (doc as unknown as { lastAutoTable: { finalY: number } }).lastAutoTable.finalY + 20;
      }
      if (d.changed.length) {
        doc.setFontSize(12);
        doc.text('Changed', 40, y); y += 6;
        autoTable(doc, {
          startY: y,
          head: [['Path', 'Old size', 'New size', 'Old hash', 'New hash']],
          body: d.changed.map((c) => [
            c.path,
            c.oldSize.toString(),
            c.newSize.toString(),
            c.oldHash.slice(0, 12) + '…',
            c.newHash.slice(0, 12) + '…',
          ]),
          styles: { fontSize: 8, cellPadding: 3 },
          headStyles: { fillColor: [230, 150, 40] },
          columnStyles: { 0: { cellWidth: 260 } },
        });
        y = (doc as unknown as { lastAutoTable: { finalY: number } }).lastAutoTable.finalY + 20;
      }
      if (d.deleted.length) {
        doc.setFontSize(12);
        doc.text('Deleted', 40, y); y += 6;
        autoTable(doc, {
          startY: y,
          head: [['Path', 'Size', 'Hash']],
          body: d.deleted.map((a) => [a.path, a.size.toString(), a.hash.slice(0, 16) + '…']),
          styles: { fontSize: 8, cellPadding: 3 },
          headStyles: { fillColor: [200, 60, 60] },
          columnStyles: { 0: { cellWidth: 340 }, 1: { cellWidth: 60 } },
        });
      }

      const safe = identity.replace(/[^a-z0-9_.-]+/gi, '_');
      const date = new Date().toISOString().slice(0, 10);
      doc.save(`integrity-diff-${safe}-${date}.pdf`);
    } catch (err) {
      console.error('[integrity] PDF failed', err);
      this.message.error(this.humanError(err), { nzDuration: 8000 });
    }
  }

  // ── helpers ──

  fmtBytes(n: number): string {
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
    return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  }

  fmtTimestamp(ts: string): string {
    if (ts === 'baseline') return ts;
    // 20260422T040000Z → 2026-04-22 04:00 UTC
    if (ts.length === 16) {
      return `${ts.slice(0, 4)}-${ts.slice(4, 6)}-${ts.slice(6, 8)} `
           + `${ts.slice(9, 11)}:${ts.slice(11, 13)} UTC`;
    }
    return ts;
  }

  private humanError(err: unknown): string {
    if (err instanceof HttpErrorResponse && err.error?.message) {
      return err.error.message;
    }
    if (err instanceof Error) return err.message;
    return String(err);
  }
}
