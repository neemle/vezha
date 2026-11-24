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
import { Subscription } from 'rxjs';
import { NzCardModule } from 'ng-zorro-antd/card';
import { NzButtonModule } from 'ng-zorro-antd/button';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzInputModule } from 'ng-zorro-antd/input';
import { NzTagModule } from 'ng-zorro-antd/tag';
import { NzTableModule } from 'ng-zorro-antd/table';
import { NzTabsModule } from 'ng-zorro-antd/tabs';
import { NzRadioModule } from 'ng-zorro-antd/radio';
import { NzCollapseModule } from 'ng-zorro-antd/collapse';
import { NzModalService } from 'ng-zorro-antd/modal';
import { NzMessageService } from 'ng-zorro-antd/message';
import { LoadingSpinnerComponent } from '../../shared/components';
import { EmptyStateComponent } from '../../shared/components';
import { LocalDatetimePipe } from '../../shared/pipes';
import { ClusterService } from '../../core/api/cluster.service';
import { ServerService } from '../../core/api/server.service';
import { Server } from '../../core/models/server.model';
import {
  MyRole,
  roleAllows,
  SERVER_ADMIN_ROLES,
  SERVER_MANAGER_ROLES,
} from '../../core/utils/server-roles';
import { getApiErrorMessage } from '../../core/utils/type-guards';
import { escapeHtml } from '../../core/utils/escape-html';
import {
  IntegrityDiffReport,
  IntegritySnapshot,
  IntegrityWatch,
} from '../../core/models/integrity.model';

/** The code of the 403 the backend sends when the caller is below the Manager role on a read
 *  route of the integrity and forensic features (VEZHA-216). The error body is
 *  `{ error: <text>, code: '0x000B000D' }`. */
export const INTEGRITY_READ_ROLE_CODE = '0x000B000D';

/** A 403 for the role gate of the integrity read routes. */
export function isIntegrityRoleRefusal(err: unknown): boolean {
  if (!(err instanceof HttpErrorResponse) || err.status !== 403) return false;
  const body: unknown = err.error;
  return (
    typeof body === 'object' &&
    body !== null &&
    (body as Record<string, unknown>)['code'] === INTEGRITY_READ_ROLE_CODE
  );
}

const STATUS_POLL_MS = 2000;
const FETCH_CHUNK_BYTES = 256 * 1024;

/** Per-watch UI state — snapshots, diff, editing, run-now. Kept in a
 *  parallel Map keyed by watch.id so the template can iterate watches
 *  without threading this through every signal. */
interface WatchUi {
  snapshots: IntegritySnapshot[];
  fromTs: string;
  toTs: string;
  diffBusy: boolean;
  diffStage: '' | 'starting' | 'running' | 'downloading';
  diff: IntegrityDiffReport | null;
  runningSnapshot: boolean;
  pollTimer: number | null;
  /** Set when the agent reports a background baseline build is in
   *  progress (e.g. just after the watch was created or reset). The
   *  polling loop clears it once the baseline snapshot appears. */
  buildingBaseline: boolean;
}

/** Editor dialog state for creating/editing a watch in place. */
interface WatchEditor {
  // Empty id = new watch. Non-empty = edit that one.
  id: string;
  name: string;
  path: string;
  includes: string;  // textarea lines
  excludes: string;  // textarea lines
  saving: boolean;
}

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
    NzCollapseModule,
    LoadingSpinnerComponent,
    EmptyStateComponent,
    LocalDatetimePipe,
  ],
  templateUrl: './integrity.component.html',
  styleUrl: './integrity.component.scss',
})
export class IntegrityComponent implements OnInit, OnDestroy {
  private readonly serverService = inject(ServerService);
  private readonly modal = inject(NzModalService);
  private readonly message = inject(NzMessageService);
  private readonly translate = inject(TranslateService);
  private readonly clusterService = inject(ClusterService);

  readonly clusterId = input.required<string>();
  readonly serverId = input.required<string>();

  readonly server = signal<Server | null>(null);
  readonly loading = signal(true);
  readonly errorMessage = signal('');
  readonly licenseError = signal(false);
  /** The caller is below the Manager role: the read routes refuse them (VEZHA-216). */
  readonly roleError = signal(false);

  readonly watches = signal<IntegrityWatch[]>([]);
  readonly ui = signal<Record<string, WatchUi>>({});
  readonly expanded = signal<string | null>(null);
  readonly editor = signal<WatchEditor | null>(null);

  readonly hasLicenseTotal = computed(
    () => this.server()?.effectiveLicenseLevel === 'Total',
  );

  /** The caller's role in this cluster (`my-role`): null while it loads and when it cannot be
   *  read, so every gated control is hidden (fail closed) until it is known (VEZHA-211). The
   *  backend stays the authority; these only keep a Manager from clicking into a 403. The
   *  lookup does not model a legacy access-grant holder (the backend ranks one as Owner), who
   *  therefore sees no write controls. */
  private readonly myRole = signal<MyRole | null>(null);

  /** Create a watch, snapshot now, start a diff: Owner, Admin or Manager
   *  (`verify_server_forensics_write_access`, 0x000B000B). */
  readonly canManage = computed(() => roleAllows(this.myRole(), SERVER_MANAGER_ROLES));
  /** Update or delete a watch, reset a baseline: Owner or Admin (`verify_server_integrity_admin_access`,
   *  0x000B000E): these can blind the monitoring. */
  readonly canAdminister = computed(() => roleAllows(this.myRole(), SERVER_ADMIN_ROLES));

  private roleSub: Subscription | null = null;

  ngOnInit(): void {
    this.loadMyRole();
    this.bootstrap();
  }

  private loadMyRole(): void {
    this.roleSub?.unsubscribe();
    this.myRole.set(null);
    this.roleSub = this.clusterService.getMyRole(this.clusterId()).subscribe({
      next: (me) => this.myRole.set(me),
      error: () => this.myRole.set(null),
    });
  }

  ngOnDestroy(): void {
    this.roleSub?.unsubscribe();
    for (const u of Object.values(this.ui())) {
      if (u.pollTimer !== null) clearInterval(u.pollTimer);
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
      await this.refreshWatches();
    } catch (err) {
      if (isIntegrityRoleRefusal(err)) {
        this.roleError.set(true);
      } else {
        this.errorMessage.set(this.humanError(err));
      }
    } finally {
      this.loading.set(false);
    }
  }

  private async refreshWatches(): Promise<void> {
    const res = await this.serverService
      .listIntegrityWatches(this.clusterId(), this.serverId())
      .toPromise();
    const list = res?.watches ?? [];
    this.watches.set(list);
    // Seed per-watch UI state for any new watches; leave existing state.
    const next = { ...this.ui() };
    for (const w of list) {
      if (!next[w.id]) {
        next[w.id] = {
          snapshots: [],
          fromTs: 'baseline',
          toTs: '',
          diffBusy: false,
          diffStage: '',
          diff: null,
          runningSnapshot: false,
          pollTimer: null,
          buildingBaseline: false,
        };
      }
    }
    // Drop state for removed watches (e.g. after delete).
    const keep = new Set(list.map((w) => w.id));
    for (const k of Object.keys(next)) {
      if (!keep.has(k)) {
        const u = next[k];
        if (u.pollTimer !== null) clearInterval(u.pollTimer);
        delete next[k];
      }
    }
    this.ui.set(next);
  }

  // ── Editor ──

  openNewWatch(): void {
    this.editor.set({
      id: '',
      name: '',
      path: '',
      includes: '**',
      excludes: '',
      saving: false,
    });
  }

  openEditWatch(w: IntegrityWatch): void {
    this.editor.set({
      id: w.id,
      name: w.name,
      path: w.path,
      includes: (w.includes.length ? w.includes : ['**']).join('\n'),
      excludes: w.excludes.join('\n'),
      saving: false,
    });
  }

  cancelEditor(): void {
    this.editor.set(null);
  }

  async saveEditor(): Promise<void> {
    const e = this.editor();
    if (!e) return;
    if (!e.path.trim()) {
      this.message.warning('Path is required');
      return;
    }
    this.editor.update((s) => s && { ...s, saving: true });
    try {
      const body = {
        path: e.path.trim(),
        name: e.name.trim() || undefined,
        includes: splitLines(e.includes),
        excludes: splitLines(e.excludes),
      };
      const res = e.id
        ? await this.serverService
            .updateIntegrityWatch(this.clusterId(), this.serverId(), e.id, body)
            .toPromise()
        : await this.serverService
            .createIntegrityWatch(this.clusterId(), this.serverId(), body)
            .toPromise();
      if (!res?.ok) {
        // the text the agent reported is shown as text: a message renders a string as HTML
        this.message.error(escapeHtml(res?.error ?? 'Failed to save watch'));
        return;
      }
      const newId = (res as { watchId?: string }).watchId ?? e.id;
      this.editor.set(null);
      await this.refreshWatches();
      // If the agent kicked off a background baseline build, open the
      // accordion for this watch, flag it as "baseline building", and
      // start polling so the UI reflects progress instead of just
      // saying "already in progress" when the user clicks Snapshot now.
      if (newId && res?.baselineBuilding) {
        this.expanded.set(newId);
        this.mutateUi(newId, (u) => { u.buildingBaseline = true; });
        this.scheduleBaselinePolling(newId);
      }
    } catch (err) {
      this.message.error(this.messageError(err));
    } finally {
      this.editor.update((s) => s && { ...s, saving: false });
    }
  }

  /** Watch for the first baseline snapshot to appear, then clear
   *  `buildingBaseline`. Kept separate from `schedulePolling` because
   *  the completion signal is different (we want *any* new snapshot,
   *  not "one more than before"). */
  private scheduleBaselinePolling(watchId: string): void {
    const cur = this.ui()[watchId];
    if (cur?.pollTimer !== null && cur?.pollTimer !== undefined) {
      clearInterval(cur.pollTimer);
    }
    // Baseline builds can take a while on large directories — poll for
    // up to 15 minutes before giving up.
    const deadline = Date.now() + 15 * 60 * 1000;
    const timer = setInterval(() => {
      if (Date.now() > deadline) {
        this.mutateUi(watchId, (u) => {
          if (u.pollTimer !== null) { clearInterval(u.pollTimer); u.pollTimer = null; }
          u.buildingBaseline = false;
        });
        return;
      }
      void this.loadSnapshots(watchId).then(() => {
        const u = this.ui()[watchId];
        if (u && u.snapshots.length > 0 && u.pollTimer !== null) {
          clearInterval(u.pollTimer);
          this.mutateUi(watchId, (s) => {
            s.pollTimer = null;
            s.buildingBaseline = false;
          });
          this.message.success(this.translate.instant('integrity.baselineReady'));
        }
      });
    }, 10_000) as unknown as number;
    this.mutateUi(watchId, (u) => { u.pollTimer = timer; });
  }

  // ── Watch actions ──

  confirmDeleteWatch(w: IntegrityWatch): void {
    this.modal.confirm({
      nzTitle: this.translate.instant('integrity.removeWatch'),
      nzContent: this.translate.instant('integrity.removeWatchConfirm'),
      nzOkText: this.translate.instant('integrity.removeWatch'),
      nzOkDanger: true,
      nzOnOk: async () => {
        try {
          await this.serverService
            .deleteIntegrityWatch(this.clusterId(), this.serverId(), w.id)
            .toPromise();
          await this.refreshWatches();
        } catch (err) {
          this.message.error(this.messageError(err));
        }
      },
    });
  }

  confirmResetBaseline(w: IntegrityWatch): void {
    this.modal.confirm({
      nzTitle: this.translate.instant('integrity.resetBaseline'),
      nzContent: this.translate.instant('integrity.resetBaselineConfirm'),
      nzOkText: this.translate.instant('integrity.resetBaseline'),
      nzOkDanger: true,
      nzOnOk: async () => {
        try {
          await this.serverService
            .resetIntegrityBaseline(this.clusterId(), this.serverId(), w.id)
            .toPromise();
          this.mutateUi(w.id, (u) => {
            u.diff = null;
            u.toTs = '';
          });
          await this.refreshWatches();
          await this.loadSnapshots(w.id);
        } catch (err) {
          this.message.error(this.messageError(err));
        }
      },
    });
  }

  toggle(w: IntegrityWatch): void {
    if (this.expanded() === w.id) {
      this.expanded.set(null);
      return;
    }
    this.expanded.set(w.id);
    if (this.ui()[w.id]?.snapshots.length === 0) {
      void this.loadSnapshots(w.id);
    }
  }

  private async loadSnapshots(watchId: string): Promise<void> {
    try {
      const res = await this.serverService
        .listIntegritySnapshots(this.clusterId(), this.serverId(), watchId)
        .toPromise();
      const list = res?.snapshots ?? [];
      this.mutateUi(watchId, (u) => {
        u.snapshots = list;
        if (!u.toTs) {
          const firstRolling = list.find((s) => !s.isBaseline);
          if (firstRolling) u.toTs = firstRolling.timestamp;
        }
      });
    } catch (err) {
      this.message.error(this.messageError(err));
    }
  }

  async runSnapshotNow(w: IntegrityWatch): Promise<void> {
    const u = this.ui()[w.id];
    if (u?.runningSnapshot || u?.buildingBaseline) return;
    this.mutateUi(w.id, (s) => { s.runningSnapshot = true; });
    try {
      const res = await this.serverService
        .runIntegritySnapshotNow(this.clusterId(), this.serverId(), w.id)
        .toPromise();
      if (res?.busy) {
        // Typically this happens right after adding a watch — the
        // initial baseline build is still hashing files. Be explicit
        // about *why* we can't start a second one.
        this.message.info(this.translate.instant('integrity.baselineInProgress'));
        // Make sure the accordion reflects it even if the user didn't
        // see the create response (e.g. cross-tab / reload).
        this.mutateUi(w.id, (s) => { s.buildingBaseline = true; });
        this.scheduleBaselinePolling(w.id);
      } else if (res?.started) {
        this.message.success(this.translate.instant('integrity.snapshotStarted'));
        this.schedulePolling(w.id);
      }
    } catch (err) {
      this.message.error(this.messageError(err));
    } finally {
      this.mutateUi(w.id, (s) => { s.runningSnapshot = false; });
    }
  }

  private schedulePolling(watchId: string): void {
    const current = this.ui()[watchId];
    if (current?.pollTimer !== null && current?.pollTimer !== undefined) {
      clearInterval(current.pollTimer);
    }
    const startCount = current?.snapshots.length ?? 0;
    const deadline = Date.now() + 3 * 60 * 1000;
    const timer = setInterval(() => {
      if (Date.now() > deadline) {
        this.mutateUi(watchId, (u) => {
          if (u.pollTimer !== null) { clearInterval(u.pollTimer); u.pollTimer = null; }
        });
        return;
      }
      void this.loadSnapshots(watchId).then(() => {
        const u = this.ui()[watchId];
        if (u && u.snapshots.length > startCount && u.pollTimer !== null) {
          clearInterval(u.pollTimer);
          this.mutateUi(watchId, (s) => { s.pollTimer = null; });
          this.message.success(this.translate.instant('integrity.snapshotReady'));
        }
      });
    }, 15_000) as unknown as number;
    this.mutateUi(watchId, (u) => { u.pollTimer = timer; });
  }

  setFrom(watchId: string, ts: string): void {
    this.mutateUi(watchId, (u) => { u.fromTs = ts; });
  }

  setTo(watchId: string, ts: string): void {
    this.mutateUi(watchId, (u) => { u.toTs = ts; });
  }

  // ── Diff lifecycle ──

  async generateDiff(w: IntegrityWatch): Promise<void> {
    const u = this.ui()[w.id];
    if (!u || u.diffBusy) return;
    const { fromTs, toTs } = u;
    if (!fromTs || !toTs) {
      this.message.warning('Select both snapshots');
      return;
    }
    this.mutateUi(w.id, (s) => {
      s.diffBusy = true;
      s.diffStage = 'starting';
      s.diff = null;
    });
    let reportId: string | null = null;
    try {
      const started = await this.serverService
        .startIntegrityDiff(this.clusterId(), this.serverId(), w.id, fromTs, toTs)
        .toPromise();
      reportId = started?.reportId ?? null;
      if (!reportId) throw new Error('agent did not return a report id');

      this.mutateUi(w.id, (s) => { s.diffStage = 'running'; });
      const done = await this.pollDiffStatus(w.id, reportId);
      if ((done.sizeBytes ?? 0) === 0) {
        this.mutateUi(w.id, (s) => {
          s.diff = {
            from: fromTs, to: toTs,
            addedCount: 0, changedCount: 0, deletedCount: 0,
            added: [], changed: [], deleted: [],
          };
        });
        return;
      }

      this.mutateUi(w.id, (s) => { s.diffStage = 'downloading'; });
      const bytes = await this.fetchAllChunks(w.id, reportId, done.sizeBytes ?? 0);
      const text = new TextDecoder('utf-8').decode(bytes);
      const payload: IntegrityDiffReport = JSON.parse(text);
      this.mutateUi(w.id, (s) => { s.diff = payload; });
    } catch (err) {
      console.error('[integrity] diff failed', err);
      const hint = this.messageError(err);
      this.message.error(
        `${this.translate.instant('integrity.diffFailed')}: ${hint}`,
        { nzDuration: 8000 },
      );
    } finally {
      if (reportId) {
        try {
          await this.serverService
            .deleteIntegrityDiff(this.clusterId(), this.serverId(), w.id, reportId)
            .toPromise();
        } catch { /* best effort */ }
      }
      this.mutateUi(w.id, (s) => {
        s.diffBusy = false;
        s.diffStage = '';
      });
    }
  }

  private async pollDiffStatus(watchId: string, reportId: string) {
    for (;;) {
      const status = await this.serverService
        .getIntegrityDiffStatus(this.clusterId(), this.serverId(), watchId, reportId)
        .toPromise();
      if (!status) throw new Error('empty status');
      if (status.status === 'error') throw new Error(status.error ?? 'scan failed');
      if (status.status === 'unknown') throw new Error('agent lost the report');
      if (status.status === 'done') return status;
      await new Promise((r) => setTimeout(r, STATUS_POLL_MS));
    }
  }

  private async fetchAllChunks(
    watchId: string,
    reportId: string,
    totalBytes: number,
  ): Promise<Uint8Array> {
    const parts: Uint8Array[] = [];
    let offset = 0;
    const maxIter = Math.ceil(totalBytes / FETCH_CHUNK_BYTES) + 4;
    for (let i = 0; i < maxIter; i += 1) {
      const chunk = await this.serverService
        .fetchIntegrityDiffChunk(
          this.clusterId(), this.serverId(), watchId, reportId, offset, FETCH_CHUNK_BYTES,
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
    for (const p of parts) { out.set(p, pos); pos += p.byteLength; }
    return out;
  }

  async exportPdf(w: IntegrityWatch): Promise<void> {
    const u = this.ui()[w.id];
    const d = u?.diff;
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
      doc.text(`Directory integrity diff — ${identity} / ${w.name}`, 40, 40);
      doc.setFontSize(10);
      doc.text(`Path: ${w.path}`, 40, 58);
      doc.text(`From: ${d.from}`, 40, 72);
      doc.text(`To:   ${d.to}`, 40, 86);
      doc.text(
        `Added ${d.addedCount} · Changed ${d.changedCount} · Deleted ${d.deletedCount}`,
        40, 100,
      );
      doc.text(`Generated: ${stamp}`, 40, 114);

      let y = 138;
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
      const safeWatch = w.name.replace(/[^a-z0-9_.-]+/gi, '_');
      const date = new Date().toISOString().slice(0, 10);
      doc.save(`integrity-diff-${safe}-${safeWatch}-${date}.pdf`);
    } catch (err) {
      console.error('[integrity] PDF failed', err);
      this.message.error(this.messageError(err), { nzDuration: 8000 });
    }
  }

  // ── helpers ──

  uiFor(watchId: string): WatchUi | null {
    return this.ui()[watchId] ?? null;
  }

  isExpanded(watchId: string): boolean {
    return this.expanded() === watchId;
  }

  fmtBytes(n: number): string {
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
    return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  }

  fmtTimestamp(ts: string): string {
    if (ts === 'baseline') return ts;
    if (ts.length === 16) {
      return `${ts.slice(0, 4)}-${ts.slice(4, 6)}-${ts.slice(6, 8)} `
           + `${ts.slice(9, 11)}:${ts.slice(11, 13)} UTC`;
    }
    return ts;
  }

  private mutateUi(watchId: string, fn: (ui: WatchUi) => void): void {
    const map = { ...this.ui() };
    const cur = map[watchId];
    if (!cur) return;
    const next = { ...cur };
    fn(next);
    map[watchId] = next;
    this.ui.set(map);
  }

  private humanError(err: unknown): string {
    // The backend answers `{ error: <text>, code }`; an HttpErrorResponse is no Error, so
    // without this it fell through to String(err) and showed "[object Object]".
    if (err instanceof HttpErrorResponse) return getApiErrorMessage(err.error, err.message);
    if (err instanceof Error) return err.message;
    return String(err);
  }

  /**
   * `humanError` for a toast. A message renders a string as HTML (ng-zorro binds it with
   * `[innerHTML]`) and the text can be the agent's own (a refusal it reported, or a JSON parse
   * error quoting its payload), so it is escaped here, at the sink. `humanError` stays unescaped
   * because `errorMessage` is rendered by `{{ }}`, which Angular escapes (escaping twice would
   * show `&lt;`).
   */
  private messageError(err: unknown): string {
    return escapeHtml(this.humanError(err));
  }
}

function splitLines(raw: string): string[] {
  return raw
    .split('\n')
    .map((s) => s.trim())
    .filter((s) => s.length > 0 && !s.startsWith('#'));
}
