import {
  Component,
  inject,
  signal,
  computed,
  OnInit,
  OnDestroy,
  input,
  NgZone,
  DestroyRef,
} from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { DatePipe, DecimalPipe } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { NzCardModule } from 'ng-zorro-antd/card';
import { NzButtonModule } from 'ng-zorro-antd/button';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzTagModule } from 'ng-zorro-antd/tag';
import { NzTableModule } from 'ng-zorro-antd/table';
import { NzInputModule } from 'ng-zorro-antd/input';
import { NzSwitchModule } from 'ng-zorro-antd/switch';
import { NzTooltipModule } from 'ng-zorro-antd/tooltip';
import { NzDescriptionsModule } from 'ng-zorro-antd/descriptions';
import { NzModalModule, NzModalService } from 'ng-zorro-antd/modal';
import { NzMessageService } from 'ng-zorro-antd/message';
import { TranslateModule } from '@ngx-translate/core';
import { HttpErrorResponse } from '@angular/common/http';
import { LoadingSpinnerComponent } from '../../shared/components';
import { ServerService } from '../../core/api/server.service';
import { ProcessFavoriteService } from '../../core/api/process-favorite.service';
import { ClusterService } from '../../core/api/cluster.service';
import { ALERT_OBJECT_CREATE_ROLES } from '../../core/utils/server-roles';
import { ProcessFavorite } from '../../core/models/alert-rule.model';
import { ClosedStreamExplainer } from '../../core/services/closed-stream-explainer';
import { Server } from '../../core/models/server.model';
import { escapeHtml } from '../../core/utils/escape-html';

export interface ProcessEntry {
  pid: number;
  ppid: number;
  name: string;
  exe: string;
  cmdline: string;
  status: string;
  user: string;
  cpuPct: number;
  rssMib: number;
  virtMib: number;
  readBytesPerSec: number;
  writeBytesPerSec: number;
  startTime: number;
}

interface TreeNode {
  process: ProcessEntry;
  children: TreeNode[];
  level: number;
  expanded: boolean;
}

interface SparklineHistory {
  cpu: number[];
  rss: number[];
}

@Component({
  selector: 'app-process-list',
  standalone: true,
  imports: [
    DatePipe,
    DecimalPipe,
    FormsModule,
    NzCardModule,
    NzButtonModule,
    NzIconModule,
    NzTagModule,
    NzTableModule,
    NzInputModule,
    NzSwitchModule,
    NzTooltipModule,
    NzDescriptionsModule,
    NzModalModule,
    TranslateModule,
    LoadingSpinnerComponent,
  ],
  templateUrl: './process-list.component.html',
  styleUrl: './process-list.component.scss',
})
export class ProcessListComponent implements OnInit, OnDestroy {
  private readonly serverService = inject(ServerService);
  private readonly favService = inject(ProcessFavoriteService);
  private readonly clusterService = inject(ClusterService);
  private readonly message = inject(NzMessageService);
  private readonly modal = inject(NzModalService);
  private readonly zone = inject(NgZone);
  private readonly destroyRef = inject(DestroyRef);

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
  readonly processes = signal<ProcessEntry[]>([]);
  readonly expandedPid = signal<number | null>(null);
  readonly searchTerm = signal('');
  readonly viewMode = signal<'flat' | 'tree'>('flat');
  readonly favorites = signal<ProcessFavorite[]>([]);
  /** The caller's role in this cluster (`my-role`); `undefined` until known, `null` for a caller
   *  with no member role (a platform admin, a legacy access-grant holder). VEZHA-105. */
  readonly myRole = signal<string | null | undefined>(undefined);
  readonly isPlatformAdmin = signal(false);

  /**
   * Whether to offer "Add favorite" (VEZHA-105): creating a favorite needs the cluster role
   * Manager or higher, so a Viewer is not offered it. A platform admin passes; while `my-role`
   * has not answered the action is not offered (a Viewer never sees it flash); a caller that
   * `my-role` gave no role or refused (a legacy access-grant holder, whom the backend ranks as
   * Owner) is left to the server. Removing a favorite is not gated here.
   */
  readonly canAddFavorite = computed(() => {
    if (this.isPlatformAdmin()) return true;
    const role = this.myRole();
    if (role === undefined) return false;
    return role === null || ALERT_OBJECT_CREATE_ROLES.includes(role);
  });

  searchTermValue = '';
  treeViewValue = false;

  private eventSource: EventSource | null = null;
  private sparklineData = new Map<number, SparklineHistory>();
  private treeExpandedPids = new Set<number>();

  readonly filteredProcesses = computed(() => {
    const term = this.searchTerm().toLowerCase();
    const procs = this.processes();
    if (!term) return procs;
    return procs.filter(
      (p) =>
        p.name.toLowerCase().includes(term) ||
        p.exe.toLowerCase().includes(term) ||
        p.user.toLowerCase().includes(term) ||
        p.cmdline.toLowerCase().includes(term),
    );
  });

  readonly flattenedTree = computed(() => {
    const procs = this.filteredProcesses();
    const pidMap = new Map<number, ProcessEntry>();
    for (const p of procs) pidMap.set(p.pid, p);

    const roots: TreeNode[] = [];
    const nodeMap = new Map<number, TreeNode>();

    for (const p of procs) {
      nodeMap.set(p.pid, {
        process: p,
        children: [],
        level: 0,
        expanded: this.treeExpandedPids.has(p.pid),
      });
    }

    for (const node of nodeMap.values()) {
      const parent = nodeMap.get(node.process.ppid);
      if (parent) {
        parent.children.push(node);
      } else {
        roots.push(node);
      }
    }

    const result: TreeNode[] = [];
    const flatten = (nodes: TreeNode[], level: number): void => {
      for (const node of nodes) {
        node.level = level;
        result.push(node);
        if (node.expanded && node.children.length > 0) {
          flatten(node.children, level + 1);
        }
      }
    };
    flatten(roots, 0);
    return result;
  });

  ngOnInit(): void {
    this.loadServer();
  }

  ngOnDestroy(): void {
    this.closedStream.destroy();
    if (this.eventSource) {
      this.eventSource.onopen = null;
      this.eventSource.onmessage = null;
      this.eventSource.onerror = null;
      this.eventSource.close();
      this.eventSource = null;
    }
    this.sparklineData.clear();
  }

  onSearchChange(): void {
    this.searchTerm.set(this.searchTermValue);
  }

  onViewModeChange(): void {
    this.viewMode.set(this.treeViewValue ? 'tree' : 'flat');
  }

  toggleDetail(pid: number): void {
    this.expandedPid.set(this.expandedPid() === pid ? null : pid);
  }

  toggleTreeNode(node: TreeNode): void {
    node.expanded = !node.expanded;
    if (node.expanded) {
      this.treeExpandedPids.add(node.process.pid);
    } else {
      this.treeExpandedPids.delete(node.process.pid);
    }
    this.processes.set([...this.processes()]);
  }

  getSparkline(pid: number): SparklineHistory | null {
    return this.sparklineData.get(pid) ?? null;
  }

  normalizeRss(values: number[]): number[] {
    const max = Math.max(...values, 1);
    return values.map((v) => (v / max) * 100);
  }

  statusColor(status: string): string {
    if (status === 'Run' || status === 'Running') return 'green';
    if (status === 'Sleep' || status === 'Sleeping') return 'blue';
    if (status === 'Stop' || status === 'Stopped') return 'red';
    if (status === 'Zombie') return 'orange';
    return 'default';
  }

  formatBytes(bytes: number): string {
    if (bytes === 0) return '0';
    if (bytes < 1024) return `${bytes.toFixed(0)}`;
    if (bytes < 1048576) return `${(bytes / 1024).toFixed(1)}K`;
    return `${(bytes / 1048576).toFixed(1)}M`;
  }

  getFavoriteForProcess(proc: ProcessEntry): ProcessFavorite | null {
    return this.favorites().find(
      (f) => proc.cmdline.includes(f.cmdlinePattern)
             || proc.exe.includes(f.cmdlinePattern),
    ) ?? null;
  }

  onAddFavorite(proc: ProcessEntry): void {
    // VEZHA-215: the pattern of a favourite is stored in the cluster and read by every member
    // (GET process-favorites), and an Admin's `cmdline` is the FULL command line, arguments
    // (secrets) included. The agent matches a favourite against the executable only, so the
    // executable (the name when there is none) is both enough and safe to share.
    const pattern = proc.exe || proc.name;
    let displayNameInput = proc.name;
    this.modal.confirm({
      nzTitle: 'Add Process Favorite',
      nzContent: `
        <p>Mark this process as a favorite so it always appears in telemetry
        and can be used in alert rules.</p>
        <p><strong>Cmdline pattern:</strong> <code>${escapeHtml(pattern)}</code></p>
        <p><label>Display name:
          <input id="fav-display-name" class="ant-input"
                 value="${escapeHtml(displayNameInput)}"
                 style="width:100%;margin-top:4px" />
        </label></p>`,
      nzOkText: 'Add Favorite',
      nzOnOk: () => {
        const input = document.getElementById(
          'fav-display-name',
        ) as HTMLInputElement | null;
        displayNameInput = input?.value?.trim() || proc.name;
        const clusterId = this.server()?.clusterId;
        if (!clusterId) return;
        this.favService.create(clusterId, {
          clusterId,
          cmdlinePattern: pattern,
          displayName: displayNameInput,
        }).pipe(takeUntilDestroyed(this.destroyRef)).subscribe({
          next: () => {
            this.message.success('Process added to favorites');
            this.loadFavorites();
          },
          error: (err: unknown) => {
            if (err instanceof HttpErrorResponse && err.status === 409) {
              this.message.warning('Already a favorite');
            } else if (err instanceof HttpErrorResponse && err.status === 403) {
              // the one 403 of this route is the role refusal (VEZHA-105), never a licence
              this.message.error('Adding a favorite needs the Manager role or higher');
            } else {
              this.message.error('Failed to add favorite');
            }
          },
        });
      },
    });
  }

  onRemoveFavorite(favoriteId: string): void {
    const clusterId = this.server()?.clusterId;
    if (!clusterId) return;
    this.favService.delete(clusterId, favoriteId).pipe(takeUntilDestroyed(this.destroyRef)).subscribe({
      next: () => {
        this.message.success('Favorite removed');
        this.loadFavorites();
      },
      error: () => this.message.error('Failed to remove favorite'),
    });
  }

  private loadFavorites(): void {
    const clusterId = this.server()?.clusterId;
    if (!clusterId) return;
    this.favService.getByCluster(clusterId).pipe(takeUntilDestroyed(this.destroyRef)).subscribe({
      next: (favs) => this.favorites.set(favs),
      error: () => {},
    });
  }

  readonly sortByPid = (a: ProcessEntry, b: ProcessEntry): number => a.pid - b.pid;
  readonly sortByName = (a: ProcessEntry, b: ProcessEntry): number =>
    a.name.localeCompare(b.name);
  readonly sortByUser = (a: ProcessEntry, b: ProcessEntry): number =>
    a.user.localeCompare(b.user);
  readonly sortByStatus = (a: ProcessEntry, b: ProcessEntry): number =>
    a.status.localeCompare(b.status);
  readonly sortByCpu = (a: ProcessEntry, b: ProcessEntry): number =>
    a.cpuPct - b.cpuPct;
  readonly sortByRss = (a: ProcessEntry, b: ProcessEntry): number =>
    a.rssMib - b.rssMib;
  readonly sortByVirt = (a: ProcessEntry, b: ProcessEntry): number =>
    a.virtMib - b.virtMib;
  readonly sortByRead = (a: ProcessEntry, b: ProcessEntry): number =>
    a.readBytesPerSec - b.readBytesPerSec;
  readonly sortByWrite = (a: ProcessEntry, b: ProcessEntry): number =>
    a.writeBytesPerSec - b.writeBytesPerSec;

  private loadMyRole(): void {
    this.clusterService.getMyRole(this.clusterId()).pipe(takeUntilDestroyed(this.destroyRef)).subscribe({
      next: (resp) => {
        this.isPlatformAdmin.set(resp.isPlatformAdmin === true);
        this.myRole.set(resp.role);
      },
      error: () => this.myRole.set(null), // non-critical: the server decides
    });
  }

  private loadServer(): void {
    this.loading.set(true);
    this.errorMessage.set('');

    this.serverService.getById(this.clusterId(), this.serverId()).pipe(takeUntilDestroyed(this.destroyRef)).subscribe({
      next: (server) => {
        this.server.set(server);
        this.loading.set(false);
        this.loadFavorites();
        this.loadMyRole();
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
    const url = `${base}?includeProcesses=true`;
    this.eventSource = new EventSource(url, { withCredentials: true });

    this.eventSource.onopen = () => {
      this.zone.run(() => this.connected.set(true));
    };

    this.eventSource.onmessage = (event: MessageEvent) => {
      const data = JSON.parse(event.data as string) as {
        processEntries?: ProcessEntry[];
      };
      if (data.processEntries) {
        this.zone.run(() => this.updateProcesses(data.processEntries!));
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

  private updateProcesses(entries: ProcessEntry[]): void {
    this.processes.set(entries);
    for (const p of entries) {
      let history = this.sparklineData.get(p.pid);
      if (!history) {
        history = { cpu: [], rss: [] };
        this.sparklineData.set(p.pid, history);
      }
      history.cpu.push(p.cpuPct);
      history.rss.push(p.rssMib);
      if (history.cpu.length > 60) history.cpu.shift();
      if (history.rss.length > 60) history.rss.shift();
    }

    this.pruneStaleSparklines(entries);
  }

  private pruneStaleSparklines(entries: ProcessEntry[]): void {
    const activePids = new Set(entries.map((e) => e.pid));
    for (const pid of this.sparklineData.keys()) {
      if (!activePids.has(pid)) {
        this.sparklineData.delete(pid);
      }
    }
  }
}
