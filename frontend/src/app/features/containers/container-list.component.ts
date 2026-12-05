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
import { FormsModule } from '@angular/forms';
import { Router } from '@angular/router';
import { NzCardModule } from 'ng-zorro-antd/card';
import { NzButtonModule } from 'ng-zorro-antd/button';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzTagModule } from 'ng-zorro-antd/tag';
import { NzTableModule } from 'ng-zorro-antd/table';
import { NzInputModule } from 'ng-zorro-antd/input';
import { NzTooltipModule } from 'ng-zorro-antd/tooltip';
import { NzModalService } from 'ng-zorro-antd/modal';
import { NzMessageService } from 'ng-zorro-antd/message';
import { NzCollapseModule } from 'ng-zorro-antd/collapse';
import { NzDrawerModule } from 'ng-zorro-antd/drawer';
import { DecimalPipe } from '@angular/common';
import { HttpErrorResponse } from '@angular/common/http';
import { TranslateModule } from '@ngx-translate/core';
import { LoadingSpinnerComponent } from '../../shared/components';
import { ServerService } from '../../core/api/server.service';
import { ClusterService } from '../../core/api/cluster.service';
import { ClosedStreamExplainer } from '../../core/services/closed-stream-explainer';
import { getApiErrorMessage } from '../../core/utils/type-guards';
import {
  isGrantHolderAnswer,
  MyRole,
  roleAllows,
  SERVER_ADMIN_ROLES,
  SERVER_MANAGER_ROLES,
} from '../../core/utils/server-roles';
import { Server } from '../../core/models/server.model';
import { ContainerInfo } from '../../core/models/container.model';
import { escapeHtml, escapedApiError } from '../../core/utils/escape-html';

interface ContainerGroup {
  stackName: string;
  containers: ContainerInfo[];
}

@Component({
  selector: 'app-container-list',
  standalone: true,
  imports: [
    FormsModule,
    NzCardModule,
    NzButtonModule,
    NzIconModule,
    NzTagModule,
    NzTableModule,
    NzInputModule,
    NzTooltipModule,
    NzCollapseModule,
    NzDrawerModule,
    TranslateModule,
    LoadingSpinnerComponent,
    DecimalPipe,
  ],
  templateUrl: './container-list.component.html',
  styleUrl: './container-list.component.scss',
})
export class ContainerListComponent implements OnInit, OnDestroy {
  private readonly serverService = inject(ServerService);
  private readonly clusterService = inject(ClusterService);
  private readonly message = inject(NzMessageService);
  private readonly modal = inject(NzModalService);
  private readonly router = inject(Router);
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
  readonly connected = signal(false);
  readonly containers = signal<ContainerInfo[]>([]);
  readonly searchTerm = signal('');
  readonly actionLoading = signal<string | null>(null);
  readonly pruneLoading = signal(false);

  /** VEZHA-217: the caller's role in the server's cluster; null until known (or if it failed). */
  private readonly myRole = signal<MyRole | null>(null);
  /** `my-role` answered 403 after the server loaded: a legacy access-grant holder (Owner rank). */
  private readonly grantHolder = signal(false);
  /** Start / stop / restart and prune images: the backend's Manager gate (0x000B000A). */
  readonly canControl = computed(() =>
    roleAllows(this.myRole(), SERVER_MANAGER_ROLES, this.grantHolder()),
  );
  /** Logs (0x000B000C) and exec (0x000B0009): the backend's Admin gate. */
  readonly canReadLogs = computed(() =>
    roleAllows(this.myRole(), SERVER_ADMIN_ROLES, this.grantHolder()),
  );
  readonly canExec = computed(() =>
    roleAllows(this.myRole(), SERVER_ADMIN_ROLES, this.grantHolder()),
  );

  readonly logsVisible = signal(false);
  readonly logsLoading = signal(false);
  readonly logsContent = signal('');
  readonly logsContainerName = signal('');
  private logsContainerId = '';

  searchTermValue = '';
  private eventSource: EventSource | null = null;
  /** VEZHA-221: explains a CLOSED stream with one access probe (shared helper). */
  private readonly closedStream = new ClosedStreamExplainer();

  readonly filteredContainers = computed(() => {
    const term = this.searchTerm().toLowerCase();
    const ctrs = this.containers();
    if (!term) return ctrs;
    return ctrs.filter(
      (c) =>
        c.name.toLowerCase().includes(term) ||
        c.image.toLowerCase().includes(term) ||
        c.stackName.toLowerCase().includes(term) ||
        c.serviceName.toLowerCase().includes(term),
    );
  });

  readonly groupedContainers = computed((): ContainerGroup[] => {
    const filtered = this.filteredContainers();
    const groups = new Map<string, ContainerInfo[]>();
    for (const c of filtered) {
      const key = c.stackName || '';
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key)!.push(c);
    }
    return Array.from(groups.entries())
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([stackName, containers]) => ({ stackName, containers }));
  });

  ngOnInit(): void {
    this.loadServer();
  }

  ngOnDestroy(): void {
    this.closedStream.destroy();
    this.closeEventSource();
  }

  onSearchChange(): void {
    this.searchTerm.set(this.searchTermValue);
  }

  stateColor(state: string): string {
    if (state === 'running') return 'green';
    if (state === 'exited' || state === 'dead') return 'red';
    if (state === 'paused') return 'orange';
    if (state === 'restarting') return 'blue';
    return 'default';
  }

  shortenImage(image: string): string {
    const parts = image.split('/');
    return parts[parts.length - 1];
  }

  /**
   * VEZHA-208 E-CONT-2: a running container the agent has no stats for (the first cycles after it
   * appears, or an engine that does not answer for it). The wire has no "no value" for a number, so
   * the agent sends zeros; a running container that HAS stats always has a memory usage and a
   * limit above zero (the limit is the host's memory when the container is unlimited), so both
   * zero means "no stats" and the table draws a dash instead of a false `0 %` and `0 MiB`. A
   * container that is not running keeps its zeros.
   */
  statsMissing(c: ContainerInfo): boolean {
    return c.state === 'running' && c.memoryMib === 0 && c.memoryLimitMib === 0;
  }

  formatPorts(ports: ContainerInfo['ports']): string {
    return ports
      .filter((p) => p.publicPort > 0)
      .map((p) => `${p.publicPort}:${p.privatePort}/${p.protocol}`)
      .join(', ');
  }

  onStart(c: ContainerInfo): void {
    this.executeAction(c, 'start');
  }

  onStop(c: ContainerInfo): void {
    this.modal.confirm({
      nzTitle: 'Stop Container',
      nzContent: `Are you sure you want to stop <b>${escapeHtml(c.name)}</b>?`,
      nzOkText: 'Stop',
      nzOkDanger: true,
      nzOnOk: () => this.executeAction(c, 'stop'),
    });
  }

  onRestart(c: ContainerInfo): void {
    this.modal.confirm({
      nzTitle: 'Restart Container',
      nzContent: `Are you sure you want to restart <b>${escapeHtml(c.name)}</b>?`,
      nzOkText: 'Restart',
      nzOnOk: () => this.executeAction(c, 'restart'),
    });
  }

  onViewLogs(c: ContainerInfo): void {
    this.logsContainerId = c.containerId;
    this.logsContainerName.set(c.name);
    this.logsVisible.set(true);
    this.fetchLogs();
  }

  closeLogs(): void {
    this.logsVisible.set(false);
    this.logsContent.set('');
  }

  refreshLogs(): void {
    this.fetchLogs();
  }

  copyLogs(): void {
    navigator.clipboard.writeText(this.logsContent()).then(
      () => this.message.success('Logs copied to clipboard'),
      () => this.message.error('Failed to copy logs'),
    );
  }

  onExec(c: ContainerInfo): void {
    void this.router.navigate(['/clusters', this.clusterId(), 'servers', this.serverId(), 'docker-exec', c.containerId]);
  }

  onPruneImages(): void {
    this.modal.confirm({
      nzTitle: 'Prune Unused Images',
      nzContent: 'This will remove all dangling Docker images. Continue?',
      nzOkText: 'Prune',
      nzOkDanger: true,
      nzOnOk: () => {
        this.pruneLoading.set(true);
        this.serverService
          .pruneDockerImages(this.clusterId(), this.serverId())
          .pipe(takeUntilDestroyed(this.destroyRef))
          .subscribe({
            next: (result) => {
              this.pruneLoading.set(false);
              if (result.success) {
                this.message.success('Unused images pruned');
              } else {
                // the text the agent reported is shown as text: a message renders a string as HTML
                this.message.error(escapeHtml(result.error || 'Prune failed'));
              }
            },
            error: (err: unknown) => {
              this.pruneLoading.set(false);
              // The server's own text (the 403 of the Manager gate, 0x000B000A), not a blanket
              // failure; shown as text (VEZHA-198).
              this.message.error(
                err instanceof HttpErrorResponse
                  ? escapedApiError(err.error, 'Prune failed')
                  : 'Prune failed',
              );
            },
          });
      },
    });
  }

  private executeAction(c: ContainerInfo, action: 'start' | 'stop' | 'restart'): void {
    const loadingKey = `${c.containerId}:${action}`;
    this.actionLoading.set(loadingKey);

    this.serverService
      .controlContainer(this.clusterId(), this.serverId(), c.containerId, action)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (result) => {
          this.actionLoading.set(null);
          if (result.success) {
            this.message.success(`Container ${action} successful`);
          } else {
            // the text the agent reported is shown as text: a message renders a string as HTML
            this.message.error(escapeHtml(result.error || `Container ${action} failed`));
          }
        },
        error: (err: unknown) => {
          this.actionLoading.set(null);
          if (err instanceof HttpErrorResponse) {
            this.message.error(escapedApiError(err.error, `Container ${action} failed`));
          } else {
            this.message.error(`Container ${action} failed`);
          }
        },
      });
  }

  private fetchLogs(): void {
    this.logsLoading.set(true);
    this.serverService
      .getContainerLogs(this.clusterId(), this.serverId(), this.logsContainerId)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (result) => {
          this.logsLoading.set(false);
          this.logsContent.set(result.output || result.error || 'No logs available');
        },
        error: (err: unknown) => {
          this.logsLoading.set(false);
          // The server's own text (e.g. the 403 of the Admin gate), not a blanket failure.
          this.logsContent.set(
            err instanceof HttpErrorResponse
              ? getApiErrorMessage(err.error, 'Failed to load logs')
              : 'Failed to load logs',
          );
        },
      });
  }

  private loadServer(): void {
    this.loading.set(true);
    this.errorMessage.set('');

    this.serverService
      .getById(this.clusterId(), this.serverId())
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (server) => {
          this.server.set(server);
          this.loading.set(false);
          this.loadMyRole(server.clusterId);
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

  /**
   * VEZHA-217: which actions to offer. No answer (an error) offers none of the gated ones; the
   * server decides in any case.
   */
  private loadMyRole(clusterId: string): void {
    this.clusterService
      .getMyRole(clusterId)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (me) => {
          this.grantHolder.set(false);
          this.myRole.set(me);
        },
        error: (err: unknown) => {
          // Reached only after the server itself loaded, so a 403 can only be a legacy
          // access-grant holder (see `isGrantHolderAnswer`, shared with the server list); any
          // other failure offers nothing gated (the server decides anyway).
          this.myRole.set(null);
          this.grantHolder.set(isGrantHolderAnswer(err));
        },
      });
  }

  private connectSSE(): void {
    if (typeof EventSource === 'undefined') return;
    const base = `/api/clusters/${this.clusterId()}/servers/${this.serverId()}/live-telemetry`;
    const url = `${base}?includeContainers=true`;
    this.eventSource = new EventSource(url, { withCredentials: true });

    this.eventSource.onopen = () => {
      this.zone.run(() => this.connected.set(true));
    };

    this.eventSource.onmessage = (event: MessageEvent) => {
      const data = JSON.parse(event.data as string) as {
        containers?: ContainerInfo[];
      };
      if (data.containers) {
        this.zone.run(() => this.containers.set(data.containers!));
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
   * VEZHA-221: the EventSource ended CLOSED, i.e. the browser got a refusal
   * (403/404/...) and gave up. The browser hides which, and the backend ends a
   * revoked stream without a final event, so ask the server's detail route
   * ONCE: 403/404 means access was revoked (say so); anything else keeps the
   * licence message this screen always showed for a refused stream. Runs at
   * most once per component: a CLOSED source never reopens.
   */
  private async explainClosedStream(): Promise<void> {
    const verdict = await this.closedStream.explain(this.clusterId(), this.serverId());
    if (verdict === null) return;
    this.zone.run(() => {
      if (verdict === 'revoked') this.accessRevoked.set(true);
      else this.licenseError.set(true);
    });
  }

  private closeEventSource(): void {
    if (this.eventSource) {
      this.eventSource.onopen = null;
      this.eventSource.onmessage = null;
      this.eventSource.onerror = null;
      this.eventSource.close();
      this.eventSource = null;
    }
  }
}
