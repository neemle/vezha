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
import { NzCardModule } from 'ng-zorro-antd/card';
import { NzButtonModule } from 'ng-zorro-antd/button';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzTagModule } from 'ng-zorro-antd/tag';
import { NzTableModule } from 'ng-zorro-antd/table';
import { NzInputModule } from 'ng-zorro-antd/input';
import { NzTooltipModule } from 'ng-zorro-antd/tooltip';
import { NzModalService } from 'ng-zorro-antd/modal';
import { NzMessageService } from 'ng-zorro-antd/message';
import { HttpErrorResponse } from '@angular/common/http';
import { TranslateModule } from '@ngx-translate/core';
import { LoadingSpinnerComponent } from '../../shared/components';
import { ServerService } from '../../core/api/server.service';
import { ClusterService } from '../../core/api/cluster.service';
import {
  isGrantHolderAnswer,
  MyRole,
  roleAllows,
  SERVER_MANAGER_ROLES,
  SERVICE_CONTROL_AVAILABLE_TOKEN,
} from '../../core/utils/server-roles';
import { ClosedStreamExplainer } from '../../core/services/closed-stream-explainer';
import { Server } from '../../core/models/server.model';
import { ServiceInfo } from '../../core/models/service.model';
import { escapeHtml } from '../../core/utils/escape-html';

@Component({
  selector: 'app-service-list',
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
    TranslateModule,
    LoadingSpinnerComponent,
  ],
  templateUrl: './service-list.component.html',
  styleUrl: './service-list.component.scss',
})
export class ServiceListComponent implements OnInit, OnDestroy {
  private readonly serverService = inject(ServerService);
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
  readonly services = signal<ServiceInfo[]>([]);
  readonly searchTerm = signal('');
  readonly actionLoading = signal<string | null>(null);

  /** VEZHA-198: the caller's role in the server's cluster; null until known (or if it failed). */
  private readonly myRole = signal<MyRole | null>(null);
  /** `my-role` answered 403 after the server loaded: a legacy access-grant holder (Owner rank). */
  private readonly grantHolder = signal(false);
  /** The backend's Manager gate (0x000B000A) for start / stop / restart. */
  readonly canControl = computed(() =>
    roleAllows(this.myRole(), SERVER_MANAGER_ROLES, this.grantHolder()),
  );
  /**
   * Whether to show the start / stop / restart buttons: only while the agent implements service
   * control (it does not today, VEZHA-198: `SERVICE_CONTROL_AVAILABLE`) and only to a caller who
   * may use it. A Viewer sees none either way.
   */
  private readonly controlAvailable = inject(SERVICE_CONTROL_AVAILABLE_TOKEN);
  readonly showServiceControl = computed(() => this.controlAvailable && this.canControl());

  searchTermValue = '';
  private eventSource: EventSource | null = null;

  readonly filteredServices = computed(() => {
    const term = this.searchTerm().toLowerCase();
    const svcs = this.services();
    if (!term) return svcs;
    return svcs.filter(
      (s) =>
        s.name.toLowerCase().includes(term) ||
        s.displayName.toLowerCase().includes(term) ||
        s.description.toLowerCase().includes(term),
    );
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
  }

  onSearchChange(): void {
    this.searchTerm.set(this.searchTermValue);
  }

  statusColor(status: string): string {
    if (status === 'running') return 'green';
    if (status === 'stopped' || status === 'failed') return 'red';
    if (status === 'inactive') return 'orange';
    return 'default';
  }

  onStart(svc: ServiceInfo): void {
    this.executeAction(svc, 'start');
  }

  onStop(svc: ServiceInfo): void {
    if (svc.isAgent) return;
    this.modal.confirm({
      nzTitle: 'Stop Service',
      nzContent: `Are you sure you want to stop <b>${escapeHtml(svc.displayName || svc.name)}</b>?`,
      nzOkText: 'Stop',
      nzOkDanger: true,
      nzOnOk: () => this.executeAction(svc, 'stop'),
    });
  }

  onRestart(svc: ServiceInfo): void {
    this.modal.confirm({
      nzTitle: 'Restart Service',
      nzContent: `Are you sure you want to restart <b>${escapeHtml(svc.displayName || svc.name)}</b>?`,
      nzOkText: 'Restart',
      nzOnOk: () => this.executeAction(svc, 'restart'),
    });
  }

  readonly sortByName = (a: ServiceInfo, b: ServiceInfo): number =>
    (a.displayName || a.name).localeCompare(b.displayName || b.name);
  readonly sortByStatus = (a: ServiceInfo, b: ServiceInfo): number =>
    a.status.localeCompare(b.status);
  readonly sortByEnabled = (a: ServiceInfo, b: ServiceInfo): number =>
    Number(b.enabled) - Number(a.enabled);

  private executeAction(svc: ServiceInfo, action: 'start' | 'stop' | 'restart'): void {
    const loadingKey = `${svc.name}:${action}`;
    this.actionLoading.set(loadingKey);

    this.serverService
      .controlService(this.clusterId(), this.serverId(), svc.name, action)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (result) => {
          this.actionLoading.set(null);
          if (result.success) {
            this.message.success(`Service ${action} successful`);
          } else {
            // the text the agent reported is shown as text: a message renders a string as HTML
            this.message.error(escapeHtml(result.error || `Service ${action} failed`));
          }
        },
        error: (err: unknown) => {
          this.actionLoading.set(null);
          if (err instanceof HttpErrorResponse) {
            const body = err.error as { error?: string } | null;
            this.message.error(escapeHtml(body?.error || `Service ${action} failed`));
          } else {
            this.message.error(`Service ${action} failed`);
          }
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

  /** VEZHA-198: which actions to offer; no answer offers none (the server decides anyway). */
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
          this.myRole.set(null);
          this.grantHolder.set(isGrantHolderAnswer(err));
        },
      });
  }

  private connectSSE(): void {
    if (typeof EventSource === 'undefined') return;
    const base = `/api/clusters/${this.clusterId()}/servers/${this.serverId()}/live-telemetry`;
    const url = `${base}?includeServices=true`;
    this.eventSource = new EventSource(url, { withCredentials: true });

    this.eventSource.onopen = () => {
      this.zone.run(() => this.connected.set(true));
    };

    this.eventSource.onmessage = (event: MessageEvent) => {
      const data = JSON.parse(event.data as string) as {
        services?: ServiceInfo[];
      };
      if (data.services) {
        this.zone.run(() => this.services.set(data.services!));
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
