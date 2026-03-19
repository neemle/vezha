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
import { AuthService } from '../../core/auth/auth.service';
import { Server } from '../../core/models/server.model';
import { ServiceInfo } from '../../core/models/service.model';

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
  private readonly authService = inject(AuthService);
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
  readonly connected = signal(false);
  readonly services = signal<ServiceInfo[]>([]);
  readonly searchTerm = signal('');
  readonly actionLoading = signal<string | null>(null);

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
      nzContent: `Are you sure you want to stop <b>${this.escapeHtml(svc.displayName || svc.name)}</b>?`,
      nzOkText: 'Stop',
      nzOkDanger: true,
      nzOnOk: () => this.executeAction(svc, 'stop'),
    });
  }

  onRestart(svc: ServiceInfo): void {
    this.modal.confirm({
      nzTitle: 'Restart Service',
      nzContent: `Are you sure you want to restart <b>${this.escapeHtml(svc.displayName || svc.name)}</b>?`,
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
            this.message.error(result.error || `Service ${action} failed`);
          }
        },
        error: (err: unknown) => {
          this.actionLoading.set(null);
          if (err instanceof HttpErrorResponse) {
            const body = err.error as { error?: string } | null;
            this.message.error(body?.error || `Service ${action} failed`);
          } else {
            this.message.error(`Service ${action} failed`);
          }
        },
      });
  }

  private escapeHtml(text: string): string {
    return text
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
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
    const url = `${base}?includeServices=true&token=${encodeURIComponent(token)}`;
    this.eventSource = new EventSource(url);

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
          this.licenseError.set(true);
        }
      });
    };
  }
}
