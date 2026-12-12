import { Component, inject, signal, OnInit, input } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Router, RouterLink } from '@angular/router';
import { NzAlertModule } from 'ng-zorro-antd/alert';
import { NzCardModule } from 'ng-zorro-antd/card';
import { NzButtonModule } from 'ng-zorro-antd/button';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzTagModule } from 'ng-zorro-antd/tag';
import { NzTableModule } from 'ng-zorro-antd/table';
import { NzDividerModule } from 'ng-zorro-antd/divider';
import { NzInputModule } from 'ng-zorro-antd/input';
import { NzDropDownModule } from 'ng-zorro-antd/dropdown';
import { NzMenuModule } from 'ng-zorro-antd/menu';
import { TranslateModule } from '@ngx-translate/core';
import { NzModalService } from 'ng-zorro-antd/modal';
import { NzMessageService } from 'ng-zorro-antd/message';
import { HttpErrorResponse } from '@angular/common/http';
import { IngestStateComponent, LoadingSpinnerComponent } from '../../shared/components';
import { RelativeTimePipe, LocalDatetimePipe } from '../../shared/pipes';
import { AuthService } from '../../core/auth/auth.service';
import { ServerService } from '../../core/api/server.service';
import { ClusterService } from '../../core/api/cluster.service';
import { Server } from '../../core/models/server.model';
import { MyRole, isGrantHolderAnswer } from '../../core/utils/server-roles';
import { McpServerCardComponent } from './mcp-server-card.component';
import {
  ServerLicenseAssignment,
  DailyLicenseLog,
} from '../../core/models/platform-admin.model';

@Component({
  selector: 'app-server-detail',
  standalone: true,
  imports: [
    FormsModule,
    RouterLink,
    NzAlertModule,
    NzCardModule,
    NzButtonModule,
    NzIconModule,
    NzTagModule,
    NzTableModule,
    NzDividerModule,
    NzInputModule,
    NzDropDownModule,
    NzMenuModule,
    TranslateModule,
    LoadingSpinnerComponent,
    IngestStateComponent,
    RelativeTimePipe,
    LocalDatetimePipe,
    McpServerCardComponent,
  ],
  templateUrl: './server-detail.component.html',
  styleUrl: './server-detail.component.scss',
})
export class ServerDetailComponent implements OnInit {
  private readonly serverService = inject(ServerService);
  private readonly clusterService = inject(ClusterService);
  private readonly router = inject(Router);
  private readonly modal = inject(NzModalService);
  private readonly message = inject(NzMessageService);
  readonly clusterId = input.required<string>();
  readonly id = input.required<string>();

  readonly server = signal<Server | null>(null);
  readonly loading = signal(false);
  readonly errorMessage = signal('');
  readonly isAdmin = signal(false);
  /** A platform admin: the licence alert links to the admin page of the server's licences. */
  readonly isPlatformAdmin = inject(AuthService).isPlatformAdmin;
  /** The caller's `my-role` answer (the MCP card decides what to show from it). */
  readonly me = signal<MyRole | null>(null);
  /** `my-role` answered 403 although the server loaded: a legacy access-grant holder. */
  readonly grantHolder = signal(false);
  readonly assignments = signal<ServerLicenseAssignment[]>([]);
  /** Whether `assignments` is an ANSWER: 'loading' until the call returns, 'failed' when it could not be
   *  read. An empty list means "this server never had a licence" only in 'loaded' (E-UX3, Q8): the licence
   *  alert says nothing about the server's licence history in the other two states. */
  readonly assignmentsState = signal<'loading' | 'loaded' | 'failed'>('loading');
  readonly licenseLog = signal<DailyLicenseLog[]>([]);
  readonly editingAlias = signal(false);
  readonly savingAlias = signal(false);
  aliasValue = '';

  ngOnInit(): void {
    this.loadServer();
  }

  navigateToLiveView(): void {
    const s = this.server();
    if (s) void this.router.navigate(['/clusters', s.clusterId, 'servers', s.id, 'live-view']);
  }

  navigateToHistorical(): void {
    const s = this.server();
    if (s) void this.router.navigate(['/clusters', s.clusterId, 'servers', s.id, 'historical']);
  }

  navigateToExplorer(): void {
    const s = this.server();
    if (s) void this.router.navigate(['/clusters', s.clusterId, 'servers', s.id, 'explorer']);
  }

  hasLicense720(): boolean {
    const s = this.server();
    if (!s) return false;
    return s.effectiveLicenseLevel === '720'
      || s.effectiveLicenseLevel === 'Total';
  }

  hasLicenseTotal(): boolean {
    const s = this.server();
    if (!s) return false;
    return s.effectiveLicenseLevel === 'Total';
  }

  onGatedAction(action: 'processes' | 'terminal' | 'vnc' | 'services' | 'containers' | 'web-stats' | 'stream-web' | 'integrity'): void {
    const s = this.server();
    if (!s) return;
    if (action === 'containers' || action === 'integrity') {
      if (!this.hasLicenseTotal()) {
        this.showLicenseRequiredModal(action);
        return;
      }
    } else if (!this.hasLicense720()) {
      this.showLicenseRequiredModal(action);
      return;
    }
    void this.router.navigate(['/clusters', s.clusterId, 'servers', s.id, action]);
  }

  /** Sub-nav visibility rules per Option A (split by source type).
   *  Absent (undefined) is treated as "unknown / no telemetry yet" →
   *  hide, same as `false`. */
  showWebStatsLink(): boolean {
    return this.hasLicense720() && this.server()?.webNativeDetected === true;
  }

  showStreamWebLink(): boolean {
    return this.hasLicense720() && this.server()?.webStreamDetected === true;
  }

  /** Non-empty when the agent saw a web server running but its access
   *  log is disabled (→ /dev/null). We render a warning tag so the
   *  operator knows why Web Stats / Stream Web shows nothing rather
   *  than leaving them to guess. */
  webLogsDisabled(): string[] {
    return this.server()?.webLogsDisabled ?? [];
  }

  /** The Remote Desktop action is pointless on a headless server.
   *  Keep it visible when the capability is unknown (legacy agents,
   *  pre-connect) and only hide on an explicit `false` from a modern
   *  agent — so the worst failure mode is "button visible, VNC shows
   *  blank" instead of "useful feature silently missing". */
  showRemoteDesktop(): boolean {
    return this.server()?.hasGui !== false;
  }

  navigateToClusterServers(): void {
    const s = this.server();
    if (s) void this.router.navigate(['/clusters', s.clusterId, 'servers']);
  }

  startAliasEdit(): void {
    const s = this.server();
    this.aliasValue = s?.alias ?? s?.hostname ?? '';
    this.editingAlias.set(true);
  }

  cancelAliasEdit(): void {
    this.editingAlias.set(false);
  }

  saveAlias(): void {
    const s = this.server();
    if (!s) return;

    const trimmed = this.aliasValue.trim();
    const aliasToSend = trimmed === s.hostname ? '' : trimmed;

    this.savingAlias.set(true);
    this.serverService.update(s.clusterId, s.id, { alias: aliasToSend }).subscribe({
      next: (updated) => {
        this.server.set(updated);
        this.editingAlias.set(false);
        this.savingAlias.set(false);
        this.message.success('Alias updated');
      },
      error: () => {
        this.savingAlias.set(false);
        this.message.error('Failed to update alias');
      },
    });
  }

  private showLicenseRequiredModal(feature: string): void {
    const labels: Record<string, string> = {
      processes: 'Process Monitoring',
      terminal: 'Terminal Access',
      vnc: 'Remote Desktop',
      services: 'Service Management',
      containers: 'Container Management',
      'web-stats': 'Web Stats',
      'stream-web': 'Stream Web',
      integrity: 'Directory Integrity',
    };
    const totalGated = feature === 'containers' || feature === 'integrity';
    const licenseRequired = totalGated ? 'Total' : 'Level 720 or higher';
    this.modal.info({
      nzTitle: 'License Upgrade Required',
      nzContent: `"${labels[feature]}" requires a ${licenseRequired} license. `
        + 'Please upgrade your license to access this feature.',
      nzOkText: 'OK',
    });
  }

  private loadServer(): void {
    this.loading.set(true);
    this.errorMessage.set('');

    this.serverService.getById(this.clusterId(), this.id()).subscribe({
      next: (server) => {
        this.server.set(server);
        this.loading.set(false);
        this.loadLicenseData(server.id);
        this.clusterService.getMyRole(server.clusterId).subscribe({
          next: (result) => {
            const role = result.role;
            this.me.set(result);
            this.grantHolder.set(false);
            this.isAdmin.set(
              result.isPlatformAdmin ||
                role === 'Owner' ||
                role === 'Admin',
            );
          },
          error: (err: unknown) => {
            this.isAdmin.set(false);
            // VEZHA-25 A6: the server loaded, `my-role` says 403: a legacy access-grant holder
            // (ranked as Owner by the backend), who may use the MCP settings, probe and kill switch.
            this.me.set(null);
            this.grantHolder.set(isGrantHolderAnswer(err));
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

  private loadLicenseData(serverId: string): void {
    const clusterId = this.clusterId();
    this.assignmentsState.set('loading');
    this.serverService.getLicenseAssignments(clusterId, serverId).subscribe({
      next: (a) => {
        this.assignments.set(a);
        this.assignmentsState.set('loaded');
      },
      error: () => this.assignmentsState.set('failed'),
    });
    this.serverService.getLicenseLog(clusterId, serverId).subscribe({
      next: (l) => this.licenseLog.set(l),
    });
  }
}
