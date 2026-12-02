import { Component, computed, inject, signal, OnInit, input } from '@angular/core';
import { Router } from '@angular/router';
import { FormsModule } from '@angular/forms';
import { NzCardModule } from 'ng-zorro-antd/card';
import { NzButtonModule } from 'ng-zorro-antd/button';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzInputModule } from 'ng-zorro-antd/input';
import { NzFormModule } from 'ng-zorro-antd/form';
import { NzSelectModule } from 'ng-zorro-antd/select';
import { NzTagModule } from 'ng-zorro-antd/tag';
import { NzDividerModule } from 'ng-zorro-antd/divider';
import { NzCheckboxModule } from 'ng-zorro-antd/checkbox';
import { NzTableModule } from 'ng-zorro-antd/table';
import { TranslateModule } from '@ngx-translate/core';
import { NzModalService } from 'ng-zorro-antd/modal';
import { NzMessageService } from 'ng-zorro-antd/message';
import { HttpErrorResponse } from '@angular/common/http';
import { LoadingSpinnerComponent } from '../../shared/components';
import { RelativeTimePipe } from '../../shared/pipes';
import { ClusterService } from '../../core/api/cluster.service';
import {
  Cluster,
  UpdateClusterDto,
  ClusterMember,
  ClusterInvitation,
  AddClusterMemberDto,
} from '../../core/models/cluster.model';
import { DEFAULT_CHART_IDS } from '../../core/models/chart-groups';
import { MetricCatalog } from '../../core/services/metric-catalog.service';
import { getApiErrorMessage } from '../../core/utils/type-guards';
import {
  AUDIT_READ_ROLES,
  MyRole,
  isGrantHolderAnswer,
  roleAllows,
} from '../../core/utils/server-roles';
import { escapeHtml, escapedApiError } from '../../core/utils/escape-html';
import { mayUseChannels } from '../../core/utils/channel-roles';
import { McpTokensCardComponent } from './mcp-tokens-card.component';

@Component({
  selector: 'app-cluster-detail',
  standalone: true,
  imports: [
    FormsModule,
    NzCardModule,
    NzButtonModule,
    NzIconModule,
    NzInputModule,
    NzFormModule,
    NzSelectModule,
    NzTagModule,
    NzDividerModule,
    NzCheckboxModule,
    NzTableModule,
    TranslateModule,
    LoadingSpinnerComponent,
    RelativeTimePipe,
    McpTokensCardComponent,
  ],
  templateUrl: './cluster-detail.component.html',
  styleUrl: './cluster-detail.component.scss',
})
export class ClusterDetailComponent implements OnInit {
  private readonly clusterService = inject(ClusterService);
  private readonly router = inject(Router);
  private readonly message = inject(NzMessageService);
  private readonly modal = inject(NzModalService);

  readonly id = input.required<string>();

  readonly cluster = signal<Cluster | null>(null);
  readonly loading = signal(false);
  readonly saving = signal(false);
  readonly savingCharts = signal(false);
  readonly inviting = signal(false);
  readonly selectedChartSet = signal<Set<string>>(new Set(DEFAULT_CHART_IDS));
  readonly errorMessage = signal('');
  readonly members = signal<ClusterMember[]>([]);
  readonly invitations = signal<ClusterInvitation[]>([]);

  /** The curated live-view charts, from the metric catalog; their ids are the ones the server validates (BR-012). */
  readonly chartGroups = inject(MetricCatalog).chartGroups;

  /** The caller's role in this cluster (`my-role`), null while it loads and when it cannot be
   *  read, so the Audit button stays hidden (fail closed) until it is known (VEZHA-207). The
   *  backend stays the authority (`get_audit_by_cluster`: 403 for a Viewer or Manager). */
  private readonly myRole = signal<MyRole | null>(null);
  /** `my-role` answered 403 although the cluster itself loaded: only a legacy access-grant
   *  holder, whom the backend ranks as Owner, gets that answer. */
  private readonly myRoleForbidden = signal(false);

  /** The Audit button: Owner, Admin, platform admin, grant holder. */
  readonly canReadAudit = computed(() =>
    roleAllows(
      this.myRole(),
      AUDIT_READ_ROLES,
      this.myRoleForbidden() && this.cluster() !== null,
    ),
  );

  /** The Notification channels button (VEZHA-208 S7c): Owner, Admin, Manager, platform admin,
   *  grant holder (`CHANNEL_USE_ROLES`). A Viewer would only get the 403 `0x00110002`. */
  readonly canUseChannels = computed(() =>
    mayUseChannels(this.myRole(), this.myRoleForbidden() && this.cluster() !== null),
  );

  /** VEZHA-25 A6: what the MCP token card reads to decide what it shows (it asks the backend
   *  nothing until the role is one the backend answers). */
  readonly mcpMe = computed(() => this.myRole());
  readonly mcpGrantHolder = computed(() => this.myRoleForbidden() && this.cluster() !== null);

  // Monitored metrics (system collectors). The ids are the names the backend maps to the
  // agent's collection features (`web_stats` is feature 16: the access-log tailer and the
  // Stream Web collector). One list: the default of a cluster that never saved its metrics
  // (`enabledCollectors` null = everything) is derived from it, so the two cannot drift apart
  // again (VEZHA-155: `web_stats` was missing, and saving the list switched the web collectors off).
  readonly collectorOptions = [
    { id: 'cpu', label: 'CPU' },
    { id: 'memory', label: 'Memory' },
    { id: 'disk_io', label: 'Disk I/O' },
    { id: 'network', label: 'Network' },
    { id: 'filesystem', label: 'Filesystem' },
    { id: 'ssl', label: 'SSL Certificates' },
    { id: 'web_stats', label: 'Web Stats' },
  ];
  readonly ALL_COLLECTORS = this.collectorOptions.map((item) => item.id);
  readonly enabledCollectorSet = signal<Set<string>>(new Set(this.ALL_COLLECTORS));
  readonly savingCollectors = signal(false);

  editName = '';
  editOfflineThreshold: number | null = null;
  inviteEmail = '';
  inviteRole = 'Viewer';

  ngOnInit(): void {
    this.loadCluster();
    this.loadMyRole();
    this.loadMembers();
    this.loadInvitations();
  }

  navigateToServers(): void {
    const c = this.cluster();
    if (c) {
      void this.router.navigate(['/clusters', c.id, 'servers']);
    }
  }

  navigateToIncidents(): void {
    const c = this.cluster();
    if (c) {
      void this.router.navigate(['/clusters', c.id, 'incidents']);
    }
  }

  navigateToChannels(): void {
    const c = this.cluster();
    if (c) {
      void this.router.navigate(['/clusters', c.id, 'notification-channels']);
    }
  }

  navigateToAudit(): void {
    const c = this.cluster();
    if (c) {
      void this.router.navigate(['/clusters', c.id, 'audit']);
    }
  }

  onUpdate(): void {
    const clusterId = this.id();
    const dto: UpdateClusterDto = {};

    if (this.editName) {
      dto.name = this.editName;
    }
    if (this.editOfflineThreshold !== null) {
      dto.offlineThresholdSeconds = this.editOfflineThreshold;
    }

    this.saving.set(true);

    this.clusterService.update(clusterId, dto).subscribe({
      next: (updated) => {
        this.cluster.set(updated);
        this.saving.set(false);
        this.message.success('Cluster updated');
      },
      error: (err: unknown) => {
        this.saving.set(false);
        if (err instanceof HttpErrorResponse) {
          this.message.error(escapedApiError(err.error, `Failed to update: ${err.statusText}`));
        }
      },
    });
  }

  onInvite(): void {
    if (!this.inviteEmail || !this.inviteRole) return;

    this.inviting.set(true);
    const dto: AddClusterMemberDto = {
      email: this.inviteEmail,
      role: this.inviteRole,
    };

    this.clusterService.addMember(this.id(), dto).subscribe({
      next: () => {
        this.inviting.set(false);
        this.inviteEmail = '';
        this.message.success('Member invited');
        this.loadMembers();
        this.loadInvitations();
      },
      error: (err: unknown) => {
        this.inviting.set(false);
        if (err instanceof HttpErrorResponse) {
          this.message.error(escapedApiError(err.error, 'Failed to invite member'));
        }
      },
    });
  }

  removeMember(userId: string): void {
    this.clusterService.removeMember(this.id(), userId).subscribe({
      next: () => {
        this.message.success('Member removed');
        this.loadMembers();
      },
      error: (err: unknown) => {
        if (err instanceof HttpErrorResponse) {
          this.message.error(escapedApiError(err.error, 'Failed to remove member'));
        }
      },
    });
  }

  updateInvitationRole(invitationId: string, role: string): void {
    this.clusterService
      .updateInvitationRole(this.id(), invitationId, { role })
      .subscribe({
        next: () => {
          this.message.success('Invitation role updated');
          this.loadInvitations();
        },
        error: (err: unknown) => {
          if (err instanceof HttpErrorResponse) {
            this.message.error(escapedApiError(err.error, 'Failed to update role'));
          }
          this.loadInvitations();
        },
      });
  }

  cancelInvitation(invitationId: string): void {
    this.clusterService.cancelInvitation(this.id(), invitationId).subscribe({
      next: () => {
        this.message.success('Invitation cancelled');
        this.loadInvitations();
      },
      error: (err: unknown) => {
        if (err instanceof HttpErrorResponse) {
          this.message.error(escapedApiError(err.error, 'Failed to cancel invitation'));
        }
      },
    });
  }

  confirmDeleteCluster(): void {
    const c = this.cluster();
    if (!c) return;

    this.modal.confirm({
      nzTitle: 'Delete Cluster',
      nzContent: `Are you sure you want to delete "${escapeHtml(c.name)}"? This action cannot be undone.`,
      nzOkText: 'Delete',
      nzOkDanger: true,
      nzOnOk: () => {
        this.clusterService.delete(this.id()).subscribe({
          next: () => {
            this.message.success('Cluster deleted');
            void this.router.navigate(['/clusters']);
          },
          error: (err: unknown) => {
            if (err instanceof HttpErrorResponse) {
              this.message.error(escapedApiError(err.error, 'Failed to delete cluster'));
            }
          },
        });
      },
    });
  }

  toggleCollector(id: string, checked: boolean): void {
    const current = new Set(this.enabledCollectorSet());
    if (checked) {
      current.add(id);
    } else {
      current.delete(id);
    }
    this.enabledCollectorSet.set(current);
  }

  saveCollectors(): void {
    const clusterId = this.id();
    const enabled = [...this.enabledCollectorSet()];

    this.savingCollectors.set(true);

    this.clusterService
      .update(clusterId, { enabledCollectors: enabled })
      .subscribe({
        next: (updated) => {
          this.cluster.set(updated);
          this.savingCollectors.set(false);
          this.message.success('Metric selection saved');
        },
        error: (err: unknown) => {
          this.savingCollectors.set(false);
          if (err instanceof HttpErrorResponse) {
            this.message.error(escapedApiError(err.error, `Failed to save: ${err.statusText}`));
          }
        },
      });
  }

  toggleChart(chartId: string, checked: boolean): void {
    const current = new Set(this.selectedChartSet());
    if (checked) {
      current.add(chartId);
    } else {
      current.delete(chartId);
    }
    this.selectedChartSet.set(current);
  }

  resetCharts(): void {
    this.selectedChartSet.set(new Set(DEFAULT_CHART_IDS));
  }

  saveChartSelection(): void {
    const clusterId = this.id();
    const selected = [...this.selectedChartSet()];

    this.savingCharts.set(true);

    this.clusterService.update(clusterId, { selectedCharts: selected }).subscribe({
      next: (updated) => {
        this.cluster.set(updated);
        this.savingCharts.set(false);
        this.message.success('Chart selection saved');
      },
      error: (err: unknown) => {
        this.savingCharts.set(false);
        if (err instanceof HttpErrorResponse) {
          this.message.error(escapedApiError(err.error, `Failed to save: ${err.statusText}`));
        }
      },
    });
  }

  private loadCluster(): void {
    this.loading.set(true);
    this.errorMessage.set('');

    this.clusterService.getById(this.id()).subscribe({
      next: (cluster) => {
        this.cluster.set(cluster);
        this.editName = cluster.name;
        this.editOfflineThreshold = cluster.offlineThresholdSeconds;
        this.selectedChartSet.set(
          new Set(cluster.selectedCharts ?? DEFAULT_CHART_IDS),
        );
        this.enabledCollectorSet.set(
          new Set(cluster.enabledCollectors ?? this.ALL_COLLECTORS),
        );
        this.loading.set(false);
      },
      error: (err: unknown) => {
        this.loading.set(false);
        if (err instanceof HttpErrorResponse) {
          this.errorMessage.set(getApiErrorMessage(err.error, `Failed to load cluster: ${err.statusText}`));
        } else {
          this.errorMessage.set('Failed to load cluster.');
        }
      },
    });
  }

  private loadMyRole(): void {
    this.clusterService.getMyRole(this.id()).subscribe({
      next: (result) => {
        this.myRoleForbidden.set(false);
        this.myRole.set(result);
      },
      error: (err: unknown) => {
        this.myRole.set(null);
        this.myRoleForbidden.set(isGrantHolderAnswer(err));
      },
    });
  }

  private loadMembers(): void {
    this.clusterService.getMembers(this.id()).subscribe({
      next: (members) => this.members.set(members),
    });
  }

  private loadInvitations(): void {
    this.clusterService.getInvitations(this.id()).subscribe({
      next: (invitations) => this.invitations.set(invitations),
    });
  }
}
