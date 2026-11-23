import { Component, inject, signal, computed, OnInit, DestroyRef } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { FormsModule } from '@angular/forms';
import { NzCardModule } from 'ng-zorro-antd/card';
import { NzButtonModule } from 'ng-zorro-antd/button';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzInputModule } from 'ng-zorro-antd/input';
import { NzFormModule } from 'ng-zorro-antd/form';
import { NzSelectModule } from 'ng-zorro-antd/select';
import { NzCheckboxModule } from 'ng-zorro-antd/checkbox';
import { NzTagModule } from 'ng-zorro-antd/tag';
import { NzTabsModule } from 'ng-zorro-antd/tabs';
import { NzDividerModule } from 'ng-zorro-antd/divider';
import { NzModalService } from 'ng-zorro-antd/modal';
import { NzMessageService } from 'ng-zorro-antd/message';
import { TranslateModule } from '@ngx-translate/core';
import { HttpErrorResponse } from '@angular/common/http';
import { LoadingSpinnerComponent } from '../../shared/components';
import { EmptyStateComponent } from '../../shared/components';
import { RelativeTimePipe } from '../../shared/pipes';
import { AlertRuleService } from '../../core/api/alert-rule.service';
import { AlertRuleGroupService } from '../../core/api/alert-rule-group.service';
import { ClusterService } from '../../core/api/cluster.service';
import { ProcessFavoriteService } from '../../core/api/process-favorite.service';
import { NotificationService } from '../../core/api/notification.service';
import { AuthService } from '../../core/auth/auth.service';
import {
  AlertRule,
  AlertRuleGroup,
  ProcessFavorite,
  CreateAlertRuleDto,
  UpdateAlertRuleDto,
  CreateAlertRuleGroupDto,
  UpdateAlertRuleGroupDto,
} from '../../core/models/alert-rule.model';
import { Cluster, ClusterMember } from '../../core/models/cluster.model';
import { NotificationChannel } from '../../core/models/notification.model';
import { getApiErrorMessage } from '../../core/utils/type-guards';
import { escapeHtml } from '../../core/utils/escape-html';
import { ALERT_OBJECT_CREATE_ROLES } from '../../core/utils/server-roles';

interface MetricOption {
  key: string;
  label: string;
}

interface MetricGroup {
  label: string;
  metrics: MetricOption[];
}

interface RuleFormState {
  clusterId: string;
  metricKey: string;
  dimensionFilterJson: string;
  comparator: string;
  warnEnabled: boolean;
  warnThreshold: number | null;
  critEnabled: boolean;
  critThreshold: number | null;
  cooldownSeconds: number | null;
  groupId: string;
  targetUserId: string;
  channelIds: string[];
}

@Component({
  selector: 'app-alert-rule-list',
  standalone: true,
  imports: [
    FormsModule,
    NzCardModule,
    NzButtonModule,
    NzIconModule,
    NzInputModule,
    NzFormModule,
    NzSelectModule,
    NzCheckboxModule,
    NzTagModule,
    NzTabsModule,
    NzDividerModule,
    TranslateModule,
    LoadingSpinnerComponent,
    EmptyStateComponent,
    RelativeTimePipe,
  ],
  templateUrl: './alert-rule-list.component.html',
  styleUrl: './alert-rule-list.component.scss',
})
export class AlertRuleListComponent implements OnInit {
  private readonly alertRuleService = inject(AlertRuleService);
  private readonly groupService = inject(AlertRuleGroupService);
  private readonly clusterService = inject(ClusterService);
  private readonly favService = inject(ProcessFavoriteService);
  private readonly notificationService = inject(NotificationService);
  private readonly authService = inject(AuthService);
  private readonly message = inject(NzMessageService);
  private readonly modal = inject(NzModalService);
  private readonly destroyRef = inject(DestroyRef);

  readonly rules = signal<AlertRule[]>([]);
  readonly groups = signal<AlertRuleGroup[]>([]);
  readonly clusters = signal<Cluster[]>([]);
  readonly favorites = signal<ProcessFavorite[]>([]);
  readonly loading = signal(false);
  readonly submitting = signal(false);
  readonly errorMessage = signal('');
  readonly showForm = signal(false);
  readonly showGroupForm = signal(false);
  readonly editingGroupId = signal<string | null>(null);
  readonly editingRuleId = signal<string | null>(null);
  readonly clusterRoles = signal<Map<string, string>>(new Map());
  readonly clusterMembers = signal<Map<string, ClusterMember[]>>(new Map());
  readonly channels = signal<NotificationChannel[]>([]);
  selectedFilterClusterId = '';
  selectedFilterUserId = '';

  readonly standaloneRules = computed(() =>
    this.rules().filter((r) => !r.groupId),
  );

  readonly adminClusters = computed(() => {
    const roles = this.clusterRoles();
    return this.clusters().filter((c) => {
      const role = roles.get(c.id);
      return role === 'Owner' || role === 'Admin';
    });
  });

  readonly hasAdminClusters = computed(() => this.adminClusters().length > 0);

  /** A platform admin creates everywhere; `my-role` says so on every cluster (VEZHA-105). */
  readonly isPlatformAdmin = signal(false);

  /** The clusters whose `my-role` has answered (with a role, with none, or with an error). */
  readonly rolesSettled = signal<ReadonlySet<string>>(new Set());

  /**
   * Whether the caller may CREATE a rule or a group in this cluster: the backend refuses a
   * Viewer (VEZHA-105), so the create actions are not offered there. Until `my-role` has answered
   * the actions are NOT offered (a Viewer never sees them flash); once it has answered with no
   * role, or failed (a legacy access-grant holder, whom the backend ranks as Owner, gets no
   * member role), the decision is left to the server.
   */
  canCreateIn(clusterId: string): boolean {
    if (this.isPlatformAdmin()) return true;
    const role = this.clusterRoles().get(clusterId);
    if (role !== undefined) return ALERT_OBJECT_CREATE_ROLES.includes(role);
    return this.rolesSettled().has(clusterId);
  }

  /** The clusters of the create forms: those where the caller may create. */
  readonly creatableClusters = computed(() => {
    this.clusterRoles();
    this.rolesSettled();
    this.isPlatformAdmin();
    return this.clusters().filter((c) => this.canCreateIn(c.id));
  });

  /** The two create buttons: offered unless every cluster of the caller is read-only for them. */
  readonly canCreateAnywhere = computed(
    () => this.clusters().length === 0 || this.creatableClusters().length > 0,
  );

  isAdminForFormCluster(): boolean {
    const clusterId = this.formState.clusterId;
    if (!clusterId) return false;
    const role = this.clusterRoles().get(clusterId);
    return role === 'Owner' || role === 'Admin';
  }

  membersForFormCluster(): ClusterMember[] {
    const clusterId = this.formState.clusterId;
    if (!clusterId) return [];
    const members = this.clusterMembers().get(clusterId);
    if (!members) return [];
    return members.filter(
      (m) => m.role === 'Owner' || m.role === 'Admin' || m.role === 'Manager',
    );
  }

  filterMembers(): ClusterMember[] {
    const clusterId = this.selectedFilterClusterId;
    if (!clusterId) return [];
    return this.clusterMembers().get(clusterId) ?? [];
  }

  filteredGroups(): AlertRuleGroup[] {
    const groups = this.groups();
    const clusterId = this.selectedFilterClusterId;
    const userId = this.selectedFilterUserId;
    let result = groups;
    if (clusterId) {
      result = result.filter((g) => g.clusterId === clusterId);
    }
    if (userId) {
      result = result
        .map((g) => ({
          ...g,
          rules: g.rules.filter(
            (r) => r.userId === userId || r.targetUserId === userId,
          ),
        }))
        .filter((g) => g.rules.length > 0);
    }
    return result;
  }

  filteredStandaloneRules(): AlertRule[] {
    const rules = this.standaloneRules();
    const clusterId = this.selectedFilterClusterId;
    const userId = this.selectedFilterUserId;
    let result = rules;
    if (clusterId) {
      result = result.filter((r) => r.clusterId === clusterId);
    }
    if (userId) {
      result = result.filter(
        (r) => r.userId === userId || r.targetUserId === userId,
      );
    }
    return result;
  }

  private static readonly HOST_METRIC_GROUPS: MetricGroup[] = [
    {
      label: 'CPU',
      metrics: [
        { key: 'cpu.total_pct', label: 'Total average (%)' },
        { key: 'cpu.core_pct', label: 'Per-core usage (%)' },
        { key: 'cpu.iowait_pct', label: 'I/O wait (%)' },
        { key: 'cpu.core_iowait_pct', label: 'Per-core I/O wait (%)' },
      ],
    },
    {
      label: 'Memory',
      metrics: [
        { key: 'mem.ram_used_mib', label: 'RAM used (MiB)' },
        { key: 'mem.ram_total_mib', label: 'RAM total (MiB)' },
        { key: 'mem.free_mib', label: 'RAM free (MiB)' },
        { key: 'mem.free_pct', label: 'RAM free (%)' },
      ],
    },
    {
      label: 'Network',
      metrics: [
        { key: 'net.rx_kib_s', label: 'Receive rate (KiB/s) — filter: {"iface":"eth0"}' },
        { key: 'net.tx_kib_s', label: 'Transmit rate (KiB/s) — filter: {"iface":"eth0"}' },
      ],
    },
    {
      label: 'Disk',
      metrics: [
        { key: 'disk.read_iops', label: 'Read IOPS — filter: {"device":"sda"}' },
        { key: 'disk.write_iops', label: 'Write IOPS — filter: {"device":"sda"}' },
        { key: 'disk.read_kib_s', label: 'Read throughput (KiB/s)' },
        { key: 'disk.write_kib_s', label: 'Write throughput (KiB/s)' },
      ],
    },
    {
      label: 'Filesystem',
      metrics: [
        { key: 'fs.total_mib', label: 'Total space (MiB) — filter: {"mount":"/"}' },
        { key: 'fs.free_mib', label: 'Free space (MiB) — filter: {"mount":"/"}' },
        { key: 'fs.free_pct', label: 'Free space (%) — filter: {"mount":"/"}' },
      ],
    },
    {
      label: 'SSL',
      metrics: [
        { key: 'ssl.days_until_expiry', label: 'Days until expiry (all certs)' },
      ],
    },
    {
      label: 'Web (720+)',
      metrics: [
        { key: 'web.requests_per_min', label: 'Requests per minute' },
        { key: 'web.requests_per_sec', label: 'Requests per second' },
        { key: 'web.error_rate_pct', label: 'Error rate (%)' },
        { key: 'web.2xx_per_min', label: '2xx responses per minute' },
        { key: 'web.3xx_per_min', label: '3xx responses per minute' },
        { key: 'web.4xx_per_min', label: '4xx responses per minute' },
        { key: 'web.5xx_per_min', label: '5xx responses per minute' },
      ],
    },
    {
      label: 'License',
      metrics: [
        { key: 'license.days_until_expiry', label: 'Days until expiry' },
      ],
    },
  ];

  private static readonly PROCESS_METRICS: MetricOption[] = [
    { key: 'proc.cpu_pct', label: 'CPU (%)' },
    { key: 'proc.rss_mib', label: 'RSS (MiB)' },
    { key: 'proc.iowait_ticks', label: 'I/O wait (ticks/s, Linux)' },
    { key: 'proc.read_kib_s', label: 'Disk read (KiB/s)' },
    { key: 'proc.write_kib_s', label: 'Disk write (KiB/s)' },
  ];

  readonly metricGroups = computed<MetricGroup[]>(() => {
    const favs = this.favorites();
    const favGroups: MetricGroup[] = favs.map((f) => ({
      label: `${f.displayName} (process)`,
      metrics: AlertRuleListComponent.PROCESS_METRICS.map((m) => ({
        key: `${m.key}::${f.cmdlinePattern}`,
        label: `${f.displayName} ${m.label}`,
      })),
    }));
    const genericGroup: MetricGroup = {
      label: 'Process — other (720+)',
      metrics: AlertRuleListComponent.PROCESS_METRICS.map((m) => ({
        key: m.key,
        label: m.label,
      })),
    };
    return [
      ...AlertRuleListComponent.HOST_METRIC_GROUPS,
      ...favGroups,
      genericGroup,
    ];
  });

  groupFormState = { clusterId: '', name: '', cooldownSeconds: 300 };
  formState: RuleFormState = this.getEmptyForm();

  ngOnInit(): void {
    this.loadRules();
    this.loadClusters();
    this.loadChannels();
  }

  isProcessMetric(key: string): boolean {
    return key.startsWith('proc.');
  }

  isSslMetric(key: string): boolean {
    return key.startsWith('ssl.');
  }

  getDimensionFilterHint(metricKey: string): string {
    if (metricKey.startsWith('fs.')) return 'e.g. {"mount":"/"}';
    if (metricKey.startsWith('net.')) return 'e.g. {"iface":"eth0"}';
    if (metricKey.startsWith('disk.')) return 'e.g. {"device":"sda"}';
    if (metricKey.startsWith('cpu.core')) return 'e.g. {"core":"0"}';
    if (metricKey.startsWith('web.')) return 'e.g. {"vhost":"example.com"}';
    return 'e.g. {"exe":"/usr/sbin/mysqld"}';
  }

  getMemberName(userId: string): string {
    for (const members of this.clusterMembers().values()) {
      const member = members.find((m) => m.userId === userId);
      if (member) return member.name || member.email;
    }
    return userId.substring(0, 8);
  }

  /** Parse "proc.cpu_pct::pattern" → { key: "proc.cpu_pct", pattern: "pattern" } */
  private parseMetricKey(raw: string): { key: string; pattern: string } {
    const idx = raw.indexOf('::');
    if (idx < 0) return { key: raw, pattern: '' };
    return { key: raw.substring(0, idx), pattern: raw.substring(idx + 2) };
  }

  onNewGroup(): void {
    this.editingGroupId.set(null);
    this.groupFormState = { clusterId: '', name: '', cooldownSeconds: 300 };
    this.showGroupForm.set(true);
  }

  onEditGroup(group: AlertRuleGroup): void {
    this.editingGroupId.set(group.id);
    this.groupFormState = {
      clusterId: group.clusterId,
      name: group.name,
      cooldownSeconds: group.cooldownSeconds,
    };
    this.showGroupForm.set(true);
  }

  onCancelGroupForm(): void {
    this.showGroupForm.set(false);
    this.editingGroupId.set(null);
    this.groupFormState = { clusterId: '', name: '', cooldownSeconds: 300 };
  }

  onGroupFormSubmit(): void {
    if (this.editingGroupId()) {
      this.onUpdateGroup();
    } else {
      this.onCreateGroup();
    }
  }

  onCreateGroup(): void {
    if (!this.groupFormState.clusterId || !this.groupFormState.name) return;

    const dto: CreateAlertRuleGroupDto = {
      clusterId: this.groupFormState.clusterId,
      name: this.groupFormState.name,
      cooldownSeconds: this.groupFormState.cooldownSeconds,
    };

    this.submitting.set(true);
    this.groupService.create(this.groupFormState.clusterId, dto).pipe(takeUntilDestroyed(this.destroyRef)).subscribe({
      next: () => {
        this.submitting.set(false);
        this.showGroupForm.set(false);
        this.message.success('Alert group created');
        this.loadGroups();
      },
      error: (err: unknown) => {
        this.submitting.set(false);
        if (err instanceof HttpErrorResponse) {
          this.message.error(getApiErrorMessage(err.error, 'Failed to create group'));
        }
      },
    });
  }

  onUpdateGroup(): void {
    const groupId = this.editingGroupId();
    if (!groupId || !this.groupFormState.name) return;

    this.submitting.set(true);
    const dto: UpdateAlertRuleGroupDto = {
      name: this.groupFormState.name,
      cooldownSeconds: this.groupFormState.cooldownSeconds,
    };

    this.groupService.update(this.groupFormState.clusterId, groupId, dto).pipe(takeUntilDestroyed(this.destroyRef)).subscribe({
      next: () => {
        this.submitting.set(false);
        this.showGroupForm.set(false);
        this.editingGroupId.set(null);
        this.groupFormState = { clusterId: '', name: '', cooldownSeconds: 300 };
        this.message.success('Alert group updated');
        this.loadGroups();
      },
      error: (err: unknown) => {
        this.submitting.set(false);
        if (err instanceof HttpErrorResponse) {
          this.message.error(getApiErrorMessage(err.error, 'Failed to update group'));
        }
      },
    });
  }

  onDeleteGroup(group: AlertRuleGroup): void {
    this.modal.confirm({
      nzTitle: 'Delete Alert Group',
      nzContent: `Delete group "${escapeHtml(group.name)}"? Rules in this group will become standalone.`,
      nzOkText: 'Delete',
      nzOkDanger: true,
      nzOnOk: () => {
        this.groupService.delete(group.clusterId, group.id).pipe(takeUntilDestroyed(this.destroyRef)).subscribe({
          next: () => {
            this.message.success('Group deleted');
            this.loadGroups();
            this.loadRules();
          },
          error: () => this.message.error('Failed to delete group'),
        });
      },
    });
  }

  onNewRule(): void {
    this.editingRuleId.set(null);
    this.formState = this.getEmptyForm();
    this.showForm.set(true);
  }

  onNewRuleInGroup(group: AlertRuleGroup): void {
    this.editingRuleId.set(null);
    this.formState = this.getEmptyForm();
    this.formState.clusterId = group.clusterId;
    this.formState.groupId = group.id;
    this.showForm.set(true);
  }

  onEdit(rule: AlertRule): void {
    this.editingRuleId.set(rule.id);
    let dimFilterDisplay = rule.dimensionFilterJson ?? '';
    // For SSL rules, extract subject from JSON for the simple input field
    if (this.isSslMetric(rule.metricKey) && dimFilterDisplay) {
      try {
        const parsed = JSON.parse(dimFilterDisplay);
        if (parsed.subject) dimFilterDisplay = parsed.subject;
      } catch { /* keep raw value */ }
    }
    let channelIds: string[] = [];
    if (rule.channelsJson) {
      try { channelIds = JSON.parse(rule.channelsJson); } catch { /* ignore */ }
    }
    this.formState = {
      clusterId: rule.clusterId,
      metricKey: rule.metricKey,
      dimensionFilterJson: dimFilterDisplay,
      comparator: rule.comparator,
      warnEnabled: rule.warnEnabled,
      warnThreshold: rule.warnThreshold,
      critEnabled: rule.critEnabled,
      critThreshold: rule.critThreshold,
      cooldownSeconds: rule.cooldownSeconds,
      groupId: rule.groupId ?? '',
      targetUserId: rule.targetUserId ?? rule.userId,
      channelIds,
    };
    this.showForm.set(true);
  }

  onCancelForm(): void {
    this.showForm.set(false);
    this.editingRuleId.set(null);
    this.formState = this.getEmptyForm();
  }

  onSubmit(): void {
    if (this.editingRuleId()) {
      this.onUpdate();
    } else {
      this.onCreate();
    }
  }

  /**
   * The API refuses (400) an enabled level without a threshold and a cooldown outside
   * 1..86400 s (VEZHA-107). Say so before sending, in the form's own words; the API check stays
   * the authority. `null` means the field is empty: an empty cooldown is left to the API
   * (default 300 s on create, unchanged on update).
   */
  private formProblem(): string | null {
    const f = this.formState;
    if (f.warnEnabled && f.warnThreshold == null) {
      return 'Enter a warning threshold, or switch the warning level off';
    }
    if (f.critEnabled && f.critThreshold == null) {
      return 'Enter a critical threshold, or switch the critical level off';
    }
    const cooldown = f.cooldownSeconds;
    if (cooldown != null && (!Number.isInteger(cooldown) || cooldown < 1 || cooldown > 86400)) {
      return 'Cooldown must be a whole number of seconds between 1 and 86400';
    }
    return null;
  }

  onCreate(): void {
    if (!this.formState.clusterId || !this.formState.metricKey || !this.formState.comparator) {
      return;
    }
    const problem = this.formProblem();
    if (problem) {
      this.message.error(problem);
      return;
    }

    this.submitting.set(true);

    const parsed = this.parseMetricKey(this.formState.metricKey);
    const dimFilter = parsed.pattern
      ? JSON.stringify({ cmdline: parsed.pattern })
      : this.isSslMetric(parsed.key) && this.formState.dimensionFilterJson
        ? JSON.stringify({ subject: this.formState.dimensionFilterJson })
        : (this.formState.dimensionFilterJson || undefined);

    const channelIds = this.formState.channelIds;
    const dto: CreateAlertRuleDto = {
      clusterId: this.formState.clusterId,
      metricKey: parsed.key,
      dimensionFilterJson: dimFilter,
      comparator: this.formState.comparator,
      warnEnabled: this.formState.warnEnabled,
      warnThreshold: this.formState.warnThreshold ?? undefined,
      critEnabled: this.formState.critEnabled,
      critThreshold: this.formState.critThreshold ?? undefined,
      cooldownSeconds: this.formState.cooldownSeconds ?? undefined,
      groupId: this.formState.groupId || undefined,
      targetUserId: this.formState.targetUserId || undefined,
      channelsJson: channelIds.length > 0
        ? JSON.stringify(channelIds) : undefined,
    };

    this.alertRuleService.create(this.formState.clusterId, dto).pipe(takeUntilDestroyed(this.destroyRef)).subscribe({
      next: () => {
        this.submitting.set(false);
        this.showForm.set(false);
        this.formState = this.getEmptyForm();
        this.message.success('Alert rule created');
        this.loadRules();
        this.loadGroups();
      },
      error: (err: unknown) => {
        this.submitting.set(false);
        if (err instanceof HttpErrorResponse) {
          this.message.error(getApiErrorMessage(err.error, 'Failed to create rule'));
        }
      },
    });
  }

  onUpdate(): void {
    const ruleId = this.editingRuleId();
    if (!ruleId || !this.formState.metricKey || !this.formState.comparator) {
      return;
    }
    const problem = this.formProblem();
    if (problem) {
      this.message.error(problem);
      return;
    }

    this.submitting.set(true);

    const parsed = this.parseMetricKey(this.formState.metricKey);
    const dimFilter = parsed.pattern
      ? JSON.stringify({ cmdline: parsed.pattern })
      : this.isSslMetric(parsed.key) && this.formState.dimensionFilterJson
        ? JSON.stringify({ subject: this.formState.dimensionFilterJson })
        : (this.formState.dimensionFilterJson || undefined);

    const updateChannelIds = this.formState.channelIds;
    const dto: UpdateAlertRuleDto = {
      metricKey: parsed.key,
      dimensionFilterJson: dimFilter,
      comparator: this.formState.comparator,
      warnEnabled: this.formState.warnEnabled,
      warnThreshold: this.formState.warnThreshold ?? undefined,
      critEnabled: this.formState.critEnabled,
      critThreshold: this.formState.critThreshold ?? undefined,
      cooldownSeconds: this.formState.cooldownSeconds ?? undefined,
      // An emptied selection is sent as null: on an update an absent field keeps the old value,
      // only null clears it (VEZHA-119).
      groupId: this.formState.groupId || null,
      channelsJson: updateChannelIds.length > 0
        ? JSON.stringify(updateChannelIds) : null,
    };

    this.alertRuleService.update(this.formState.clusterId, ruleId, dto).pipe(takeUntilDestroyed(this.destroyRef)).subscribe({
      next: () => {
        this.submitting.set(false);
        this.showForm.set(false);
        this.editingRuleId.set(null);
        this.formState = this.getEmptyForm();
        this.message.success('Alert rule updated');
        this.loadRules();
        this.loadGroups();
      },
      error: (err: unknown) => {
        this.submitting.set(false);
        if (err instanceof HttpErrorResponse) {
          this.message.error(getApiErrorMessage(err.error, 'Failed to update rule'));
        }
      },
    });
  }

  onDelete(rule: AlertRule): void {
    this.modal.confirm({
      nzTitle: 'Delete Alert Rule',
      nzContent: `Are you sure you want to delete the alert rule for "${escapeHtml(rule.metricKey)}"?`,
      nzOkText: 'Delete',
      nzOkDanger: true,
      nzOnOk: () => {
        this.alertRuleService.delete(rule.clusterId, rule.id).pipe(takeUntilDestroyed(this.destroyRef)).subscribe({
          next: () => {
            this.message.success('Rule deleted');
            this.loadRules();
            this.loadGroups();
          },
          error: () => {
            this.message.error('Failed to delete rule');
          },
        });
      },
    });
  }

  private loadRules(): void {
    this.loading.set(true);
    this.errorMessage.set('');

    this.alertRuleService.getMyRules().pipe(takeUntilDestroyed(this.destroyRef)).subscribe({
      next: (rules) => {
        this.rules.set(rules);
        this.loading.set(false);
      },
      error: (err: unknown) => {
        this.loading.set(false);
        if (err instanceof HttpErrorResponse) {
          this.errorMessage.set(`Failed to load rules: ${err.statusText}`);
        } else {
          this.errorMessage.set('Failed to load rules.');
        }
      },
    });
  }

  private loadGroups(): void {
    // Load groups for each cluster
    for (const cluster of this.clusters()) {
      this.groupService.getByCluster(cluster.id).pipe(takeUntilDestroyed(this.destroyRef)).subscribe({
        next: (groups) => {
          const existing = this.groups().filter(
            (g) => g.clusterId !== cluster.id,
          );
          this.groups.set([...existing, ...groups]);
        },
        error: () => { /* non-critical */ },
      });
    }
  }

  private loadClusters(): void {
    this.clusterService.getAll().pipe(takeUntilDestroyed(this.destroyRef)).subscribe({
      next: (clusters) => {
        this.clusters.set(clusters);
        this.loadGroups();
        this.loadFavorites();
        this.loadClusterRoles(clusters);
      },
      error: () => { /* non-critical */ },
    });
  }

  private loadFavorites(): void {
    const allFavs: ProcessFavorite[] = [];
    let pending = this.clusters().length;
    if (pending === 0) return;
    for (const cluster of this.clusters()) {
      this.favService.getByCluster(cluster.id).pipe(takeUntilDestroyed(this.destroyRef)).subscribe({
        next: (favs) => {
          allFavs.push(...favs);
          pending--;
          if (pending === 0) this.favorites.set(allFavs);
        },
        error: () => {
          pending--;
          if (pending === 0) this.favorites.set(allFavs);
        },
      });
    }
  }

  private loadClusterRoles(clusters: Cluster[]): void {
    for (const cluster of clusters) {
      this.clusterService.getMyRole(cluster.id)
        .pipe(takeUntilDestroyed(this.destroyRef))
        .subscribe({
          next: (resp) => {
            if (resp.isPlatformAdmin) this.isPlatformAdmin.set(true);
            this.settleRole(cluster.id);
            if (!resp.role) return;
            const updated = new Map(this.clusterRoles());
            updated.set(cluster.id, resp.role);
            this.clusterRoles.set(updated);
            if (resp.role === 'Owner' || resp.role === 'Admin') {
              this.loadClusterMembers(cluster.id);
              this.loadAdminRules(cluster.id);
            }
          },
          error: () => this.settleRole(cluster.id), // non-critical: the server decides
        });
    }
  }

  private settleRole(clusterId: string): void {
    this.rolesSettled.set(new Set([...this.rolesSettled(), clusterId]));
  }

  private loadClusterMembers(clusterId: string): void {
    this.clusterService.getMembers(clusterId)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (members) => {
          const updated = new Map(this.clusterMembers());
          updated.set(clusterId, members);
          this.clusterMembers.set(updated);
        },
        error: () => { /* non-critical */ },
      });
  }

  private loadAdminRules(clusterId: string): void {
    this.alertRuleService.getByCluster(clusterId)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (clusterRules) => {
          const existing = this.rules();
          const existingIds = new Set(existing.map((r) => r.id));
          const newRules = clusterRules.filter(
            (r) => !existingIds.has(r.id),
          );
          if (newRules.length > 0) {
            this.rules.set([...existing, ...newRules]);
          }
        },
        error: () => { /* non-critical */ },
      });
  }

  private loadChannels(): void {
    this.notificationService.getChannels()
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (channels) => this.channels.set(channels),
        error: () => { /* non-critical */ },
      });
  }

  private getEmptyForm(): RuleFormState {
    return {
      clusterId: '',
      metricKey: '',
      dimensionFilterJson: '',
      comparator: '',
      warnEnabled: false,
      warnThreshold: null,
      critEnabled: false,
      critThreshold: null,
      cooldownSeconds: 300,
      groupId: '',
      targetUserId: this.authService.currentUser()?.id ?? '',
      channelIds: [],
    };
  }
}
