import { Component, inject, signal, OnInit } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { MatCardModule } from '@angular/material/card';
import { MatButtonModule } from '@angular/material/button';
import { MatIconModule } from '@angular/material/icon';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatInputModule } from '@angular/material/input';
import { MatSelectModule } from '@angular/material/select';
import { MatCheckboxModule } from '@angular/material/checkbox';
import { MatChipsModule } from '@angular/material/chips';
import { MatSnackBar, MatSnackBarModule } from '@angular/material/snack-bar';
import { MatDialog } from '@angular/material/dialog';
import { HttpErrorResponse } from '@angular/common/http';
import { LoadingSpinnerComponent } from '../../shared/components/loading-spinner.component';
import { EmptyStateComponent } from '../../shared/components/empty-state.component';
import {
  ConfirmDialogComponent,
  ConfirmDialogData,
} from '../../shared/components/confirm-dialog.component';
import { RelativeTimePipe } from '../../shared/pipes/relative-time.pipe';
import { AlertRuleService } from '../../core/api/alert-rule.service';
import { ClusterService } from '../../core/api/cluster.service';
import {
  AlertRule,
  CreateAlertRuleDto,
} from '../../core/models/alert-rule.model';
import { Cluster } from '../../core/models/cluster.model';
import { getApiErrorMessage } from '../../core/utils/type-guards';

@Component({
  selector: 'app-alert-rule-list',
  standalone: true,
  imports: [
    FormsModule,
    MatCardModule,
    MatButtonModule,
    MatIconModule,
    MatFormFieldModule,
    MatInputModule,
    MatSelectModule,
    MatCheckboxModule,
    MatChipsModule,
    MatSnackBarModule,
    LoadingSpinnerComponent,
    EmptyStateComponent,
    RelativeTimePipe,
  ],
  template: `
    <div class="page-container">
      <div class="page-header">
        <h1>Alert Rules</h1>
        <button mat-flat-button color="primary" (click)="showCreateForm.set(!showCreateForm())">
          <mat-icon>add</mat-icon>
          New Rule
        </button>
      </div>

      @if (showCreateForm()) {
        <mat-card class="create-form-card">
          <mat-card-header>
            <mat-card-title>Create Alert Rule</mat-card-title>
          </mat-card-header>
          <mat-card-content>
            <form (ngSubmit)="onCreate()">
              <mat-form-field appearance="outline" class="full-width">
                <mat-label>Cluster</mat-label>
                <mat-select [(ngModel)]="newRule.clusterId" name="clusterId" required>
                  @for (cluster of clusters(); track cluster.id) {
                    <mat-option [value]="cluster.id">{{ cluster.name }}</mat-option>
                  }
                </mat-select>
              </mat-form-field>
              <mat-form-field appearance="outline" class="full-width">
                <mat-label>Metric</mat-label>
                <mat-select [(ngModel)]="newRule.metricKey" name="metricKey" required>
                  @for (group of metricGroups; track group.label) {
                    <mat-optgroup [label]="group.label">
                      @for (metric of group.metrics; track metric.key) {
                        <mat-option [value]="metric.key">{{ metric.key }} — {{ metric.label }}</mat-option>
                      }
                    </mat-optgroup>
                  }
                </mat-select>
              </mat-form-field>
              <mat-form-field appearance="outline" class="full-width">
                <mat-label>Comparator</mat-label>
                <mat-select [(ngModel)]="newRule.comparator" name="comparator" required>
                  <mat-option value="Above">Above</mat-option>
                  <mat-option value="Below">Below</mat-option>
                </mat-select>
              </mat-form-field>
              <div class="threshold-row">
                <mat-checkbox [(ngModel)]="newRule.warnEnabled" name="warnEnabled">Warning</mat-checkbox>
                @if (newRule.warnEnabled) {
                  <mat-form-field appearance="outline">
                    <mat-label>Warn Threshold</mat-label>
                    <input matInput type="number" [(ngModel)]="newRule.warnThreshold" name="warnThreshold" />
                  </mat-form-field>
                }
              </div>
              <div class="threshold-row">
                <mat-checkbox [(ngModel)]="newRule.critEnabled" name="critEnabled">Critical</mat-checkbox>
                @if (newRule.critEnabled) {
                  <mat-form-field appearance="outline">
                    <mat-label>Crit Threshold</mat-label>
                    <input matInput type="number" [(ngModel)]="newRule.critThreshold" name="critThreshold" />
                  </mat-form-field>
                }
              </div>
              <mat-form-field appearance="outline" class="full-width">
                <mat-label>Cooldown (seconds)</mat-label>
                <input matInput type="number" [(ngModel)]="newRule.cooldownSeconds" name="cooldownSeconds" />
              </mat-form-field>
              <div class="form-actions">
                <button mat-button type="button" (click)="showCreateForm.set(false)">Cancel</button>
                <button mat-flat-button color="primary" type="submit" [disabled]="creating()">Create</button>
              </div>
            </form>
          </mat-card-content>
        </mat-card>
      }

      @if (loading()) {
        <app-loading-spinner message="Loading alert rules..." />
      } @else if (errorMessage()) {
        <div class="error-message">{{ errorMessage() }}</div>
      } @else if (rules().length === 0) {
        <app-empty-state
          icon="notifications_active"
          title="No alert rules"
          message="Create alert rules to get notified when metrics cross thresholds." />
      } @else {
        <div class="card-grid">
          @for (rule of rules(); track rule.id) {
            <mat-card class="rule-card">
              <mat-card-header>
                <mat-icon mat-card-avatar>notifications_active</mat-icon>
                <mat-card-title>{{ rule.metricKey }}</mat-card-title>
                <mat-card-subtitle>{{ rule.comparator }} | Created {{ rule.createdAt | relativeTime }}</mat-card-subtitle>
              </mat-card-header>
              <mat-card-content>
                <mat-chip-set>
                  @if (rule.warnEnabled) {
                    <mat-chip class="warn-chip">Warn: {{ rule.warnThreshold }}</mat-chip>
                  }
                  @if (rule.critEnabled) {
                    <mat-chip class="crit-chip">Crit: {{ rule.critThreshold }}</mat-chip>
                  }
                </mat-chip-set>
                <p class="cooldown">Cooldown: {{ rule.cooldownSeconds }}s</p>
              </mat-card-content>
              <mat-card-actions>
                <button mat-button color="warn" (click)="onDelete(rule)">
                  <mat-icon>delete</mat-icon>
                  Delete
                </button>
              </mat-card-actions>
            </mat-card>
          }
        </div>
      }
    </div>
  `,
  styles: `
    .create-form-card {
      margin-bottom: 24px;
      padding: 16px;
    }

    .full-width {
      width: 100%;
    }

    .threshold-row {
      display: flex;
      align-items: center;
      gap: 16px;
      margin-bottom: 8px;
    }

    .form-actions {
      display: flex;
      gap: 8px;
      justify-content: flex-end;
    }

    .rule-card {
      padding: 8px;
    }

    .cooldown {
      font-size: 13px;
      opacity: 0.7;
      margin-top: 8px;
    }

    .warn-chip {
      --mdc-chip-label-text-color: #ff9800;
    }

    .crit-chip {
      --mdc-chip-label-text-color: #f44336;
    }
  `,
})
export class AlertRuleListComponent implements OnInit {
  private readonly alertRuleService = inject(AlertRuleService);
  private readonly clusterService = inject(ClusterService);
  private readonly snackBar = inject(MatSnackBar);
  private readonly dialog = inject(MatDialog);

  readonly rules = signal<AlertRule[]>([]);
  readonly clusters = signal<Cluster[]>([]);
  readonly loading = signal(false);
  readonly creating = signal(false);
  readonly errorMessage = signal('');
  readonly showCreateForm = signal(false);

  readonly metricGroups = [
    {
      label: 'CPU',
      metrics: [
        { key: 'cpu.total_pct', label: 'Total average (%)' },
        { key: 'cpu.core_pct', label: 'Per-core usage (%)' },
        { key: 'cpu.iowait_pct', label: 'I/O wait (%)' },
      ],
    },
    {
      label: 'Memory',
      metrics: [
        { key: 'mem.ram_used_mib', label: 'RAM used (MiB)' },
        { key: 'mem.ram_total_mib', label: 'RAM total (MiB)' },
      ],
    },
    {
      label: 'Network',
      metrics: [
        { key: 'net.rx_kib_s', label: 'Receive rate (KiB/s)' },
        { key: 'net.tx_kib_s', label: 'Transmit rate (KiB/s)' },
      ],
    },
    {
      label: 'Disk',
      metrics: [
        { key: 'disk.read_iops', label: 'Read IOPS' },
        { key: 'disk.write_iops', label: 'Write IOPS' },
        { key: 'disk.read_kib_s', label: 'Read throughput (KiB/s)' },
        { key: 'disk.write_kib_s', label: 'Write throughput (KiB/s)' },
      ],
    },
    {
      label: 'Filesystem',
      metrics: [
        { key: 'fs.total_mib', label: 'Total space (MiB)' },
        { key: 'fs.free_mib', label: 'Free space (MiB)' },
      ],
    },
  ];

  newRule = this.getEmptyRule();

  ngOnInit(): void {
    this.loadRules();
    this.loadClusters();
  }

  onCreate(): void {
    if (!this.newRule.clusterId || !this.newRule.metricKey || !this.newRule.comparator) {
      return;
    }

    this.creating.set(true);

    const dto: CreateAlertRuleDto = {
      clusterId: this.newRule.clusterId,
      metricKey: this.newRule.metricKey,
      comparator: this.newRule.comparator,
      warnEnabled: this.newRule.warnEnabled,
      warnThreshold: this.newRule.warnThreshold ?? undefined,
      critEnabled: this.newRule.critEnabled,
      critThreshold: this.newRule.critThreshold ?? undefined,
      cooldownSeconds: this.newRule.cooldownSeconds ?? undefined,
    };

    this.alertRuleService.create(dto).subscribe({
      next: () => {
        this.creating.set(false);
        this.showCreateForm.set(false);
        this.newRule = this.getEmptyRule();
        this.snackBar.open('Alert rule created', 'Close', { duration: 3000 });
        this.loadRules();
      },
      error: (err: unknown) => {
        this.creating.set(false);
        if (err instanceof HttpErrorResponse) {
          this.snackBar.open(
            getApiErrorMessage(err.error, 'Failed to create rule'),
            'Close',
            { duration: 5000 },
          );
        }
      },
    });
  }

  onDelete(rule: AlertRule): void {
    const data: ConfirmDialogData = {
      title: 'Delete Alert Rule',
      message: `Are you sure you want to delete the alert rule for "${rule.metricKey}"?`,
      confirmLabel: 'Delete',
      cancelLabel: 'Cancel',
    };

    this.dialog
      .open(ConfirmDialogComponent, { data, width: '400px' })
      .afterClosed()
      .subscribe((confirmed: boolean | undefined) => {
        if (confirmed) {
          this.alertRuleService.delete(rule.id).subscribe({
            next: () => {
              this.snackBar.open('Rule deleted', 'Close', { duration: 3000 });
              this.loadRules();
            },
            error: () => {
              this.snackBar.open('Failed to delete rule', 'Close', {
                duration: 5000,
              });
            },
          });
        }
      });
  }

  private loadRules(): void {
    this.loading.set(true);
    this.errorMessage.set('');

    this.alertRuleService.getMyRules().subscribe({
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

  private loadClusters(): void {
    this.clusterService.getAll().subscribe({
      next: (clusters) => this.clusters.set(clusters),
      error: () => { /* non-critical */ },
    });
  }

  private getEmptyRule(): {
    clusterId: string;
    metricKey: string;
    comparator: string;
    warnEnabled: boolean;
    warnThreshold: number | null;
    critEnabled: boolean;
    critThreshold: number | null;
    cooldownSeconds: number | null;
  } {
    return {
      clusterId: '',
      metricKey: '',
      comparator: '',
      warnEnabled: false,
      warnThreshold: null,
      critEnabled: false,
      critThreshold: null,
      cooldownSeconds: 300,
    };
  }
}
