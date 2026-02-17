import { Component, inject, signal, OnInit, input } from '@angular/core';
import { Router } from '@angular/router';
import { FormsModule } from '@angular/forms';
import { MatCardModule } from '@angular/material/card';
import { MatButtonModule } from '@angular/material/button';
import { MatIconModule } from '@angular/material/icon';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatInputModule } from '@angular/material/input';
import { MatSelectModule } from '@angular/material/select';
import { MatSnackBar, MatSnackBarModule } from '@angular/material/snack-bar';
import { MatChipsModule } from '@angular/material/chips';
import { MatDividerModule } from '@angular/material/divider';
import { MatCheckboxModule } from '@angular/material/checkbox';
import { MatTableModule } from '@angular/material/table';
import { MatDialog, MatDialogModule } from '@angular/material/dialog';
import { HttpErrorResponse } from '@angular/common/http';
import { LoadingSpinnerComponent } from '../../shared/components/loading-spinner.component';
import { ConfirmDialogComponent } from '../../shared/components/confirm-dialog.component';
import { RelativeTimePipe } from '../../shared/pipes/relative-time.pipe';
import { ClusterService } from '../../core/api/cluster.service';
import {
  Cluster,
  UpdateClusterDto,
  ClusterMember,
  ClusterInvitation,
  AddClusterMemberDto,
} from '../../core/models/cluster.model';
import { CHART_GROUPS, DEFAULT_CHART_IDS } from '../../core/models/chart-groups';
import { getApiErrorMessage } from '../../core/utils/type-guards';

@Component({
  selector: 'app-cluster-detail',
  standalone: true,
  imports: [
    FormsModule,
    MatCardModule,
    MatButtonModule,
    MatIconModule,
    MatFormFieldModule,
    MatInputModule,
    MatSelectModule,
    MatSnackBarModule,
    MatChipsModule,
    MatDividerModule,
    MatCheckboxModule,
    MatTableModule,
    MatDialogModule,
    LoadingSpinnerComponent,
    RelativeTimePipe,
  ],
  template: `
    <div class="page-container">
      @if (loading()) {
        <app-loading-spinner message="Loading cluster..." />
      } @else if (errorMessage()) {
        <div class="error-message">{{ errorMessage() }}</div>
      } @else if (cluster()) {
        <div class="page-header">
          <h1>{{ cluster()!.name }}</h1>
          <div class="actions">
            <button mat-button (click)="navigateToServers()">
              <mat-icon>storage</mat-icon>
              Servers
            </button>
            <button mat-button (click)="navigateToIncidents()">
              <mat-icon>warning</mat-icon>
              Incidents
            </button>
            <button mat-button (click)="navigateToAudit()">
              <mat-icon>history</mat-icon>
              Audit Log
            </button>
          </div>
        </div>

        <mat-card class="detail-card">
          <mat-card-header>
            <mat-card-title>Cluster Details</mat-card-title>
          </mat-card-header>
          <mat-card-content>
            <div class="detail-grid">
              <div class="detail-item">
                <span class="detail-label">ID</span>
                <span class="detail-value">{{ cluster()!.id }}</span>
              </div>
              <div class="detail-item">
                <span class="detail-label">Owner ID</span>
                <span class="detail-value">{{ cluster()!.ownerId }}</span>
              </div>
              <div class="detail-item">
                <span class="detail-label">Created</span>
                <span class="detail-value">{{ cluster()!.createdAt | relativeTime }}</span>
              </div>
              <div class="detail-item">
                <span class="detail-label">Offline Threshold</span>
                <span class="detail-value">{{ cluster()!.offlineThresholdSeconds }} seconds</span>
              </div>
            </div>
          </mat-card-content>
        </mat-card>

        <mat-card class="edit-card">
          <mat-card-header>
            <mat-card-title>Update Cluster</mat-card-title>
          </mat-card-header>
          <mat-card-content>
            <form (ngSubmit)="onUpdate()">
              <mat-form-field appearance="outline" class="full-width">
                <mat-label>Name</mat-label>
                <input matInput [(ngModel)]="editName" name="name" />
              </mat-form-field>
              <mat-form-field appearance="outline" class="full-width">
                <mat-label>Offline Threshold (seconds)</mat-label>
                <input
                  matInput
                  type="number"
                  [(ngModel)]="editOfflineThreshold"
                  name="offlineThreshold" />
              </mat-form-field>
              <div class="form-actions">
                <button mat-flat-button color="primary" type="submit" [disabled]="saving()">
                  Save Changes
                </button>
              </div>
            </form>
          </mat-card-content>
        </mat-card>

        <mat-card class="charts-card">
          <mat-card-header>
            <mat-card-title>Live View Charts</mat-card-title>
          </mat-card-header>
          <mat-card-content>
            <p class="charts-hint">Select which charts to display on the server live view page.</p>
            <div class="charts-grid">
              @for (group of chartGroups; track group.id) {
                <mat-checkbox
                  [checked]="selectedChartSet().has(group.id)"
                  (change)="toggleChart(group.id, $event.checked)">
                  {{ group.title }}
                </mat-checkbox>
              }
            </div>
            <div class="form-actions">
              <button mat-button (click)="resetCharts()" [disabled]="savingCharts()">
                Reset to Defaults
              </button>
              <button
                mat-flat-button
                color="primary"
                (click)="saveChartSelection()"
                [disabled]="savingCharts()">
                Save Chart Selection
              </button>
            </div>
          </mat-card-content>
        </mat-card>

        <!-- Members Section -->
        <mat-card class="members-card">
          <mat-card-header>
            <mat-card-title>Members</mat-card-title>
          </mat-card-header>
          <mat-card-content>
            @if (members().length > 0) {
              <table mat-table [dataSource]="members()" class="data-table">
                <ng-container matColumnDef="email">
                  <th mat-header-cell *matHeaderCellDef>Email</th>
                  <td mat-cell *matCellDef="let member">{{ member.email }}</td>
                </ng-container>
                <ng-container matColumnDef="name">
                  <th mat-header-cell *matHeaderCellDef>Name</th>
                  <td mat-cell *matCellDef="let member">{{ member.name }}</td>
                </ng-container>
                <ng-container matColumnDef="role">
                  <th mat-header-cell *matHeaderCellDef>Role</th>
                  <td mat-cell *matCellDef="let member">{{ member.role }}</td>
                </ng-container>
                <ng-container matColumnDef="actions">
                  <th mat-header-cell *matHeaderCellDef>Actions</th>
                  <td mat-cell *matCellDef="let member">
                    <button mat-icon-button color="warn"
                            (click)="removeMember(member.userId)">
                      <mat-icon>person_remove</mat-icon>
                    </button>
                  </td>
                </ng-container>
                <tr mat-header-row *matHeaderRowDef="memberColumns"></tr>
                <tr mat-row *matRowDef="let row; columns: memberColumns"></tr>
              </table>
            }

            <mat-divider class="section-divider"></mat-divider>

            <h3>Invite Member</h3>
            <form (ngSubmit)="onInvite()" class="invite-form">
              <mat-form-field appearance="outline">
                <mat-label>Email</mat-label>
                <input matInput [(ngModel)]="inviteEmail" name="inviteEmail" type="email" required />
              </mat-form-field>
              <mat-form-field appearance="outline">
                <mat-label>Role</mat-label>
                <mat-select [(ngModel)]="inviteRole" name="inviteRole">
                  <mat-option value="Admin">Admin</mat-option>
                  <mat-option value="Manager">Manager</mat-option>
                  <mat-option value="Viewer">Viewer</mat-option>
                </mat-select>
              </mat-form-field>
              <button mat-flat-button color="primary" type="submit" [disabled]="inviting()">
                Invite
              </button>
            </form>
          </mat-card-content>
        </mat-card>

        <!-- Pending Invitations -->
        @if (invitations().length > 0) {
          <mat-card class="invitations-card">
            <mat-card-header>
              <mat-card-title>Pending Invitations</mat-card-title>
            </mat-card-header>
            <mat-card-content>
              <table mat-table [dataSource]="invitations()" class="data-table">
                <ng-container matColumnDef="email">
                  <th mat-header-cell *matHeaderCellDef>Email</th>
                  <td mat-cell *matCellDef="let inv">{{ inv.email }}</td>
                </ng-container>
                <ng-container matColumnDef="role">
                  <th mat-header-cell *matHeaderCellDef>Role</th>
                  <td mat-cell *matCellDef="let inv">{{ inv.role }}</td>
                </ng-container>
                <ng-container matColumnDef="createdAt">
                  <th mat-header-cell *matHeaderCellDef>Created</th>
                  <td mat-cell *matCellDef="let inv">{{ inv.createdAt | relativeTime }}</td>
                </ng-container>
                <ng-container matColumnDef="actions">
                  <th mat-header-cell *matHeaderCellDef>Actions</th>
                  <td mat-cell *matCellDef="let inv">
                    <button mat-icon-button color="warn"
                            (click)="cancelInvitation(inv.id)">
                      <mat-icon>cancel</mat-icon>
                    </button>
                  </td>
                </ng-container>
                <tr mat-header-row *matHeaderRowDef="invitationColumns"></tr>
                <tr mat-row *matRowDef="let row; columns: invitationColumns"></tr>
              </table>
            </mat-card-content>
          </mat-card>
        }

        <!-- Danger Zone -->
        <mat-card class="danger-card">
          <mat-card-header>
            <mat-card-title>Danger Zone</mat-card-title>
          </mat-card-header>
          <mat-card-content>
            <p>Deleting this cluster will permanently remove all associated data.</p>
            <button mat-flat-button color="warn" (click)="confirmDeleteCluster()">
              Delete Cluster
            </button>
          </mat-card-content>
        </mat-card>
      }
    </div>
  `,
  styles: `
    .actions {
      display: flex;
      gap: 8px;
    }

    .detail-card,
    .edit-card,
    .charts-card,
    .members-card,
    .invitations-card,
    .danger-card {
      margin-bottom: 24px;
    }

    .detail-grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(300px, 1fr));
      gap: 16px;
      margin-top: 16px;
    }

    .detail-item {
      display: flex;
      flex-direction: column;
      gap: 4px;
    }

    .detail-label {
      font-size: 12px;
      text-transform: uppercase;
      letter-spacing: 0.5px;
      opacity: 0.6;
    }

    .detail-value {
      font-size: 16px;
    }

    .full-width {
      width: 100%;
    }

    .form-actions {
      display: flex;
      justify-content: flex-end;
      gap: 8px;
    }

    .charts-hint {
      opacity: 0.7;
      margin-bottom: 16px;
    }

    .charts-grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(220px, 1fr));
      gap: 8px;
      margin-bottom: 16px;
    }

    .data-table {
      width: 100%;
      margin-bottom: 16px;
    }

    .section-divider {
      margin: 16px 0;
    }

    .invite-form {
      display: flex;
      gap: 12px;
      align-items: flex-start;
    }

    .danger-card {
      border: 1px solid #f44336;
    }
  `,
})
export class ClusterDetailComponent implements OnInit {
  private readonly clusterService = inject(ClusterService);
  private readonly router = inject(Router);
  private readonly snackBar = inject(MatSnackBar);
  private readonly dialog = inject(MatDialog);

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

  readonly chartGroups = CHART_GROUPS;
  readonly memberColumns = ['email', 'name', 'role', 'actions'];
  readonly invitationColumns = ['email', 'role', 'createdAt', 'actions'];

  editName = '';
  editOfflineThreshold: number | null = null;
  inviteEmail = '';
  inviteRole = 'Viewer';

  ngOnInit(): void {
    this.loadCluster();
    this.loadMembers();
    this.loadInvitations();
  }

  navigateToServers(): void {
    const c = this.cluster();
    if (c) {
      void this.router.navigate(['/servers/cluster', c.id]);
    }
  }

  navigateToIncidents(): void {
    const c = this.cluster();
    if (c) {
      void this.router.navigate(['/incidents/cluster', c.id]);
    }
  }

  navigateToAudit(): void {
    const c = this.cluster();
    if (c) {
      void this.router.navigate(['/audit/cluster', c.id]);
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
        this.snackBar.open('Cluster updated', 'Close', { duration: 3000 });
      },
      error: (err: unknown) => {
        this.saving.set(false);
        if (err instanceof HttpErrorResponse) {
          this.snackBar.open(`Failed to update: ${err.statusText}`, 'Close', {
            duration: 5000,
          });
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
        this.snackBar.open('Member invited', 'Close', { duration: 3000 });
        this.loadMembers();
        this.loadInvitations();
      },
      error: (err: unknown) => {
        this.inviting.set(false);
        if (err instanceof HttpErrorResponse) {
          this.snackBar.open(
            getApiErrorMessage(err.error, 'Failed to invite member'),
            'Close',
            { duration: 5000 },
          );
        }
      },
    });
  }

  removeMember(userId: string): void {
    this.clusterService.removeMember(this.id(), userId).subscribe({
      next: () => {
        this.snackBar.open('Member removed', 'Close', { duration: 3000 });
        this.loadMembers();
      },
      error: (err: unknown) => {
        if (err instanceof HttpErrorResponse) {
          this.snackBar.open(
            getApiErrorMessage(err.error, 'Failed to remove member'),
            'Close',
            { duration: 5000 },
          );
        }
      },
    });
  }

  cancelInvitation(invitationId: string): void {
    this.clusterService.cancelInvitation(this.id(), invitationId).subscribe({
      next: () => {
        this.snackBar.open('Invitation cancelled', 'Close', { duration: 3000 });
        this.loadInvitations();
      },
      error: (err: unknown) => {
        if (err instanceof HttpErrorResponse) {
          this.snackBar.open(
            getApiErrorMessage(err.error, 'Failed to cancel invitation'),
            'Close',
            { duration: 5000 },
          );
        }
      },
    });
  }

  confirmDeleteCluster(): void {
    const c = this.cluster();
    if (!c) return;

    const ref = this.dialog.open(ConfirmDialogComponent, {
      data: {
        title: 'Delete Cluster',
        message: `Are you sure you want to delete "${c.name}"? This action cannot be undone.`,
        confirmLabel: 'Delete',
        cancelLabel: 'Cancel',
      },
    });
    ref.afterClosed().subscribe((confirmed: boolean) => {
      if (confirmed) {
        this.clusterService.delete(this.id()).subscribe({
          next: () => {
            this.snackBar.open('Cluster deleted', 'Close', { duration: 3000 });
            void this.router.navigate(['/clusters']);
          },
          error: (err: unknown) => {
            if (err instanceof HttpErrorResponse) {
              this.snackBar.open(
                getApiErrorMessage(err.error, 'Failed to delete cluster'),
                'Close',
                { duration: 5000 },
              );
            }
          },
        });
      }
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
        this.snackBar.open('Chart selection saved', 'Close', { duration: 3000 });
      },
      error: (err: unknown) => {
        this.savingCharts.set(false);
        if (err instanceof HttpErrorResponse) {
          this.snackBar.open(`Failed to save: ${err.statusText}`, 'Close', {
            duration: 5000,
          });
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
        this.loading.set(false);
      },
      error: (err: unknown) => {
        this.loading.set(false);
        if (err instanceof HttpErrorResponse) {
          this.errorMessage.set(`Failed to load cluster: ${err.statusText}`);
        } else {
          this.errorMessage.set('Failed to load cluster.');
        }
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
