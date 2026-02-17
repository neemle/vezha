import { Component, inject, signal, OnInit } from '@angular/core';
import { Router } from '@angular/router';
import { FormsModule } from '@angular/forms';
import { MatCardModule } from '@angular/material/card';
import { MatButtonModule } from '@angular/material/button';
import { MatIconModule } from '@angular/material/icon';
import { MatDialog, MatDialogModule } from '@angular/material/dialog';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatInputModule } from '@angular/material/input';
import { MatTableModule } from '@angular/material/table';
import { MatSortModule, Sort } from '@angular/material/sort';
import { MatSnackBar, MatSnackBarModule } from '@angular/material/snack-bar';
import { HttpErrorResponse } from '@angular/common/http';
import { LoadingSpinnerComponent } from '../../shared/components/loading-spinner.component';
import { EmptyStateComponent } from '../../shared/components/empty-state.component';
import { ConfirmDialogComponent } from '../../shared/components/confirm-dialog.component';
import { RelativeTimePipe } from '../../shared/pipes/relative-time.pipe';
import { ClusterService } from '../../core/api/cluster.service';
import { Cluster, CreateClusterDto } from '../../core/models/cluster.model';
import { getApiErrorMessage } from '../../core/utils/type-guards';

@Component({
  selector: 'app-cluster-list',
  standalone: true,
  imports: [
    FormsModule,
    MatCardModule,
    MatButtonModule,
    MatIconModule,
    MatDialogModule,
    MatFormFieldModule,
    MatInputModule,
    MatTableModule,
    MatSortModule,
    MatSnackBarModule,
    LoadingSpinnerComponent,
    EmptyStateComponent,
    RelativeTimePipe,
  ],
  template: `
    <div class="page-container">
      <div class="page-header">
        <h1>Clusters</h1>
        <button mat-flat-button color="primary" (click)="showCreateForm.set(!showCreateForm())">
          <mat-icon>add</mat-icon>
          New Cluster
        </button>
      </div>

      @if (showCreateForm()) {
        <mat-card class="create-form-card">
          <mat-card-header>
            <mat-card-title>Create Cluster</mat-card-title>
          </mat-card-header>
          <mat-card-content>
            <form (ngSubmit)="onCreate()">
              <mat-form-field appearance="outline" class="full-width">
                <mat-label>Cluster Name</mat-label>
                <input matInput [(ngModel)]="newClusterName" name="name" required />
              </mat-form-field>
              <div class="form-actions">
                <button mat-button type="button" (click)="showCreateForm.set(false)">Cancel</button>
                <button mat-flat-button color="primary" type="submit" [disabled]="creating()">
                  Create
                </button>
              </div>
            </form>
          </mat-card-content>
        </mat-card>
      }

      <mat-form-field appearance="outline" class="search-field">
        <mat-label>Search clusters</mat-label>
        <mat-icon matPrefix>search</mat-icon>
        <input matInput [(ngModel)]="searchTerm" (input)="onSearch()" name="search" />
      </mat-form-field>

      @if (loading()) {
        <app-loading-spinner message="Loading clusters..." />
      } @else if (errorMessage()) {
        <div class="error-message">{{ errorMessage() }}</div>
      } @else if (clusters().length === 0) {
        <app-empty-state
          icon="dns"
          title="No clusters"
          message="Create your first cluster to start monitoring." />
      } @else {
        <table mat-table [dataSource]="clusters()" matSort (matSortChange)="onSort($event)"
               class="data-table">
          <ng-container matColumnDef="name">
            <th mat-header-cell *matHeaderCellDef mat-sort-header>Name</th>
            <td mat-cell *matCellDef="let cluster">{{ cluster.name }}</td>
          </ng-container>

          <ng-container matColumnDef="offlineThresholdSeconds">
            <th mat-header-cell *matHeaderCellDef mat-sort-header>Offline Threshold</th>
            <td mat-cell *matCellDef="let cluster">{{ cluster.offlineThresholdSeconds }}s</td>
          </ng-container>

          <ng-container matColumnDef="createdAt">
            <th mat-header-cell *matHeaderCellDef mat-sort-header>Created</th>
            <td mat-cell *matCellDef="let cluster">{{ cluster.createdAt | relativeTime }}</td>
          </ng-container>

          <ng-container matColumnDef="actions">
            <th mat-header-cell *matHeaderCellDef>Actions</th>
            <td mat-cell *matCellDef="let cluster">
              <button mat-icon-button (click)="navigateToDetail(cluster.id); $event.stopPropagation()">
                <mat-icon>edit</mat-icon>
              </button>
              <button mat-icon-button color="warn"
                      (click)="confirmDelete(cluster); $event.stopPropagation()">
                <mat-icon>delete</mat-icon>
              </button>
            </td>
          </ng-container>

          <tr mat-header-row *matHeaderRowDef="displayedColumns"></tr>
          <tr mat-row *matRowDef="let row; columns: displayedColumns"
              class="clickable-row" (click)="navigateToDetail(row.id)"></tr>
        </table>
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

    .search-field {
      width: 100%;
      margin-bottom: 16px;
    }

    .form-actions {
      display: flex;
      gap: 8px;
      justify-content: flex-end;
    }

    .data-table {
      width: 100%;
    }
  `,
})
export class ClusterListComponent implements OnInit {
  private readonly clusterService = inject(ClusterService);
  private readonly router = inject(Router);
  private readonly snackBar = inject(MatSnackBar);
  private readonly dialog = inject(MatDialog);

  readonly clusters = signal<Cluster[]>([]);
  readonly loading = signal(false);
  readonly creating = signal(false);
  readonly errorMessage = signal('');
  readonly showCreateForm = signal(false);

  readonly displayedColumns = ['name', 'offlineThresholdSeconds', 'createdAt', 'actions'];

  newClusterName = '';
  searchTerm = '';
  private searchTimeout: ReturnType<typeof setTimeout> | null = null;

  ngOnInit(): void {
    this.loadClusters();
  }

  navigateToDetail(id: string): void {
    void this.router.navigate(['/clusters', id]);
  }

  onSearch(): void {
    if (this.searchTimeout) {
      clearTimeout(this.searchTimeout);
    }
    this.searchTimeout = setTimeout(() => this.loadClusters(), 300);
  }

  onSort(sort: Sort): void {
    const data = [...this.clusters()];
    if (!sort.active || sort.direction === '') {
      return;
    }
    data.sort((a, b) => {
      const isAsc = sort.direction === 'asc';
      const key = sort.active as keyof Cluster;
      const va = a[key];
      const vb = b[key];
      if (va == null || vb == null) return 0;
      if (va < vb) return isAsc ? -1 : 1;
      if (va > vb) return isAsc ? 1 : -1;
      return 0;
    });
    this.clusters.set(data);
  }

  confirmDelete(cluster: Cluster): void {
    const ref = this.dialog.open(ConfirmDialogComponent, {
      data: {
        title: 'Delete Cluster',
        message: `Are you sure you want to delete "${cluster.name}"? This cannot be undone.`,
        confirmLabel: 'Delete',
        cancelLabel: 'Cancel',
      },
    });
    ref.afterClosed().subscribe((confirmed: boolean) => {
      if (confirmed) {
        this.deleteCluster(cluster.id);
      }
    });
  }

  onCreate(): void {
    if (!this.newClusterName) {
      return;
    }

    this.creating.set(true);

    const dto: CreateClusterDto = {
      name: this.newClusterName,
    };

    this.clusterService.create(dto).subscribe({
      next: () => {
        this.creating.set(false);
        this.showCreateForm.set(false);
        this.newClusterName = '';
        this.snackBar.open('Cluster created', 'Close', { duration: 3000 });
        this.loadClusters();
      },
      error: (err: unknown) => {
        this.creating.set(false);
        if (err instanceof HttpErrorResponse) {
          this.snackBar.open(
            getApiErrorMessage(err.error, 'Failed to create cluster'),
            'Close',
            { duration: 5000 },
          );
        }
      },
    });
  }

  private deleteCluster(id: string): void {
    this.clusterService.delete(id).subscribe({
      next: () => {
        this.snackBar.open('Cluster deleted', 'Close', { duration: 3000 });
        this.loadClusters();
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

  private loadClusters(): void {
    this.loading.set(true);
    this.errorMessage.set('');

    this.clusterService.getAll(this.searchTerm || undefined).subscribe({
      next: (clusters) => {
        this.clusters.set(clusters);
        this.loading.set(false);
      },
      error: (err: unknown) => {
        this.loading.set(false);
        if (err instanceof HttpErrorResponse) {
          this.errorMessage.set(`Failed to load clusters: ${err.statusText}`);
        } else {
          this.errorMessage.set('Failed to load clusters.');
        }
      },
    });
  }
}
