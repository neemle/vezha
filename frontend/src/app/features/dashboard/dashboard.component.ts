import { Component, inject, signal, OnInit } from '@angular/core';
import { Router } from '@angular/router';
import { MatCardModule } from '@angular/material/card';
import { MatButtonModule } from '@angular/material/button';
import { MatIconModule } from '@angular/material/icon';
import { MatChipsModule } from '@angular/material/chips';
import { HttpErrorResponse } from '@angular/common/http';
import { LoadingSpinnerComponent } from '../../shared/components/loading-spinner.component';
import { EmptyStateComponent } from '../../shared/components/empty-state.component';
import { RelativeTimePipe } from '../../shared/pipes/relative-time.pipe';
import { ClusterService } from '../../core/api/cluster.service';
import { Cluster } from '../../core/models/cluster.model';

@Component({
  selector: 'app-dashboard',
  standalone: true,
  imports: [
    MatCardModule,
    MatButtonModule,
    MatIconModule,
    MatChipsModule,
    LoadingSpinnerComponent,
    EmptyStateComponent,
    RelativeTimePipe,
  ],
  template: `
    <div class="page-container">
      <div class="page-header">
        <h1>Dashboard</h1>
      </div>

      @if (loading()) {
        <app-loading-spinner message="Loading clusters..." />
      } @else if (errorMessage()) {
        <div class="error-message">{{ errorMessage() }}</div>
      } @else if (clusters().length === 0) {
        <app-empty-state
          icon="dns"
          title="No clusters yet"
          message="Create your first cluster to start monitoring servers." />
      } @else {
        <div class="stats-row">
          <mat-card class="stat-card">
            <mat-card-content>
              <div class="stat-value">{{ clusters().length }}</div>
              <div class="stat-label">Clusters</div>
            </mat-card-content>
          </mat-card>
        </div>

        <h2 class="section-title">Your Clusters</h2>
        <div class="card-grid">
          @for (cluster of clusters(); track cluster.id) {
            <mat-card class="cluster-card" (click)="navigateToCluster(cluster.id)">
              <mat-card-header>
                <mat-icon mat-card-avatar>dns</mat-icon>
                <mat-card-title>{{ cluster.name }}</mat-card-title>
                <mat-card-subtitle>Created {{ cluster.createdAt | relativeTime }}</mat-card-subtitle>
              </mat-card-header>
              <mat-card-content>
                <div class="cluster-info">
                  <mat-chip-set>
                    <mat-chip>Offline threshold: {{ cluster.offlineThresholdSeconds }}s</mat-chip>
                  </mat-chip-set>
                </div>
              </mat-card-content>
              <mat-card-actions>
                <button mat-button (click)="navigateToServers(cluster.id, $event)">
                  <mat-icon>storage</mat-icon>
                  Servers
                </button>
                <button mat-button (click)="navigateToIncidents(cluster.id, $event)">
                  <mat-icon>warning</mat-icon>
                  Incidents
                </button>
                <button mat-button (click)="navigateToAudit(cluster.id, $event)">
                  <mat-icon>history</mat-icon>
                  Audit
                </button>
              </mat-card-actions>
            </mat-card>
          }
        </div>
      }
    </div>
  `,
  styles: `
    .stats-row {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(200px, 1fr));
      gap: 16px;
      margin-bottom: 32px;
    }

    .stat-card {
      text-align: center;
      padding: 16px;
    }

    .stat-value {
      font-size: 36px;
      font-weight: 300;
      color: #4dd0e1;
    }

    .stat-label {
      font-size: 14px;
      opacity: 0.7;
      margin-top: 4px;
    }

    .section-title {
      font-size: 18px;
      font-weight: 400;
      margin: 0 0 16px;
    }

    .cluster-card {
      cursor: pointer;
      transition: transform 0.15s ease;
    }

    .cluster-card:hover {
      transform: translateY(-2px);
    }

    .cluster-info {
      margin-top: 12px;
    }
  `,
})
export class DashboardComponent implements OnInit {
  private readonly clusterService = inject(ClusterService);
  private readonly router = inject(Router);

  readonly clusters = signal<Cluster[]>([]);
  readonly loading = signal(false);
  readonly errorMessage = signal('');

  ngOnInit(): void {
    this.loadClusters();
  }

  navigateToCluster(id: string): void {
    void this.router.navigate(['/clusters', id]);
  }

  navigateToServers(clusterId: string, event: Event): void {
    event.stopPropagation();
    void this.router.navigate(['/servers/cluster', clusterId]);
  }

  navigateToIncidents(clusterId: string, event: Event): void {
    event.stopPropagation();
    void this.router.navigate(['/incidents/cluster', clusterId]);
  }

  navigateToAudit(clusterId: string, event: Event): void {
    event.stopPropagation();
    void this.router.navigate(['/audit/cluster', clusterId]);
  }

  private loadClusters(): void {
    this.loading.set(true);
    this.errorMessage.set('');

    this.clusterService.getAll().subscribe({
      next: (clusters) => {
        this.clusters.set(clusters);
        this.loading.set(false);
      },
      error: (err: unknown) => {
        this.loading.set(false);
        if (err instanceof HttpErrorResponse) {
          this.errorMessage.set(
            `Failed to load clusters: ${err.statusText}`,
          );
        } else {
          this.errorMessage.set('Failed to load clusters.');
        }
      },
    });
  }
}
