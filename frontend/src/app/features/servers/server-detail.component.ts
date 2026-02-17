import { Component, inject, signal, OnInit, input } from '@angular/core';
import { Router } from '@angular/router';
import { MatCardModule } from '@angular/material/card';
import { MatButtonModule } from '@angular/material/button';
import { MatIconModule } from '@angular/material/icon';
import { MatChipsModule } from '@angular/material/chips';
import { MatDividerModule } from '@angular/material/divider';
import { HttpErrorResponse } from '@angular/common/http';
import { LoadingSpinnerComponent } from '../../shared/components/loading-spinner.component';
import { RelativeTimePipe } from '../../shared/pipes/relative-time.pipe';
import { ServerService } from '../../core/api/server.service';
import { ClusterService } from '../../core/api/cluster.service';
import { Server } from '../../core/models/server.model';

@Component({
  selector: 'app-server-detail',
  standalone: true,
  imports: [
    MatCardModule,
    MatButtonModule,
    MatIconModule,
    MatChipsModule,
    MatDividerModule,
    LoadingSpinnerComponent,
    RelativeTimePipe,
  ],
  template: `
    <div class="page-container">
      @if (loading()) {
        <app-loading-spinner message="Loading server..." />
      } @else if (errorMessage()) {
        <div class="error-message">{{ errorMessage() }}</div>
      } @else if (server()) {
        <div class="page-header">
          <h1>{{ server()!.name || server()!.hostname }}</h1>
          <div class="header-actions">
            <button mat-flat-button color="primary" (click)="navigateToLiveView()">
              <mat-icon>show_chart</mat-icon>
              Live View
            </button>
            @if (isAdmin()) {
              <button mat-flat-button (click)="navigateToTerminal()">
                <mat-icon>terminal</mat-icon>
                Terminal
              </button>
              <button mat-flat-button (click)="navigateToVnc()">
                <mat-icon>desktop_windows</mat-icon>
                Remote Desktop
              </button>
            }
          </div>
        </div>

        <mat-card class="detail-card">
          <mat-card-header>
            <mat-card-title>Server Information</mat-card-title>
          </mat-card-header>
          <mat-card-content>
            <div class="detail-grid">
              <div class="detail-item">
                <span class="detail-label">Server ID</span>
                <span class="detail-value monospace">{{ server()!.id }}</span>
              </div>
              <div class="detail-item">
                <span class="detail-label">Hostname</span>
                <span class="detail-value">{{ server()!.hostname }}</span>
              </div>
              <div class="detail-item">
                <span class="detail-label">Operating System</span>
                <span class="detail-value">{{ server()!.os }}</span>
              </div>
              <div class="detail-item">
                <span class="detail-label">Pinned IP</span>
                <span class="detail-value">{{ server()!.pinnedIp ?? 'Not set' }}</span>
              </div>
              <div class="detail-item">
                <span class="detail-label">Cluster ID</span>
                <span class="detail-value monospace">{{ server()!.clusterId }}</span>
              </div>
              <div class="detail-item">
                <span class="detail-label">Created</span>
                <span class="detail-value">{{ server()!.createdAt | relativeTime }}</span>
              </div>
            </div>

            <mat-divider class="section-divider" />

            <h3>Status</h3>
            <mat-chip-set>
              <mat-chip [class.active]="server()!.ingestMode === 'Active'"
                        [class.ignore]="server()!.ingestMode !== 'Active'">
                Ingest: {{ server()!.ingestMode }}
              </mat-chip>
              @if (server()!.platformPaused) {
                <mat-chip class="paused">Platform Paused</mat-chip>
              }
            </mat-chip-set>
          </mat-card-content>
          <mat-card-actions>
            <button mat-button (click)="navigateToClusterServers()">
              <mat-icon>arrow_back</mat-icon>
              Back to Servers
            </button>
          </mat-card-actions>
        </mat-card>
      }
    </div>
  `,
  styles: `
    .header-actions {
      display: flex;
      gap: 8px;
    }

    .detail-card {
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

    .monospace {
      font-family: 'Roboto Mono', monospace;
      font-size: 14px;
    }

    .section-divider {
      margin: 24px 0;
    }

    .active {
      --mdc-chip-label-text-color: #4caf50;
    }

    .ignore {
      --mdc-chip-label-text-color: #ff9800;
    }

    .paused {
      --mdc-chip-label-text-color: #f44336;
    }
  `,
})
export class ServerDetailComponent implements OnInit {
  private readonly serverService = inject(ServerService);
  private readonly clusterService = inject(ClusterService);
  private readonly router = inject(Router);

  readonly id = input.required<string>();

  readonly server = signal<Server | null>(null);
  readonly loading = signal(false);
  readonly errorMessage = signal('');
  readonly isAdmin = signal(false);

  ngOnInit(): void {
    this.loadServer();
  }

  navigateToLiveView(): void {
    const s = this.server();
    if (s) {
      void this.router.navigate(['/live-view', s.id]);
    }
  }

  navigateToTerminal(): void {
    const s = this.server();
    if (s) {
      void this.router.navigate(['/terminal', s.id]);
    }
  }

  navigateToVnc(): void {
    const s = this.server();
    if (s) {
      void this.router.navigate(['/vnc', s.id]);
    }
  }

  navigateToClusterServers(): void {
    const s = this.server();
    if (s) {
      void this.router.navigate(['/servers/cluster', s.clusterId]);
    }
  }

  private loadServer(): void {
    this.loading.set(true);
    this.errorMessage.set('');

    this.serverService.getById(this.id()).subscribe({
      next: (server) => {
        this.server.set(server);
        this.loading.set(false);
        this.clusterService.getMyRole(server.clusterId).subscribe({
          next: (result) => {
            const role = result.role;
            this.isAdmin.set(
              result.isPlatformAdmin ||
                role === 'Owner' ||
                role === 'Admin',
            );
          },
          error: () => this.isAdmin.set(false),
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
}
