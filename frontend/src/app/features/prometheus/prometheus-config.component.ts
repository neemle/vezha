import { Component, inject, signal, OnInit } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { MatCardModule } from '@angular/material/card';
import { MatButtonModule } from '@angular/material/button';
import { MatIconModule } from '@angular/material/icon';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatSelectModule } from '@angular/material/select';
import { MatSnackBar, MatSnackBarModule } from '@angular/material/snack-bar';
import { HttpErrorResponse } from '@angular/common/http';
import { LoadingSpinnerComponent } from '../../shared/components/loading-spinner.component';
import { EmptyStateComponent } from '../../shared/components/empty-state.component';
import { PlatformAdminService } from '../../core/api/platform-admin.service';
import { PrometheusService } from '../../core/api/prometheus.service';
import { UserLicense } from '../../core/models/platform-admin.model';

@Component({
  selector: 'app-prometheus-config',
  standalone: true,
  imports: [
    FormsModule,
    MatCardModule,
    MatButtonModule,
    MatIconModule,
    MatFormFieldModule,
    MatSelectModule,
    MatSnackBarModule,
    LoadingSpinnerComponent,
    EmptyStateComponent,
  ],
  template: `
    <div class="page-container">
      <div class="page-header">
        <h1>Prometheus Export</h1>
      </div>

      <mat-card class="controls-card">
        <mat-card-content>
          <p class="description">
            View the Prometheus-compatible metrics export for a user.
            Use the endpoint URL in your Prometheus configuration to scrape Vezha metrics.
          </p>
          <div class="select-row">
            <mat-form-field appearance="outline">
              <mat-label>Select User</mat-label>
              <mat-select [(ngModel)]="selectedUserId">
                @for (user of users(); track user.id) {
                  <mat-option [value]="user.id">{{ user.name }} ({{ user.email }})</mat-option>
                }
              </mat-select>
            </mat-form-field>
            <button
              mat-flat-button
              color="primary"
              (click)="loadMetrics()"
              [disabled]="!selectedUserId || metricsLoading()">
              <mat-icon>download</mat-icon>
              Fetch Metrics
            </button>
          </div>
        </mat-card-content>
      </mat-card>

      @if (selectedUserId) {
        <mat-card class="endpoint-card">
          <mat-card-header>
            <mat-card-title>Scrape Endpoint</mat-card-title>
          </mat-card-header>
          <mat-card-content>
            <code class="endpoint-url">/api/prometheus/user/{{ selectedUserId }}</code>
          </mat-card-content>
        </mat-card>
      }

      @if (metricsLoading()) {
        <app-loading-spinner message="Fetching metrics..." />
      } @else if (metricsError()) {
        <div class="error-message">{{ metricsError() }}</div>
      } @else if (metricsText()) {
        <mat-card class="metrics-card">
          <mat-card-header>
            <mat-card-title>Metrics Output</mat-card-title>
          </mat-card-header>
          <mat-card-content>
            <pre class="metrics-output">{{ metricsText() }}</pre>
          </mat-card-content>
        </mat-card>
      }
    </div>
  `,
  styles: `
    .controls-card {
      margin-bottom: 24px;
    }

    .description {
      font-size: 14px;
      opacity: 0.7;
      margin-bottom: 16px;
    }

    .select-row {
      display: flex;
      gap: 16px;
      align-items: center;
    }

    .endpoint-card {
      margin-bottom: 24px;
    }

    .endpoint-url {
      font-family: 'Roboto Mono', monospace;
      font-size: 14px;
      background-color: rgba(255, 255, 255, 0.05);
      padding: 8px 12px;
      border-radius: 4px;
      display: inline-block;
      margin-top: 8px;
    }

    .metrics-card {
      margin-bottom: 24px;
    }

    .metrics-output {
      font-family: 'Roboto Mono', monospace;
      font-size: 12px;
      line-height: 1.6;
      background-color: rgba(0, 0, 0, 0.3);
      padding: 16px;
      border-radius: 4px;
      overflow-x: auto;
      white-space: pre-wrap;
      word-break: break-all;
      max-height: 600px;
      overflow-y: auto;
      margin-top: 8px;
    }
  `,
})
export class PrometheusConfigComponent implements OnInit {
  private readonly adminService = inject(PlatformAdminService);
  private readonly prometheusService = inject(PrometheusService);
  private readonly snackBar = inject(MatSnackBar);

  readonly users = signal<UserLicense[]>([]);
  readonly metricsText = signal('');
  readonly metricsLoading = signal(false);
  readonly metricsError = signal('');

  selectedUserId = '';

  ngOnInit(): void {
    this.loadUsers();
  }

  loadMetrics(): void {
    if (!this.selectedUserId) {
      return;
    }

    this.metricsLoading.set(true);
    this.metricsError.set('');
    this.metricsText.set('');

    this.prometheusService.getMetrics(this.selectedUserId).subscribe({
      next: (text) => {
        this.metricsText.set(text);
        this.metricsLoading.set(false);
      },
      error: (err: unknown) => {
        this.metricsLoading.set(false);
        if (err instanceof HttpErrorResponse) {
          this.metricsError.set(
            `Failed to fetch metrics: ${err.statusText}`,
          );
        } else {
          this.metricsError.set('Failed to fetch metrics.');
        }
      },
    });
  }

  private loadUsers(): void {
    this.adminService.getUsers().subscribe({
      next: (users) => this.users.set(users),
      error: () => {
        this.snackBar.open('Failed to load users', 'Close', {
          duration: 5000,
        });
      },
    });
  }
}
