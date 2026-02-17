import { Component, inject, signal, OnInit, input } from '@angular/core';
import { Router } from '@angular/router';
import { FormsModule } from '@angular/forms';
import { MatCardModule } from '@angular/material/card';
import { MatButtonModule } from '@angular/material/button';
import { MatIconModule } from '@angular/material/icon';
import { MatChipsModule } from '@angular/material/chips';
import { MatTableModule } from '@angular/material/table';
import { MatSortModule, Sort } from '@angular/material/sort';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatInputModule } from '@angular/material/input';
import { MatDialog, MatDialogModule } from '@angular/material/dialog';
import { MatSnackBar, MatSnackBarModule } from '@angular/material/snack-bar';
import { HttpErrorResponse } from '@angular/common/http';
import { LoadingSpinnerComponent } from '../../shared/components/loading-spinner.component';
import { EmptyStateComponent } from '../../shared/components/empty-state.component';
import { ConfirmDialogComponent } from '../../shared/components/confirm-dialog.component';
import { RelativeTimePipe } from '../../shared/pipes/relative-time.pipe';
import { ServerService } from '../../core/api/server.service';
import { Server, OtpResponse } from '../../core/models/server.model';
import { getApiErrorMessage } from '../../core/utils/type-guards';

@Component({
  selector: 'app-server-list',
  standalone: true,
  imports: [
    FormsModule,
    MatCardModule,
    MatButtonModule,
    MatIconModule,
    MatChipsModule,
    MatTableModule,
    MatSortModule,
    MatFormFieldModule,
    MatInputModule,
    MatDialogModule,
    MatSnackBarModule,
    LoadingSpinnerComponent,
    EmptyStateComponent,
    RelativeTimePipe,
  ],
  template: `
    <div class="page-container">
      <div class="page-header">
        <h1>Servers</h1>
        <button mat-flat-button color="primary" (click)="generateJoinOtp()">
          <mat-icon>add</mat-icon>
          Generate Join OTP
        </button>
      </div>

      @if (otpResult()) {
        <mat-card class="otp-card">
          <mat-card-header>
            <mat-card-title>Join OTP</mat-card-title>
          </mat-card-header>
          <mat-card-content>
            <div class="otp-display">{{ otpResult()!.otp }}</div>
            <p class="otp-expiry">Expires: {{ otpResult()!.expiresAt }}</p>
          </mat-card-content>
          <mat-card-actions>
            <button mat-button (click)="otpResult.set(null)">Dismiss</button>
          </mat-card-actions>
        </mat-card>
      }

      <mat-form-field appearance="outline" class="search-field">
        <mat-label>Search servers</mat-label>
        <mat-icon matPrefix>search</mat-icon>
        <input matInput [(ngModel)]="searchTerm" (input)="onSearch()" name="search" />
      </mat-form-field>

      @if (loading()) {
        <app-loading-spinner message="Loading servers..." />
      } @else if (errorMessage()) {
        <div class="error-message">{{ errorMessage() }}</div>
      } @else if (servers().length === 0) {
        <app-empty-state
          icon="storage"
          title="No servers"
          message="Generate a join OTP and install the agent on a server to get started." />
      } @else {
        <table mat-table [dataSource]="servers()" matSort (matSortChange)="onSort($event)"
               class="data-table">
          <ng-container matColumnDef="name">
            <th mat-header-cell *matHeaderCellDef mat-sort-header>Name</th>
            <td mat-cell *matCellDef="let server">{{ server.name || server.hostname }}</td>
          </ng-container>

          <ng-container matColumnDef="hostname">
            <th mat-header-cell *matHeaderCellDef mat-sort-header>Hostname</th>
            <td mat-cell *matCellDef="let server">{{ server.hostname }}</td>
          </ng-container>

          <ng-container matColumnDef="os">
            <th mat-header-cell *matHeaderCellDef mat-sort-header>OS</th>
            <td mat-cell *matCellDef="let server">{{ server.os }}</td>
          </ng-container>

          <ng-container matColumnDef="pinnedIp">
            <th mat-header-cell *matHeaderCellDef>IP</th>
            <td mat-cell *matCellDef="let server">{{ server.pinnedIp ?? 'N/A' }}</td>
          </ng-container>

          <ng-container matColumnDef="ingestMode">
            <th mat-header-cell *matHeaderCellDef mat-sort-header>Ingest Mode</th>
            <td mat-cell *matCellDef="let server">
              <span [class.active-mode]="server.ingestMode === 'Active'"
                    [class.ignore-mode]="server.ingestMode !== 'Active'">
                {{ server.ingestMode }}
              </span>
            </td>
          </ng-container>

          <ng-container matColumnDef="status">
            <th mat-header-cell *matHeaderCellDef>Status</th>
            <td mat-cell *matCellDef="let server">
              @if (server.platformPaused) {
                <span class="paused-badge">Paused</span>
              } @else {
                <span class="running-badge">Running</span>
              }
            </td>
          </ng-container>

          <ng-container matColumnDef="createdAt">
            <th mat-header-cell *matHeaderCellDef mat-sort-header>Created</th>
            <td mat-cell *matCellDef="let server">{{ server.createdAt | relativeTime }}</td>
          </ng-container>

          <ng-container matColumnDef="actions">
            <th mat-header-cell *matHeaderCellDef>Actions</th>
            <td mat-cell *matCellDef="let server">
              <button mat-icon-button
                      (click)="togglePause(server); $event.stopPropagation()">
                <mat-icon>{{ server.platformPaused ? 'play_arrow' : 'pause' }}</mat-icon>
              </button>
              <button mat-icon-button
                      (click)="navigateToLiveView(server.id, $event)">
                <mat-icon>show_chart</mat-icon>
              </button>
              <button mat-icon-button
                      (click)="navigateToTerminal(server.id, $event)"
                      matTooltip="Terminal">
                <mat-icon>terminal</mat-icon>
              </button>
              <button mat-icon-button
                      (click)="navigateToVnc(server.id, $event)"
                      matTooltip="Remote Desktop">
                <mat-icon>desktop_windows</mat-icon>
              </button>
              <button mat-icon-button
                      (click)="generateReconnectOtp(server.id, $event)">
                <mat-icon>refresh</mat-icon>
              </button>
              <button mat-icon-button color="warn"
                      (click)="confirmDelete(server); $event.stopPropagation()">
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
    .otp-card {
      margin-bottom: 24px;
      border: 1px solid #4dd0e1;
    }

    .otp-display {
      font-size: 48px;
      font-weight: 300;
      text-align: center;
      color: #4dd0e1;
      letter-spacing: 8px;
      padding: 16px 0;
    }

    .otp-expiry {
      text-align: center;
      font-size: 14px;
      opacity: 0.7;
    }

    .search-field {
      width: 100%;
      margin-bottom: 16px;
    }

    .data-table {
      width: 100%;
    }

    .active-mode {
      color: #4caf50;
    }

    .ignore-mode {
      color: #ff9800;
    }

    .paused-badge {
      color: #f44336;
    }

    .running-badge {
      color: #4caf50;
    }
  `,
})
export class ServerListComponent implements OnInit {
  private readonly serverService = inject(ServerService);
  private readonly router = inject(Router);
  private readonly snackBar = inject(MatSnackBar);
  private readonly dialog = inject(MatDialog);

  readonly id = input.required<string>();

  readonly servers = signal<Server[]>([]);
  readonly loading = signal(false);
  readonly errorMessage = signal('');
  readonly otpResult = signal<OtpResponse | null>(null);

  readonly displayedColumns = ['name', 'hostname', 'os', 'pinnedIp', 'ingestMode', 'status', 'createdAt', 'actions'];

  searchTerm = '';
  private searchTimeout: ReturnType<typeof setTimeout> | null = null;

  ngOnInit(): void {
    this.loadServers();
  }

  navigateToDetail(serverId: string): void {
    void this.router.navigate(['/servers', serverId]);
  }

  navigateToLiveView(serverId: string, event: Event): void {
    event.stopPropagation();
    void this.router.navigate(['/live-view', serverId]);
  }

  navigateToTerminal(serverId: string, event: Event): void {
    event.stopPropagation();
    void this.router.navigate(['/terminal', serverId]);
  }

  navigateToVnc(serverId: string, event: Event): void {
    event.stopPropagation();
    void this.router.navigate(['/vnc', serverId]);
  }

  onSearch(): void {
    if (this.searchTimeout) {
      clearTimeout(this.searchTimeout);
    }
    this.searchTimeout = setTimeout(() => this.loadServers(), 300);
  }

  onSort(sort: Sort): void {
    const data = [...this.servers()];
    if (!sort.active || sort.direction === '') {
      return;
    }
    data.sort((a, b) => {
      const isAsc = sort.direction === 'asc';
      const key = sort.active as keyof Server;
      const va = a[key];
      const vb = b[key];
      if (va == null || vb == null) return 0;
      if (va < vb) return isAsc ? -1 : 1;
      if (va > vb) return isAsc ? 1 : -1;
      return 0;
    });
    this.servers.set(data);
  }

  togglePause(server: Server): void {
    this.serverService.togglePause(server.id, { platformPaused: !server.platformPaused }).subscribe({
      next: () => {
        this.snackBar.open(
          server.platformPaused ? 'Server unpaused' : 'Server paused',
          'Close',
          { duration: 3000 },
        );
        this.loadServers();
      },
      error: (err: unknown) => {
        if (err instanceof HttpErrorResponse) {
          this.snackBar.open(
            getApiErrorMessage(err.error, 'Failed to toggle pause'),
            'Close',
            { duration: 5000 },
          );
        }
      },
    });
  }

  confirmDelete(server: Server): void {
    const ref = this.dialog.open(ConfirmDialogComponent, {
      data: {
        title: 'Delete Server',
        message: `Are you sure you want to delete "${server.name || server.hostname}"? This cannot be undone.`,
        confirmLabel: 'Delete',
        cancelLabel: 'Cancel',
      },
    });
    ref.afterClosed().subscribe((confirmed: boolean) => {
      if (confirmed) {
        this.deleteServer(server.id);
      }
    });
  }

  generateJoinOtp(): void {
    this.serverService.generateJoinOtp(this.id()).subscribe({
      next: (result) => {
        this.otpResult.set(result);
      },
      error: (err: unknown) => {
        if (err instanceof HttpErrorResponse) {
          this.snackBar.open(
            getApiErrorMessage(err.error, 'Failed to generate OTP'),
            'Close',
            { duration: 5000 },
          );
        }
      },
    });
  }

  generateReconnectOtp(serverId: string, event: Event): void {
    event.stopPropagation();
    this.serverService.generateReconnectOtp(serverId).subscribe({
      next: (result) => {
        this.otpResult.set(result);
      },
      error: (err: unknown) => {
        if (err instanceof HttpErrorResponse) {
          this.snackBar.open(
            getApiErrorMessage(err.error, 'Failed to generate reconnect OTP'),
            'Close',
            { duration: 5000 },
          );
        }
      },
    });
  }

  private deleteServer(id: string): void {
    this.serverService.delete(id).subscribe({
      next: () => {
        this.snackBar.open('Server deleted', 'Close', { duration: 3000 });
        this.loadServers();
      },
      error: (err: unknown) => {
        if (err instanceof HttpErrorResponse) {
          this.snackBar.open(
            getApiErrorMessage(err.error, 'Failed to delete server'),
            'Close',
            { duration: 5000 },
          );
        }
      },
    });
  }

  private loadServers(): void {
    this.loading.set(true);
    this.errorMessage.set('');

    this.serverService.getByCluster(this.id(), this.searchTerm || undefined).subscribe({
      next: (servers) => {
        this.servers.set(servers);
        this.loading.set(false);
      },
      error: (err: unknown) => {
        this.loading.set(false);
        if (err instanceof HttpErrorResponse) {
          this.errorMessage.set(`Failed to load servers: ${err.statusText}`);
        } else {
          this.errorMessage.set('Failed to load servers.');
        }
      },
    });
  }
}
