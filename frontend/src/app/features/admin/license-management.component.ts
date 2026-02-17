import { Component, inject, signal, OnInit } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { MatCardModule } from '@angular/material/card';
import { MatButtonModule } from '@angular/material/button';
import { MatIconModule } from '@angular/material/icon';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatInputModule } from '@angular/material/input';
import { MatSelectModule } from '@angular/material/select';
import { MatSlideToggleModule } from '@angular/material/slide-toggle';
import { MatSnackBar, MatSnackBarModule } from '@angular/material/snack-bar';
import { MatChipsModule } from '@angular/material/chips';
import { MatDividerModule } from '@angular/material/divider';
import { HttpErrorResponse } from '@angular/common/http';
import { LoadingSpinnerComponent } from '../../shared/components/loading-spinner.component';
import { EmptyStateComponent } from '../../shared/components/empty-state.component';
import { RelativeTimePipe } from '../../shared/pipes/relative-time.pipe';
import { PlatformAdminService } from '../../core/api/platform-admin.service';
import { UserLicense, UpdateLicenseDto, SetPlatformPauseDto, UpdateIpPolicyDto } from '../../core/models/platform-admin.model';
import { getApiErrorMessage } from '../../core/utils/type-guards';

@Component({
  selector: 'app-license-management',
  standalone: true,
  imports: [
    FormsModule,
    MatCardModule,
    MatButtonModule,
    MatIconModule,
    MatFormFieldModule,
    MatInputModule,
    MatSelectModule,
    MatSlideToggleModule,
    MatSnackBarModule,
    MatChipsModule,
    MatDividerModule,
    LoadingSpinnerComponent,
    EmptyStateComponent,
    RelativeTimePipe,
  ],
  template: `
    <div class="page-container">
      <div class="page-header">
        <h1>License Management</h1>
      </div>

      @if (loading()) {
        <app-loading-spinner message="Loading users..." />
      } @else if (errorMessage()) {
        <div class="error-message">{{ errorMessage() }}</div>
      } @else if (users().length === 0) {
        <app-empty-state
          icon="people"
          title="No users"
          message="No users found in the system." />
      } @else {
        @for (user of users(); track user.id) {
          <mat-card class="user-card">
            <mat-card-header>
              <mat-icon mat-card-avatar>person</mat-icon>
              <mat-card-title>{{ user.name }}</mat-card-title>
              <mat-card-subtitle>{{ user.email }} &middot; Created {{ user.createdAt | relativeTime }}</mat-card-subtitle>
            </mat-card-header>
            <mat-card-content>
              <div class="user-info">
                <mat-chip-set>
                  <mat-chip>{{ user.licenseLevel }}</mat-chip>
                  <mat-chip>{{ user.ipMismatchPolicy }}</mat-chip>
                  @if (user.platformPaused) {
                    <mat-chip class="paused">Paused</mat-chip>
                  }
                </mat-chip-set>
                @if (user.licenseExpiresAt) {
                  <p class="expires">License expires: {{ user.licenseExpiresAt }}</p>
                }
              </div>

              <mat-divider class="section-divider" />

              <div class="admin-actions">
                <h4>Update License</h4>
                <div class="action-row">
                  <mat-form-field appearance="outline">
                    <mat-label>License Level</mat-label>
                    <mat-select [(ngModel)]="licenseUpdates[user.id]" [ngModelOptions]="{ standalone: true }">
                      <mat-option value="Level360">360</mat-option>
                      <mat-option value="Level720">720</mat-option>
                      <mat-option value="Total">Total</mat-option>
                    </mat-select>
                  </mat-form-field>
                  <button mat-flat-button color="primary" (click)="updateLicense(user)">
                    Update
                  </button>
                </div>

                <h4>IP Mismatch Policy</h4>
                <div class="action-row">
                  <mat-form-field appearance="outline">
                    <mat-label>Policy</mat-label>
                    <mat-select [(ngModel)]="policyUpdates[user.id]" [ngModelOptions]="{ standalone: true }">
                      <mat-option value="Reject">Reject</mat-option>
                      <mat-option value="Ignore">Ignore</mat-option>
                      <mat-option value="Allow">Allow</mat-option>
                    </mat-select>
                  </mat-form-field>
                  <button mat-flat-button color="primary" (click)="updateIpPolicy(user)">
                    Update
                  </button>
                </div>

                <div class="action-row">
                  <mat-slide-toggle
                    [checked]="user.platformPaused"
                    (change)="togglePause(user, $event.checked)">
                    Platform Paused
                  </mat-slide-toggle>
                </div>
              </div>
            </mat-card-content>
          </mat-card>
        }
      }
    </div>
  `,
  styles: `
    .user-card {
      margin-bottom: 24px;
    }

    .user-info {
      margin-top: 12px;
    }

    .expires {
      font-size: 13px;
      opacity: 0.7;
      margin-top: 8px;
    }

    .section-divider {
      margin: 16px 0;
    }

    .admin-actions h4 {
      font-size: 14px;
      font-weight: 500;
      margin: 16px 0 8px;
    }

    .action-row {
      display: flex;
      align-items: center;
      gap: 16px;
      margin-bottom: 8px;
    }

    .paused {
      --mdc-chip-label-text-color: #f44336;
    }
  `,
})
export class LicenseManagementComponent implements OnInit {
  private readonly adminService = inject(PlatformAdminService);
  private readonly snackBar = inject(MatSnackBar);

  readonly users = signal<UserLicense[]>([]);
  readonly loading = signal(false);
  readonly errorMessage = signal('');

  licenseUpdates: Record<string, string> = {};
  policyUpdates: Record<string, string> = {};

  ngOnInit(): void {
    this.loadUsers();
  }

  updateLicense(user: UserLicense): void {
    const level = this.licenseUpdates[user.id];
    if (!level) {
      return;
    }

    const dto: UpdateLicenseDto = { licenseLevel: level };
    this.adminService.updateLicense(user.id, dto).subscribe({
      next: () => {
        this.snackBar.open('License updated', 'Close', { duration: 3000 });
        this.loadUsers();
      },
      error: (err: unknown) => {
        if (err instanceof HttpErrorResponse) {
          this.snackBar.open(
            getApiErrorMessage(err.error, 'Failed to update license'),
            'Close',
            { duration: 5000 },
          );
        }
      },
    });
  }

  updateIpPolicy(user: UserLicense): void {
    const policy = this.policyUpdates[user.id];
    if (!policy) {
      return;
    }

    const dto: UpdateIpPolicyDto = { ipMismatchPolicy: policy };
    this.adminService.updateIpPolicy(user.id, dto).subscribe({
      next: () => {
        this.snackBar.open('IP policy updated', 'Close', { duration: 3000 });
        this.loadUsers();
      },
      error: (err: unknown) => {
        if (err instanceof HttpErrorResponse) {
          this.snackBar.open(
            getApiErrorMessage(err.error, 'Failed to update policy'),
            'Close',
            { duration: 5000 },
          );
        }
      },
    });
  }

  togglePause(user: UserLicense, paused: boolean): void {
    const dto: SetPlatformPauseDto = { paused };
    this.adminService.setPlatformPause(user.id, dto).subscribe({
      next: () => {
        this.snackBar.open(
          paused ? 'User paused' : 'User unpaused',
          'Close',
          { duration: 3000 },
        );
        this.loadUsers();
      },
      error: () => {
        this.snackBar.open('Failed to toggle pause', 'Close', {
          duration: 5000,
        });
      },
    });
  }

  private loadUsers(): void {
    this.loading.set(true);
    this.errorMessage.set('');

    this.adminService.getUsers().subscribe({
      next: (users) => {
        this.users.set(users);
        for (const u of users) {
          this.licenseUpdates[u.id] = u.licenseLevel;
          this.policyUpdates[u.id] = u.ipMismatchPolicy;
        }
        this.loading.set(false);
      },
      error: (err: unknown) => {
        this.loading.set(false);
        if (err instanceof HttpErrorResponse) {
          this.errorMessage.set(
            `Failed to load users: ${err.statusText}`,
          );
        } else {
          this.errorMessage.set('Failed to load users.');
        }
      },
    });
  }
}
