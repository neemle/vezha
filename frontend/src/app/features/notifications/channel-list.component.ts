import { Component, inject, signal, OnInit } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { MatCardModule } from '@angular/material/card';
import { MatButtonModule } from '@angular/material/button';
import { MatIconModule } from '@angular/material/icon';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatInputModule } from '@angular/material/input';
import { MatSelectModule } from '@angular/material/select';
import { MatChipsModule } from '@angular/material/chips';
import { MatSnackBar, MatSnackBarModule } from '@angular/material/snack-bar';
import { MatDialog } from '@angular/material/dialog';
import { MatDividerModule } from '@angular/material/divider';
import { HttpErrorResponse } from '@angular/common/http';
import { LoadingSpinnerComponent } from '../../shared/components/loading-spinner.component';
import { EmptyStateComponent } from '../../shared/components/empty-state.component';
import {
  ConfirmDialogComponent,
  ConfirmDialogData,
} from '../../shared/components/confirm-dialog.component';
import { NotificationService } from '../../core/api/notification.service';
import {
  NotificationChannel,
  CreateChannelDto,
  TelegramLinkResponse,
} from '../../core/models/notification.model';
import { getApiErrorMessage } from '../../core/utils/type-guards';

@Component({
  selector: 'app-channel-list',
  standalone: true,
  imports: [
    FormsModule,
    MatCardModule,
    MatButtonModule,
    MatIconModule,
    MatFormFieldModule,
    MatInputModule,
    MatSelectModule,
    MatChipsModule,
    MatSnackBarModule,
    MatDividerModule,
    LoadingSpinnerComponent,
    EmptyStateComponent,
  ],
  template: `
    <div class="page-container">
      <div class="page-header">
        <h1>Notification Channels</h1>
        <div class="header-actions">
          <button mat-flat-button color="primary" (click)="showCreateForm.set(!showCreateForm())">
            <mat-icon>add</mat-icon>
            Add Channel
          </button>
          <button mat-stroked-button (click)="generateTelegramLink()">
            <mat-icon>telegram</mat-icon>
            Link Telegram
          </button>
        </div>
      </div>

      @if (telegramLink()) {
        <mat-card class="telegram-card">
          <mat-card-header>
            <mat-card-title>Telegram Link Token</mat-card-title>
          </mat-card-header>
          <mat-card-content>
            <p>Send this command to the Vezha bot:</p>
            <div class="telegram-command">/link {{ telegramLink()!.token }}</div>
            <p class="token-expiry">Expires: {{ telegramLink()!.expiresAt }}</p>
          </mat-card-content>
          <mat-card-actions>
            <button mat-button (click)="telegramLink.set(null)">Dismiss</button>
          </mat-card-actions>
        </mat-card>
      }

      @if (showCreateForm()) {
        <mat-card class="create-form-card">
          <mat-card-header>
            <mat-card-title>Add Notification Channel</mat-card-title>
          </mat-card-header>
          <mat-card-content>
            <form (ngSubmit)="onCreate()">
              <mat-form-field appearance="outline" class="full-width">
                <mat-label>Channel Type</mat-label>
                <mat-select [(ngModel)]="newChannelType" name="type" required>
                  <mat-option value="Email">Email</mat-option>
                  <mat-option value="Telegram">Telegram</mat-option>
                </mat-select>
              </mat-form-field>
              <mat-form-field appearance="outline" class="full-width">
                <mat-label>Configuration (JSON)</mat-label>
                <textarea matInput [(ngModel)]="newChannelConfig" name="config" rows="3"
                          placeholder='e.g. {"email": "user@example.com"}'></textarea>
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
        <app-loading-spinner message="Loading channels..." />
      } @else if (errorMessage()) {
        <div class="error-message">{{ errorMessage() }}</div>
      } @else if (channels().length === 0) {
        <app-empty-state
          icon="notifications_off"
          title="No notification channels"
          message="Add email or Telegram channels to receive alert notifications." />
      } @else {
        <div class="card-grid">
          @for (channel of channels(); track channel.id) {
            <mat-card class="channel-card">
              <mat-card-header>
                <mat-icon mat-card-avatar>{{ channel.type === 'Email' ? 'email' : 'telegram' }}</mat-icon>
                <mat-card-title>{{ channel.type }}</mat-card-title>
              </mat-card-header>
              <mat-card-content>
                @if (channel.configJson) {
                  <p class="config-text">{{ channel.configJson }}</p>
                }
                <mat-chip-set>
                  @if (channel.verified) {
                    <mat-chip class="verified">Verified</mat-chip>
                  } @else {
                    <mat-chip class="unverified">Unverified</mat-chip>
                  }
                </mat-chip-set>
              </mat-card-content>
              <mat-card-actions>
                <button mat-button color="warn" (click)="onDelete(channel)">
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
    .header-actions {
      display: flex;
      gap: 8px;
    }

    .telegram-card {
      margin-bottom: 24px;
      border: 1px solid #29b6f6;
    }

    .telegram-command {
      font-family: 'Roboto Mono', monospace;
      font-size: 18px;
      background-color: rgba(41, 182, 246, 0.1);
      padding: 12px 16px;
      border-radius: 4px;
      margin: 8px 0;
    }

    .token-expiry {
      font-size: 13px;
      opacity: 0.6;
    }

    .create-form-card {
      margin-bottom: 24px;
      padding: 16px;
    }

    .full-width {
      width: 100%;
    }

    .form-actions {
      display: flex;
      gap: 8px;
      justify-content: flex-end;
    }

    .config-text {
      font-family: 'Roboto Mono', monospace;
      font-size: 13px;
      opacity: 0.7;
      word-break: break-all;
    }

    .verified {
      --mdc-chip-label-text-color: #4caf50;
    }

    .unverified {
      --mdc-chip-label-text-color: #ff9800;
    }
  `,
})
export class ChannelListComponent implements OnInit {
  private readonly notificationService = inject(NotificationService);
  private readonly snackBar = inject(MatSnackBar);
  private readonly dialog = inject(MatDialog);

  readonly channels = signal<NotificationChannel[]>([]);
  readonly loading = signal(false);
  readonly creating = signal(false);
  readonly errorMessage = signal('');
  readonly showCreateForm = signal(false);
  readonly telegramLink = signal<TelegramLinkResponse | null>(null);

  newChannelType = '';
  newChannelConfig = '';

  ngOnInit(): void {
    this.loadChannels();
  }

  onCreate(): void {
    if (!this.newChannelType) {
      return;
    }

    this.creating.set(true);

    const dto: CreateChannelDto = {
      type: this.newChannelType,
      configJson: this.newChannelConfig || undefined,
    };

    this.notificationService.createChannel(dto).subscribe({
      next: () => {
        this.creating.set(false);
        this.showCreateForm.set(false);
        this.newChannelType = '';
        this.newChannelConfig = '';
        this.snackBar.open('Channel created', 'Close', { duration: 3000 });
        this.loadChannels();
      },
      error: (err: unknown) => {
        this.creating.set(false);
        if (err instanceof HttpErrorResponse) {
          this.snackBar.open(
            getApiErrorMessage(err.error, 'Failed to create channel'),
            'Close',
            { duration: 5000 },
          );
        }
      },
    });
  }

  onDelete(channel: NotificationChannel): void {
    const data: ConfirmDialogData = {
      title: 'Delete Channel',
      message: `Are you sure you want to delete this ${channel.type} channel?`,
      confirmLabel: 'Delete',
      cancelLabel: 'Cancel',
    };

    this.dialog
      .open(ConfirmDialogComponent, { data, width: '400px' })
      .afterClosed()
      .subscribe((confirmed: boolean | undefined) => {
        if (confirmed) {
          this.notificationService.deleteChannel(channel.id).subscribe({
            next: () => {
              this.snackBar.open('Channel deleted', 'Close', {
                duration: 3000,
              });
              this.loadChannels();
            },
            error: () => {
              this.snackBar.open('Failed to delete channel', 'Close', {
                duration: 5000,
              });
            },
          });
        }
      });
  }

  generateTelegramLink(): void {
    this.notificationService.generateTelegramLink().subscribe({
      next: (response) => {
        this.telegramLink.set(response);
      },
      error: (err: unknown) => {
        if (err instanceof HttpErrorResponse) {
          this.snackBar.open('Failed to generate link', 'Close', {
            duration: 5000,
          });
        }
      },
    });
  }

  private loadChannels(): void {
    this.loading.set(true);
    this.errorMessage.set('');

    this.notificationService.getChannels().subscribe({
      next: (channels) => {
        this.channels.set(channels);
        this.loading.set(false);
      },
      error: (err: unknown) => {
        this.loading.set(false);
        if (err instanceof HttpErrorResponse) {
          this.errorMessage.set(
            `Failed to load channels: ${err.statusText}`,
          );
        } else {
          this.errorMessage.set('Failed to load channels.');
        }
      },
    });
  }
}
