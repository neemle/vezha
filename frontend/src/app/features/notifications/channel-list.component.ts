import { Component, inject, signal, OnInit, OnDestroy } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { NzCardModule } from 'ng-zorro-antd/card';
import { NzButtonModule } from 'ng-zorro-antd/button';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzInputModule } from 'ng-zorro-antd/input';
import { NzFormModule } from 'ng-zorro-antd/form';
import { NzSelectModule } from 'ng-zorro-antd/select';
import { NzTagModule } from 'ng-zorro-antd/tag';
import { NzDividerModule } from 'ng-zorro-antd/divider';
import { NzModalService } from 'ng-zorro-antd/modal';
import { NzMessageService } from 'ng-zorro-antd/message';
import { HttpErrorResponse } from '@angular/common/http';
import { LoadingSpinnerComponent } from '../../shared/components';
import { EmptyStateComponent } from '../../shared/components';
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
    NzCardModule,
    NzButtonModule,
    NzIconModule,
    NzInputModule,
    NzFormModule,
    NzSelectModule,
    NzTagModule,
    NzDividerModule,
    LoadingSpinnerComponent,
    EmptyStateComponent,
  ],
  templateUrl: './channel-list.component.html',
  styleUrl: './channel-list.component.scss',
})
export class ChannelListComponent implements OnInit, OnDestroy {
  private readonly notificationService = inject(NotificationService);
  private readonly message = inject(NzMessageService);
  private readonly modal = inject(NzModalService);

  readonly channels = signal<NotificationChannel[]>([]);
  readonly loading = signal(false);
  readonly creating = signal(false);
  readonly errorMessage = signal('');
  readonly showCreateForm = signal(false);
  readonly telegramLink = signal<TelegramLinkResponse | null>(null);

  private linkPollTimer: ReturnType<typeof setInterval> | null = null;

  newChannelType = '';
  newChannelConfig = '';

  ngOnInit(): void {
    this.loadChannels();
  }

  ngOnDestroy(): void {
    this.stopLinkPolling();
  }

  private startLinkPolling(): void {
    this.stopLinkPolling();
    const initialCount = this.channels()
      .filter(c => c.type === 'Telegram' && c.verified).length;
    this.linkPollTimer = setInterval(() => {
      this.notificationService.getChannels().subscribe({
        next: (channels) => {
          this.channels.set(channels);
          const newCount = channels
            .filter(c => c.type === 'Telegram' && c.verified).length;
          if (newCount > initialCount) {
            this.telegramLink.set(null);
            this.stopLinkPolling();
            this.message.success('Telegram linked successfully');
          }
        },
      });
    }, 3000);
  }

  private stopLinkPolling(): void {
    if (this.linkPollTimer !== null) {
      clearInterval(this.linkPollTimer);
      this.linkPollTimer = null;
    }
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
        this.message.success('Channel created');
        this.loadChannels();
      },
      error: (err: unknown) => {
        this.creating.set(false);
        if (err instanceof HttpErrorResponse) {
          this.message.error(getApiErrorMessage(err.error, 'Failed to create channel'));
        }
      },
    });
  }

  editAlias(channel: NotificationChannel): void {
    const current = channel.displayName || '';
    this.modal.confirm({
      nzTitle: 'Set Display Alias',
      nzContent: `<input id="alias-input" value="${current}"
        placeholder="Enter alias" style="width:100%;padding:8px;margin-top:8px" />`,
      nzOkText: 'Save',
      nzOnOk: () => {
        const input = document.getElementById('alias-input') as HTMLInputElement;
        const name = input?.value?.trim();
        if (!name) return;
        this.notificationService.updateDisplayName(channel.id, name).subscribe({
          next: () => {
            this.message.success('Alias updated');
            this.loadChannels();
          },
          error: () => {
            this.message.error('Failed to update alias');
          },
        });
      },
    });
  }

  onDelete(channel: NotificationChannel): void {
    this.modal.confirm({
      nzTitle: 'Delete Channel',
      nzContent: `Are you sure you want to delete this ${channel.type} channel?`,
      nzOkText: 'Delete',
      nzOkDanger: true,
      nzOnOk: () => {
        this.notificationService.deleteChannel(channel.id).subscribe({
          next: () => {
            this.message.success('Channel deleted');
            this.loadChannels();
          },
          error: () => {
            this.message.error('Failed to delete channel');
          },
        });
      },
    });
  }

  generateTelegramLink(): void {
    this.notificationService.generateTelegramLink().subscribe({
      next: (response) => {
        this.telegramLink.set(response);
        this.startLinkPolling();
      },
      error: () => {
        this.message.error('Failed to generate link');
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
