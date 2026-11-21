import { Component, inject, signal, OnInit, OnDestroy, ViewChild, TemplateRef } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { NzCardModule } from 'ng-zorro-antd/card';
import { NzButtonModule } from 'ng-zorro-antd/button';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzInputModule } from 'ng-zorro-antd/input';
import { NzFormModule } from 'ng-zorro-antd/form';
import { NzSelectModule } from 'ng-zorro-antd/select';
import { NzTagModule } from 'ng-zorro-antd/tag';
import { NzDividerModule } from 'ng-zorro-antd/divider';
import { NzModalModule, NzModalService } from 'ng-zorro-antd/modal';
import { NzMessageService } from 'ng-zorro-antd/message';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import { HttpErrorResponse } from '@angular/common/http';
import { LoadingSpinnerComponent } from '../../shared/components';
import { EmptyStateComponent } from '../../shared/components';
import { LocalDatetimePipe } from '../../shared/pipes';
import { NotificationService } from '../../core/api/notification.service';
import {
  NotificationChannel,
  CreateChannelDto,
  TelegramLinkResponse,
} from '../../core/models/notification.model';
import {
  getApiErrorCode,
  getApiErrorMessage,
  parseRetryAfterSeconds,
} from '../../core/utils/type-guards';
import { VERIFICATION_LIMITS, VERIFICATION_LOCK_MS, VerificationLimit } from './verification-limits';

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
    NzModalModule,
    TranslateModule,
    LoadingSpinnerComponent,
    EmptyStateComponent,
    LocalDatetimePipe,
  ],
  templateUrl: './channel-list.component.html',
  styleUrl: './channel-list.component.scss',
})
export class ChannelListComponent implements OnInit, OnDestroy {
  private readonly notificationService = inject(NotificationService);
  private readonly message = inject(NzMessageService);
  private readonly modal = inject(NzModalService);
  private readonly translate = inject(TranslateService);
  private readonly datetime = new LocalDatetimePipe();

  @ViewChild('aliasModalContent') aliasModalContent!: TemplateRef<void>;

  readonly channels = signal<NotificationChannel[]>([]);
  readonly loading = signal(false);
  readonly creating = signal(false);
  readonly errorMessage = signal('');
  readonly showCreateForm = signal(false);
  readonly telegramLink = signal<TelegramLinkResponse | null>(null);
  /**
   * Channels whose verification the backend locked (429 0x0006001B): no code box, no send.
   * Channel id to the time (ms) this page stops treating the lock as running; a reload forgets
   * it (the next 0x0006001B teaches it again).
   */
  readonly lockedChannelIds = signal<ReadonlyMap<string, number>>(new Map());

  private linkPollTimer: ReturnType<typeof setInterval> | null = null;

  newChannelType = '';
  newChannelConfig = '';
  newChannelEmail = '';
  newChannelAlias = '';
  editAliasValue = '';
  verifyingChannelId = '';
  otpCode = '';
  sendingOtp = signal(false);
  verifyingOtp = signal(false);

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
    };

    if (this.newChannelType === 'Email') {
      if (!this.newChannelEmail) {
        this.creating.set(false);
        this.message.error('Email address is required');
        return;
      }
      dto.email = this.newChannelEmail;
      dto.displayName = this.newChannelAlias || undefined;
    } else {
      dto.configJson = this.newChannelConfig || undefined;
    }

    this.notificationService.createChannel(dto).subscribe({
      next: () => {
        this.creating.set(false);
        this.showCreateForm.set(false);
        this.resetForm();
        this.message.success('Channel created');
        this.loadChannels();
      },
      error: (err: unknown) => {
        this.creating.set(false);
        if (err instanceof HttpErrorResponse) {
          this.message.error(
            this.verificationLimitText(err) ??
              getApiErrorMessage(err.error, 'Failed to create channel'),
          );
        }
      },
    });
  }

  sendOtp(channel: NotificationChannel): void {
    this.sendingOtp.set(true);
    this.notificationService.sendVerifyOtp(channel.id).subscribe({
      next: () => {
        this.sendingOtp.set(false);
        this.verifyingChannelId = channel.id;
        this.otpCode = '';
        this.message.success('Verification code sent');
      },
      error: (err: unknown) => {
        this.sendingOtp.set(false);
        if (err instanceof HttpErrorResponse) {
          const limit = this.verificationLimit(err);
          if (limit?.locksChannel) {
            this.lockChannel(channel.id);
          }
          this.message.error(
            this.verificationLimitText(err, limit) ??
              getApiErrorMessage(err.error, 'Failed to send code'),
          );
        }
      },
    });
  }

  verifyOtp(channelId: string): void {
    if (!this.otpCode.trim()) {
      return;
    }
    this.verifyingOtp.set(true);
    this.notificationService
      .verifyChannelOtp(channelId, this.otpCode.trim())
      .subscribe({
        next: () => {
          this.verifyingOtp.set(false);
          this.verifyingChannelId = '';
          this.otpCode = '';
          this.message.success('Channel verified');
          this.loadChannels();
        },
        error: (err: unknown) => {
          this.verifyingOtp.set(false);
          if (err instanceof HttpErrorResponse) {
            const limit = this.verificationLimit(err);
            if (limit?.locksChannel) {
              // Locked: no code, right or wrong, is accepted now. Close the code box instead
              // of leaving it open for an answer that cannot change.
              this.lockChannel(channelId);
            }
            this.message.error(
              this.verificationLimitText(err, limit) ??
                getApiErrorMessage(err.error, 'Verification failed'),
            );
          }
        },
      });
  }

  isLocked(channelId: string): boolean {
    const until = this.lockedChannelIds().get(channelId);
    return until !== undefined && Date.now() < until;
  }

  private lockChannel(channelId: string): void {
    this.lockedChannelIds.update((ids) =>
      new Map(ids).set(channelId, Date.now() + VERIFICATION_LOCK_MS),
    );
    // Only this channel's box is closed and its code dropped: a code typed for another
    // channel stays.
    if (this.verifyingChannelId === channelId) {
      this.verifyingChannelId = '';
      this.otpCode = '';
    }
  }

  /** The mapped limit for a 429 carrying one of the four verification codes, else null. */
  private verificationLimit(err: HttpErrorResponse): VerificationLimit | null {
    if (err.status !== 429) {
      return null;
    }
    const code = getApiErrorCode(err.error);
    if (code === null || !Object.hasOwn(VERIFICATION_LIMITS, code)) {
      return null;
    }
    return VERIFICATION_LIMITS[code];
  }

  /**
   * Translated message for a verification limit, or null when the error is not one (the
   * caller then keeps its generic path). A retry time is appended only when the response
   * carries a `Retry-After` header: the backend sends none today, so none is invented.
   */
  private verificationLimitText(
    err: HttpErrorResponse,
    limit: VerificationLimit | null = this.verificationLimit(err),
  ): string | null {
    if (limit === null) {
      return null;
    }
    let text: string = this.translate.instant(limit.messageKey);
    const seconds = parseRetryAfterSeconds(err.headers?.get('Retry-After'));
    if (seconds !== null) {
      const time = this.datetime.transform(new Date(Date.now() + seconds * 1000), 'human');
      text += ' ' + this.translate.instant('notifications.limit.retryAfter', { time });
    }
    return text;
  }

  private resetForm(): void {
    this.newChannelType = '';
    this.newChannelConfig = '';
    this.newChannelEmail = '';
    this.newChannelAlias = '';
  }

  editAlias(channel: NotificationChannel): void {
    this.editAliasValue = channel.displayName || '';
    this.modal.confirm({
      nzTitle: 'Set Display Alias',
      nzContent: this.aliasModalContent,
      nzOkText: 'Save',
      nzOnOk: () => {
        const name = this.editAliasValue.trim();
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
