import {
  Component,
  DestroyRef,
  OnDestroy,
  OnInit,
  computed,
  effect,
  inject,
  input,
  signal,
  untracked,
} from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { RouterLink } from '@angular/router';
import { Subject, catchError, from, map, mergeMap, of, switchMap, takeUntil } from 'rxjs';
import { NzButtonModule } from 'ng-zorro-antd/button';
import { NzCardModule } from 'ng-zorro-antd/card';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzMessageService } from 'ng-zorro-antd/message';
import { NzModalModule, NzModalService } from 'ng-zorro-antd/modal';
import { NzTagModule } from 'ng-zorro-antd/tag';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import { AuthService } from '../../core/auth/auth.service';
import { ClusterChannelService } from '../../core/api/cluster-channel.service';
import { ClusterService } from '../../core/api/cluster.service';
import { ChannelKindSpec, channelKind } from '../../core/models/channel-kind-catalog';
import {
  CHANNEL_MAX_PER_CLUSTER,
  ChannelDelivery,
  ChannelTestResult,
  ClusterChannel,
} from '../../core/models/notification-channel.model';
import { mayModifyChannel, mayUseChannels } from '../../core/utils/channel-roles';
import { ChannelErrorInfo, classifyChannelError } from '../../core/utils/channel-errors';
import { labelDialog } from '../../core/utils/dialog-a11y';
import { escapeHtml } from '../../core/utils/escape-html';
import { MyRole, isGrantHolderAnswer } from '../../core/utils/server-roles';
import { EmptyStateComponent, LoadingSpinnerComponent } from '../../shared/components';
import { LocalDatetimePipe } from '../../shared/pipes';
import { ChannelDeliveryLogComponent } from './channel-delivery-log.component';
import { ChannelFormComponent, ChannelFormData } from './channel-form.component';
import {
  outcomeColor,
  outcomeKey,
  outcomeRetryable,
  plainServerText,
  statusClassText,
} from './channel-outcome';

/** What the last delivery column shows for a channel. */
export type LastDelivery =
  | { state: 'loading' }
  | { state: 'none' }
  | { state: 'unknown' }
  | { state: 'row'; row: ChannelDelivery };

/** The most recent test send of this page, shown in a status panel under the list. */
export interface TestOutcome {
  channelId: string;
  name: string;
  result: ChannelTestResult | null;
  error: ChannelErrorInfo | null;
}

/** Parallel reads of "the last delivery" (one request per channel; at most 50 channels). */
const LAST_DELIVERY_PARALLEL = 4;

/** The longest a Retry-After may disable a Test button (one hour). */
const MAX_TEST_BLOCK_SECONDS = 3600;

/**
 * VEZHA-208 S7c: the notification channels of a cluster (route `clusters/:clusterId/notification-channels`).
 * Not the legacy per-user email / Telegram page (`/notifications`, unchanged).
 *
 * - Role-aware, the server being the authority: Owner / Admin / Manager (and a platform admin or a
 *   legacy grant holder, who rank as Owner) list and create; update, delete and test send need
 *   Owner / Admin or, for a Manager, a channel it created. A Viewer is told the page is not for
 *   their role and no channel request is sent.
 * - A channel with a secret field cannot be stored when the server has no key: that answer
 *   (503 `0x00110017`) becomes an administrator notice.
 * - The list never holds a secret: the API redacts them, and the page shows no placeholder text.
 * - A test send of PagerDuty or Opsgenie raises a REAL incident there: the user confirms first.
 * - The delivery log is per channel (the server has no cluster-wide log): the last delivery column
 *   reads one row per channel, a few at a time.
 */
@Component({
  selector: 'app-notification-channels',
  standalone: true,
  imports: [
    RouterLink,
    NzButtonModule,
    NzCardModule,
    NzIconModule,
    NzModalModule,
    NzTagModule,
    TranslateModule,
    LoadingSpinnerComponent,
    EmptyStateComponent,
    LocalDatetimePipe,
    ChannelDeliveryLogComponent,
  ],
  templateUrl: './notification-channels.component.html',
  styleUrl: './notification-channels.component.scss',
})
export class NotificationChannelsComponent implements OnInit, OnDestroy {
  private readonly api = inject(ClusterChannelService);
  private readonly clusters = inject(ClusterService);
  private readonly auth = inject(AuthService);
  private readonly modal = inject(NzModalService);
  private readonly message = inject(NzMessageService);
  private readonly translate = inject(TranslateService);
  private readonly destroyRef = inject(DestroyRef);

  readonly clusterId = input.required<string>();

  readonly maxChannels = CHANNEL_MAX_PER_CLUSTER;

  // ---- who the caller is ----
  readonly me = signal<MyRole | null>(null);
  readonly grantHolder = signal(false);
  readonly roleState = signal<'loading' | 'ready' | 'failed'>('loading');
  readonly canUse = computed(() => this.roleState() === 'ready' && mayUseChannels(this.me(), this.grantHolder()));
  /** A Viewer (or an outsider): the page is read-only text. */
  readonly roleRefused = computed(() => this.roleState() === 'ready' && !this.canUse());

  // ---- the list ----
  readonly channels = signal<readonly ClusterChannel[]>([]);
  readonly loading = signal(false);
  readonly loaded = signal(false);
  readonly error = signal<ChannelErrorInfo | null>(null);
  /** The server answered 503 `0x00110017`: it holds no secret key. */
  readonly cipherMissing = signal(false);
  readonly members = signal<ReadonlyMap<string, string>>(new Map());
  readonly lastDelivery = signal<ReadonlyMap<string, LastDelivery>>(new Map());
  readonly atLimit = computed(() => this.channels().length >= CHANNEL_MAX_PER_CLUSTER);

  // ---- test send ----
  readonly testing = signal<ReadonlySet<string>>(new Set());
  /** Channels whose test send the server refused with 429 until the time (ms) shown. */
  readonly testBlocked = signal<ReadonlyMap<string, number>>(new Map());
  readonly testOutcome = signal<TestOutcome | null>(null);
  private readonly unblockTimers = new Map<string, ReturnType<typeof setTimeout>>();

  // ---- the delivery log ----
  readonly logChannelId = signal('');

  /** Polite announcements for screen readers. */
  readonly statusText = signal('');

  private readonly lastRequests = new Subject<readonly ClusterChannel[]>();

  /**
   * Fires when the route hands this component ANOTHER cluster (a param-only navigation reuses the
   * instance): every request of the old cluster is cancelled, so an answer for cluster A is never
   * drawn under cluster B (S7c QA F-3). The cluster of a request is always the one read from the
   * route input at the time, never state kept from before.
   */
  private readonly clusterChanged = new Subject<void>();
  private activeCluster: string | null = null;

  constructor() {
    effect(() => {
      const id = this.clusterId();
      untracked(() => {
        if (this.activeCluster !== null && this.activeCluster !== id) this.restartForCluster();
        this.activeCluster = id;
      });
    });

    this.lastRequests
      .pipe(
        switchMap((channels) =>
          from(channels).pipe(
            mergeMap(
              (channel) =>
                this.api.deliveries(this.clusterId(), channel.id, { limit: 1 }).pipe(
                  map((rows): [string, LastDelivery] => [
                    channel.id,
                    rows.length > 0 ? { state: 'row', row: rows[0] } : { state: 'none' },
                  ]),
                  catchError(() => of<[string, LastDelivery]>([channel.id, { state: 'unknown' }])),
                ),
              LAST_DELIVERY_PARALLEL,
            ),
          ),
        ),
        takeUntilDestroyed(this.destroyRef),
      )
      .subscribe(([id, last]) => this.lastDelivery.update((m) => new Map(m).set(id, last)));
  }

  ngOnInit(): void {
    this.loadRole();
  }

  ngOnDestroy(): void {
    for (const timer of this.unblockTimers.values()) clearTimeout(timer);
    this.unblockTimers.clear();
  }

  /** Another cluster arrived through the route: forget the old one entirely and start over. */
  private restartForCluster(): void {
    this.clusterChanged.next();
    this.lastRequests.next([]); // cancels the "last delivery" reads still running
    this.modal.closeAll(); // a form open for the old cluster must not save into it from under the new page
    for (const timer of this.unblockTimers.values()) clearTimeout(timer);
    this.unblockTimers.clear();
    this.me.set(null);
    this.grantHolder.set(false);
    this.channels.set([]);
    this.loading.set(false);
    this.loaded.set(false);
    this.error.set(null);
    this.cipherMissing.set(false);
    this.members.set(new Map());
    this.lastDelivery.set(new Map());
    this.testing.set(new Set());
    this.testBlocked.set(new Map());
    this.testOutcome.set(null);
    this.logChannelId.set('');
    this.statusText.set('');
    this.loadRole();
  }

  // ---- role ----

  loadRole(): void {
    this.roleState.set('loading');
    this.clusters
      .getMyRole(this.clusterId())
      .pipe(takeUntil(this.clusterChanged), takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (me) => {
          this.me.set(me);
          this.grantHolder.set(false);
          this.roleState.set('ready');
          this.afterRole();
        },
        error: (err: unknown) => {
          this.me.set(null);
          // 403 on my-role: only a legacy access-grant holder (ranked as Owner) gets it
          if (isGrantHolderAnswer(err)) {
            this.grantHolder.set(true);
            this.roleState.set('ready');
            this.afterRole();
          } else {
            this.roleState.set('failed');
          }
        },
      });
  }

  private afterRole(): void {
    if (!this.canUse()) return;
    this.loadChannels();
    this.loadMembers();
  }

  private loadMembers(): void {
    // A convenience (names for "created by"): without it the column shows "you" or a short id.
    this.clusters
      .getMembers(this.clusterId())
      .pipe(takeUntil(this.clusterChanged), takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (list) =>
          this.members.set(new Map(list.map((m) => [m.userId, m.name || m.email || m.userId]))),
        error: () => undefined,
      });
  }

  // ---- list ----

  loadChannels(): void {
    this.loading.set(true);
    this.error.set(null);
    this.api
      .list(this.clusterId())
      .pipe(takeUntil(this.clusterChanged), takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (channels) => {
          this.channels.set(channels);
          this.loading.set(false);
          this.loaded.set(true);
          this.lastDelivery.set(new Map(channels.map((c) => [c.id, { state: 'loading' } as LastDelivery])));
          this.lastRequests.next(channels);
        },
        error: (err: unknown) => {
          this.loading.set(false);
          this.loaded.set(true);
          this.channels.set([]);
          this.setError(err);
        },
      });
  }

  /** Reads the failure of a request and keeps the notices the whole page needs. */
  private setError(err: unknown): ChannelErrorInfo {
    const info = this.noteFailure(err);
    this.error.set(info);
    return info;
  }

  /**
   * Reads the failure of an ACTION (a delete, a test send): it keeps only the notice the whole page needs (no key
   * on the server) and leaves the page-level error banner, which belongs to the LIST and offers a reload, alone.
   * The action says its own result (a toast for a delete, the result panel for a test). S7c QA F-4: a 429 on a test
   * used to raise the list's red banner with a "Try again" that reloads the list, and left it up after the wait.
   */
  private noteFailure(err: unknown): ChannelErrorInfo {
    const info = classifyChannelError(err);
    if (info.kind === 'cipherNotConfigured') this.cipherMissing.set(true);
    return info;
  }

  // ---- what a row may do ----

  kindOf(channel: ClusterChannel): ChannelKindSpec | null {
    return channelKind(channel.kind);
  }

  kindLabel(channel: ClusterChannel): string {
    return this.kindOf(channel)?.label ?? channel.kind;
  }

  kindIcon(channel: ClusterChannel): string {
    return this.kindOf(channel)?.icon ?? 'notification';
  }

  channelName(channel: ClusterChannel): string {
    return channel.displayName ?? this.kindLabel(channel);
  }

  canModify(channel: ClusterChannel): boolean {
    return mayModifyChannel(this.me(), this.grantHolder(), channel.createdBy, this.auth.currentUser()?.id ?? null);
  }

  /** Edit needs a kind this version of the page knows (the form is generated from it). */
  canEdit(channel: ClusterChannel): boolean {
    return this.canModify(channel) && this.kindOf(channel) !== null;
  }

  creatorLabel(channel: ClusterChannel): string {
    if (channel.createdBy === null) return this.translate.instant('channels.list.creatorGone');
    if (channel.createdBy === this.auth.currentUser()?.id) return this.translate.instant('channels.list.creatorYou');
    return this.members().get(channel.createdBy) ?? channel.createdBy.slice(0, 8);
  }

  last(channel: ClusterChannel): LastDelivery {
    return this.lastDelivery().get(channel.id) ?? { state: 'loading' };
  }

  isTestBlocked(channel: ClusterChannel): boolean {
    return this.testBlocked().has(channel.id);
  }

  isTesting(channel: ClusterChannel): boolean {
    return this.testing().has(channel.id);
  }

  // ---- create / edit ----

  openCreate(): void {
    if (!this.canUse() || this.atLimit()) return;
    this.openForm(null);
  }

  openEdit(channel: ClusterChannel): void {
    if (!this.canEdit(channel)) return;
    this.openForm(channel);
  }

  private openForm(channel: ClusterChannel | null): void {
    const title = this.translate.instant(channel ? 'channels.form.editTitle' : 'channels.form.createTitle');
    const ref = this.modal.create<ChannelFormComponent, ChannelFormData, ClusterChannel | null>({
      nzTitle: title,
      nzContent: ChannelFormComponent,
      nzData: { clusterId: this.clusterId(), channel },
      nzFooter: null,
      nzMaskClosable: false,
      nzWidth: 640,
    });
    labelDialog(ref, title);
    const cluster = this.clusterId();
    ref.afterClose.pipe(takeUntilDestroyed(this.destroyRef)).subscribe((saved) => {
      // a channel saved for another cluster than the one the page shows now is not this list's
      if (saved && cluster === this.clusterId()) this.onSaved(saved, channel === null);
    });
  }

  private onSaved(saved: ClusterChannel, created: boolean): void {
    this.channels.update((list) =>
      created ? [...list, saved] : list.map((c) => (c.id === saved.id ? saved : c)),
    );
    if (created) {
      this.lastDelivery.update((m) => new Map(m).set(saved.id, { state: 'none' }));
    }
    // (literal keys only: the toast guard of xss-sinks-qa.spec.ts accepts nothing computed)
    if (created) {
      this.message.success(this.translate.instant('channels.created'));
      this.statusText.set(this.translate.instant('channels.created'));
    } else {
      this.message.success(this.translate.instant('channels.saved'));
      this.statusText.set(this.translate.instant('channels.saved'));
    }
  }

  // ---- delete ----

  confirmDelete(channel: ClusterChannel): void {
    if (!this.canModify(channel)) return;
    this.modal.confirm({
      nzTitle: this.translate.instant('channels.delete.title'),
      // a string content is rendered as HTML: the name is user text
      // <bdi>: a right-to-left override in the name must not reorder the rest of the question
      nzContent: this.translate.instant('channels.delete.body', {
        name: `<bdi>${escapeHtml(this.channelName(channel))}</bdi>`,
      }),
      nzOkText: this.translate.instant('common.delete'),
      nzOkDanger: true,
      nzCancelText: this.translate.instant('common.cancel'),
      nzOnOk: () => this.doDelete(channel),
    });
  }

  private doDelete(channel: ClusterChannel): void {
    this.api
      .delete(this.clusterId(), channel.id)
      .pipe(takeUntil(this.clusterChanged), takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: () => {
          this.removeLocal(channel.id);
          this.message.success(this.translate.instant('channels.deleted'));
          this.statusText.set(this.translate.instant('channels.deleted'));
        },
        error: (err: unknown) => {
          const info = this.noteFailure(err);
          // gone already: the list was stale
          if (info.kind === 'notFound') this.removeLocal(channel.id);
          // the page's own words (a key of en.json), never the server's text; escaped like every toast text
          this.message.error(escapeHtml(this.translate.instant(info.messageKey)));
        },
      });
  }

  private removeLocal(id: string): void {
    this.channels.update((list) => list.filter((c) => c.id !== id));
    if (this.logChannelId() === id) this.logChannelId.set('');
    if (this.testOutcome()?.channelId === id) this.testOutcome.set(null);
  }

  // ---- test send ----

  /** A test of a kind that raises a real incident asks first. */
  requestTest(channel: ClusterChannel): void {
    if (!this.canModify(channel) || this.isTesting(channel) || this.isTestBlocked(channel)) return;
    const kind = this.kindOf(channel);
    if (kind?.raisesIncident) {
      this.modal.confirm({
        nzTitle: this.translate.instant('channels.test.incidentTitle', { service: kind.label }),
        nzContent: this.translate.instant('channels.test.incidentBody', { service: kind.label }),
        nzOkText: this.translate.instant('channels.test.send'),
        nzCancelText: this.translate.instant('common.cancel'),
        nzOnOk: () => this.runTest(channel),
      });
      return;
    }
    this.runTest(channel);
  }

  runTest(channel: ClusterChannel): void {
    this.testing.update((s) => new Set(s).add(channel.id));
    this.api
      .test(this.clusterId(), channel.id)
      .pipe(takeUntil(this.clusterChanged), takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (result) => {
          this.finishTest(channel.id);
          this.testOutcome.set({ channelId: channel.id, name: this.channelName(channel), result, error: null });
          this.statusText.set(
            this.translate.instant(result.delivered ? 'channels.test.delivered' : 'channels.test.notDelivered'),
          );
          if (result.logged) this.refreshLast(channel.id);
        },
        error: (err: unknown) => {
          this.finishTest(channel.id);
          const info = this.noteFailure(err);
          if (info.kind === 'rateLimited' && info.retryAfterSeconds) this.blockTest(channel.id, info.retryAfterSeconds);
          if (info.kind === 'notFound') this.removeLocal(channel.id);
          this.testOutcome.set({ channelId: channel.id, name: this.channelName(channel), result: null, error: info });
        },
      });
  }

  private finishTest(id: string): void {
    this.testing.update((s) => {
      const next = new Set(s);
      next.delete(id);
      return next;
    });
  }

  /** Disables the Test button of a channel for the time the server asked for (Retry-After). */
  private blockTest(id: string, requested: number): void {
    // A timer longer than 2^31 ms (24.8 days) fires at once in a browser, which would END the block instead of
    // extending it, and a test send is never worth an hour's wait (the server's own limit is 60 s): clamp (S7c QA).
    const seconds = Math.min(requested, MAX_TEST_BLOCK_SECONDS);
    this.testBlocked.update((m) => new Map(m).set(id, Date.now() + seconds * 1000));
    const old = this.unblockTimers.get(id);
    if (old) clearTimeout(old);
    this.unblockTimers.set(
      id,
      setTimeout(() => {
        this.unblockTimers.delete(id);
        this.testBlocked.update((m) => {
          const next = new Map(m);
          next.delete(id);
          return next;
        });
      }, seconds * 1000),
    );
  }

  private refreshLast(id: string): void {
    this.api
      .deliveries(this.clusterId(), id, { limit: 1 })
      .pipe(takeUntil(this.clusterChanged), takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (rows) =>
          this.lastDelivery.update((m) =>
            new Map(m).set(id, rows.length > 0 ? { state: 'row', row: rows[0] } : { state: 'none' }),
          ),
        error: () => undefined,
      });
  }

  dismissTestOutcome(): void {
    this.testOutcome.set(null);
  }

  // ---- delivery log ----

  showLog(channel: ClusterChannel): void {
    this.logChannelId.set(channel.id);
    // bring the log into view for a person who clicked the row's button
    setTimeout(() => document.getElementById('channel-log-anchor')?.scrollIntoView?.({ block: 'start' }), 0);
  }

  // ---- display helpers (the template reads them) ----

  outcomeKey = outcomeKey;
  outcomeColor = outcomeColor;
  outcomeRetryable = outcomeRetryable;
  statusClass = statusClassText;
  text = plainServerText;

  severityKey(value: string): string {
    return `channels.severity.${value === 'critical' ? 'critical' : 'warning'}`;
  }
}
