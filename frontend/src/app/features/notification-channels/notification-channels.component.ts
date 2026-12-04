import {
  Component,
  DestroyRef,
  ElementRef,
  Injector,
  OnDestroy,
  OnInit,
  afterNextRender,
  computed,
  effect,
  inject,
  input,
  signal,
  untracked,
} from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { RouterLink } from '@angular/router';
import { Subject, catchError, map, of, switchMap, takeUntil } from 'rxjs';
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
import { ChannelCatalog, ChannelKindSpec, findKind } from '../../core/models/channel-kind-catalog';
import { kindIcon } from '../../core/models/channel-kind-presentation';
import { ChannelLastDelivery, ChannelTestResult, ClusterChannel } from '../../core/models/notification-channel.model';
import { mayModifyChannel, mayUseChannels } from '../../core/utils/channel-roles';
import { ChannelErrorInfo, classifyChannelError } from '../../core/utils/channel-errors';
import {
  focusDialogControl,
  guardDialogMotion,
  labelConfirmDialog,
  labelDialog,
  prefersReducedMotion,
} from '../../core/utils/dialog-a11y';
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

/** The most recent test send of this page, shown in a status panel under the list. */
export interface TestOutcome {
  channelId: string;
  name: string;
  result: ChannelTestResult | null;
  error: ChannelErrorInfo | null;
}

/** The longest a Retry-After may disable a Test button (one hour). */
const MAX_TEST_BLOCK_SECONDS = 3600;

/**
 * VEZHA-208 S7c / S7c-2: the notification channels of a cluster (route `clusters/:clusterId/notification-channels`).
 * Not the legacy per-user email / Telegram page (`/notifications`, unchanged).
 *
 * - Role-aware, the server being the authority: Owner / Admin / Manager (and a platform admin or a
 *   legacy grant holder, who rank as Owner) list and create; update, delete and test send need
 *   Owner / Admin or, for a Manager, a channel it created. A Viewer is told the page is not for
 *   their role and no channel request is sent.
 * - The kinds, the fields of the form and the limits come from the server's catalog route (S7d-1),
 *   read once per cluster after the role is known; without it the list still shows but nothing can be
 *   created or edited, and the page says so with a retry.
 * - A channel with a secret field cannot be stored when the server has no key: the catalog says so
 *   BEFORE the first save (`secretStorage.available = false`), and a 503 `0x00110017` that still
 *   comes (a rolling restart) raises the same administrator notice.
 * - The list never holds a secret: the API redacts them, and the page shows no placeholder text.
 * - A test send of PagerDuty or Opsgenie raises a REAL incident there: the user confirms first.
 * - The last delivery of each channel is a field of the list answer (`lastDelivery`); the delivery
 *   history is the cluster-wide route, paged by id in both directions (`channel-delivery-log`).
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
  private readonly injector = inject(Injector);
  private readonly host = inject<ElementRef<HTMLElement>>(ElementRef);

  readonly clusterId = input.required<string>();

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
  /**
   * The create / edit dialogs that were closed while the server had not answered their save (S7c-4, QA3-7), one entry per
   * SAVE (S7c-5, QA4-3): the channel of each may or may not exist now. An unrelated save that succeeds, or the late answer
   * of another one, takes out only its own entry; the notice asks for a Refresh, which clears them all.
   */
  readonly unknownSaves = signal<ReadonlySet<number>>(new Set());
  /** The notice is shown while any save is still unknown. */
  readonly saveUnknown = computed(() => this.unknownSaves().size > 0);
  private nextSave = 0;
  /**
   * Channels this page deleted (`<cluster>/<id>`, the newest 256): the late answer of a create for one of them is stale
   * (the server had the channel when the delete was sent, so the create was done before it) and must not bring it back.
   */
  private readonly deleted = new Set<string>();
  /** The page is gone: a late answer is not drawn (and says nothing on whatever page the user is on now). */
  private destroyed = false;
  readonly members = signal<ReadonlyMap<string, string>>(new Map());

  // ---- the catalog (kinds, fields, limits, whether secrets can be stored) ----
  readonly catalog = signal<ChannelCatalog | null>(null);
  readonly catalogState = signal<'idle' | 'loading' | 'ready' | 'failed'>('idle');
  readonly catalogError = signal<ChannelErrorInfo | null>(null);
  /** Most channels per cluster, from the catalog (null until it is read). */
  readonly maxChannels = computed(() => this.catalog()?.limits.maxChannels ?? null);
  readonly atLimit = computed(() => {
    const max = this.maxChannels();
    return max !== null && this.channels().length >= max;
  });
  /**
   * The administrator notice: the catalog says the server holds no secret key (before the first save), or a save, a
   * delete or a test was refused with 503 `0x00110017` (a rolling restart can say it later).
   */
  readonly cipherNotice = computed(() => this.cipherMissing() || this.catalog()?.secretStorageAvailable === false);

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

  /**
   * Fires when the route hands this component ANOTHER cluster (a param-only navigation reuses the
   * instance): every request of the old cluster is cancelled, so an answer for cluster A is never
   * drawn under cluster B (S7c QA F-3). The cluster of a request is always the one read from the
   * route input at the time, never state kept from before.
   */
  private readonly clusterChanged = new Subject<void>();
  private activeCluster: string | null = null;

  /**
   * Every read of the LIST goes through here, through one switchMap (QA-7): a newer read cancels the one in flight, so
   * an answer that was asked for before a local change (a delete, a create) is never drawn over it. `listInFlight` says
   * whether a read is out and whether it is the quiet kind (no spinner, no error banner).
   */
  private readonly listReads = new Subject<{ quiet: boolean }>();
  private listInFlight: { quiet: boolean } | null = null;

  /**
   * Every read of the CATALOG goes through here too, through one switchMap (S7c-4, QA3-3): Refresh re-reads it while the
   * administrator notice is up, and with one request per click the LAST ANSWER won, so an older "no key" answer that came
   * in after a newer "key present" one brought the notice back. Now the newest question is the only one answered.
   */
  private readonly catalogReads = new Subject<{ quiet: boolean }>();
  private catalogInFlight: { quiet: boolean } | null = null;

  constructor() {
    this.catalogReads
      .pipe(
        switchMap((read) =>
          this.api.catalog(this.clusterId()).pipe(
            takeUntil(this.clusterChanged),
            map((catalog) => ({ read, catalog, error: null as unknown })),
            catchError((error: unknown) => of({ read, catalog: null, error })),
          ),
        ),
        takeUntilDestroyed(this.destroyRef),
      )
      .subscribe(({ read, catalog, error }) => this.applyCatalogRead(read.quiet, catalog, error));

    this.listReads
      .pipe(
        switchMap((read) =>
          this.api.list(this.clusterId()).pipe(
            takeUntil(this.clusterChanged),
            map((channels) => ({ read, channels, error: null as unknown })),
            catchError((error: unknown) => of({ read, channels: null, error })),
          ),
        ),
        takeUntilDestroyed(this.destroyRef),
      )
      .subscribe(({ read, channels, error }) => this.applyListRead(read.quiet, channels, error));

    effect(() => {
      const id = this.clusterId();
      untracked(() => {
        if (this.activeCluster !== null && this.activeCluster !== id) this.restartForCluster();
        this.activeCluster = id;
      });
    });
  }

  ngOnInit(): void {
    this.loadRole();
  }

  ngOnDestroy(): void {
    this.destroyed = true;
    for (const timer of this.unblockTimers.values()) clearTimeout(timer);
    this.unblockTimers.clear();
  }

  /** Another cluster arrived through the route: forget the old one entirely and start over. */
  private restartForCluster(): void {
    this.clusterChanged.next();
    this.modal.closeAll(); // a form open for the old cluster must not save into it from under the new page
    for (const timer of this.unblockTimers.values()) clearTimeout(timer);
    this.unblockTimers.clear();
    this.me.set(null);
    this.grantHolder.set(false);
    this.channels.set([]);
    this.listInFlight = null;
    this.catalogInFlight = null;
    this.unknownSaves.set(new Set());
    this.loading.set(false);
    this.loaded.set(false);
    this.error.set(null);
    this.cipherMissing.set(false);
    this.members.set(new Map());
    this.catalog.set(null);
    this.catalogState.set('idle');
    this.catalogError.set(null);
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
    this.loadCatalog();
    this.loadMembers();
  }

  // ---- catalog ----

  /** Reads the kinds, the fields and the limits; the form is generated from them. */
  loadCatalog(): void {
    this.catalogState.set('loading');
    this.catalogError.set(null);
    this.requestCatalog(false);
  }

  /**
   * Reads the catalog again without touching what is shown when it fails (QA-6): the administrator notice comes from the
   * catalog (`secretStorage.available = false`) or from a 503, and a later read that says the key is there must clear it.
   * A read of the loud kind that is out (the state says loading) stays loud: asking quietly would cancel it and leave the
   * state at loading when the quiet one fails.
   */
  private refreshCatalogQuietly(): void {
    this.requestCatalog(this.catalogInFlight?.quiet ?? true);
  }

  private requestCatalog(quiet: boolean): void {
    this.catalogInFlight = { quiet };
    this.catalogReads.next({ quiet });
  }

  /** What an answer (or a failure) of the catalog read does; a read cancelled by a newer one never gets here. */
  private applyCatalogRead(quiet: boolean, catalog: ChannelCatalog | null, error: unknown): void {
    this.catalogInFlight = null;
    if (catalog !== null) {
      this.catalog.set(catalog);
      this.catalogState.set('ready');
      if (catalog.secretStorageAvailable) this.cipherMissing.set(false);
      return;
    }
    // a failed quiet re-read changes nothing
    if (quiet) return;
    this.catalog.set(null);
    this.catalogState.set('failed');
    this.catalogError.set(classifyChannelError(error));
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
    this.unknownSaves.set(new Set()); // the list is read now: what the server holds is about to be shown
    this.requestList(false);
    // the notice about the secret key is read again with the list: a key provisioned since then clears it (QA-6)
    if (this.cipherNotice()) this.refreshCatalogQuietly();
  }

  private requestList(quiet: boolean): void {
    this.listInFlight = { quiet };
    this.listReads.next({ quiet });
  }

  /** What an answer (or a failure) of the list read does; the read that was cancelled by a newer one never gets here. */
  private applyListRead(quiet: boolean, channels: readonly ClusterChannel[] | null, error: unknown): void {
    this.listInFlight = null;
    if (channels !== null) {
      this.channels.set(channels);
      if (!quiet) {
        this.loading.set(false);
        this.loaded.set(true);
      }
      return;
    }
    // a failed quiet refresh leaves what is shown
    if (quiet) return;
    this.loading.set(false);
    this.loaded.set(true);
    this.channels.set([]);
    this.setError(error);
  }

  /**
   * A local change (a channel created, updated or deleted here) while a list read is out: that read was asked for BEFORE
   * the change and its answer would undo it, so it is cancelled and asked again (a read asked now sees the change).
   * With no read in flight nothing is read: the local change is the truth.
   */
  private reconcileListRead(): void {
    if (this.listInFlight !== null) this.requestList(this.listInFlight.quiet);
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
    return findKind(this.catalog(), channel.kind);
  }

  kindLabel(channel: ClusterChannel): string {
    return this.kindOf(channel)?.label ?? channel.kind;
  }

  kindIcon(channel: ClusterChannel): string {
    return kindIcon(channel.kind);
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

  /** The newest attempt through the channel (a field of the list answer), or null when nothing was ever sent. */
  last(channel: ClusterChannel): ChannelLastDelivery | null {
    return channel.lastDelivery ?? null;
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

  /** The Add button needs the list (the limit) and the catalog (the form is generated from it). */
  readonly canAdd = computed(() => this.loaded() && this.catalog() !== null && !this.atLimit());

  openEdit(channel: ClusterChannel): void {
    if (!this.canEdit(channel)) return;
    this.openForm(channel);
  }

  private openForm(channel: ClusterChannel | null): void {
    const catalog = this.catalog();
    if (catalog === null) return; // the form is generated from the server's catalog: no catalog, no form
    const title = this.translate.instant(channel ? 'channels.form.editTitle' : 'channels.form.createTitle');
    const cluster = this.clusterId();
    const save = this.nextSave++; // this dialog's save: the notice of its unknown result is its own (QA4-3)
    const ref = this.modal.create<ChannelFormComponent, ChannelFormData, ClusterChannel | null>({
      nzTitle: title,
      nzContent: ChannelFormComponent,
      nzData: {
        clusterId: this.clusterId(),
        channel,
        catalog,
        onCipherMissing: () => this.cipherMissing.set(true),
        onSaveUnknown: () => this.markSaveUnknown(cluster, save),
        onSavedAfterLeaving: (saved: ClusterChannel) => this.onLateAnswer(cluster, save, saved, channel === null),
      },
      nzFooter: null,
      nzNoAnimation: prefersReducedMotion(), // QA4-4: no enter or leave animation to wait for
      nzMaskClosable: false,
      // QA-8: Esc, the close button and the dialog's own Cancel go through nzOnCancel; while a save is in flight the
      // dialog stays (closing it would hide a channel that is still being created) ... until it has waited too long
      // (QA3-7: a request that hangs must not trap the user), when closing is allowed and the page says the result is
      // unknown. `undefined` closes as before; `true` would close with a truthy result that the page reads as a saved channel.
      nzOnCancel: (form: ChannelFormComponent) => {
        if (!form.mayClose()) return false;
        form.abandon(); // Esc and the x leave here: a save without an answer is reported unknown NOW, not when the dialog is destroyed
        return undefined;
      },
      nzWidth: 640,
    });
    labelDialog(ref, title);
    guardDialogMotion(ref);
    focusDialogControl(ref, '.ant-modal-close'); // the control autofocus 'auto' reaches (see focusDialogControl)
    ref.afterClose.pipe(takeUntilDestroyed(this.destroyRef)).subscribe((saved) => {
      // a channel saved for another cluster than the one the page shows now is not this list's
      if (saved && cluster === this.clusterId()) this.onSaved(saved, channel === null);
    });
  }

  /**
   * The Refresh button of the "result unknown" notice: reading the list clears the notice, and the button that had the
   * focus goes with it (the browser pass saw the focus fall to the page), so the focus is moved as after a delete.
   */
  refreshAfterUnknown(): void {
    this.loadChannels();
    this.focusAfterRemoval();
  }

  /** The dialog of `cluster` was left while its save had no answer (QA3-7): ask for a Refresh, unless the page moved on. */
  private markSaveUnknown(cluster: string, save: number): void {
    if (cluster !== this.clusterId()) return;
    this.unknownSaves.update((s) => new Set(s).add(save));
    this.statusText.set(this.translate.instant('channels.saveUnknown.title'));
  }

  /**
   * The answer of a save that arrived AFTER its dialog was left. It settles that save's notice and no other (QA4-3). It is
   * dropped when the page is gone (QA4-6: no toast on the page the user is on now: the next visit reads the list), when the
   * page shows another cluster, and for a channel this page deleted since (QA4-6: the create was done before the delete, so
   * the answer is stale and must not bring the channel back).
   */
  private onLateAnswer(cluster: string, save: number, saved: ClusterChannel, created: boolean): void {
    if (this.destroyed || cluster !== this.clusterId()) return;
    this.unknownSaves.update((s) => {
      if (!s.has(save)) return s;
      const next = new Set(s);
      next.delete(save);
      return next;
    });
    if (this.deleted.has(`${cluster}/${saved.id}`)) return;
    this.onSaved(saved, created);
  }

  private onSaved(saved: ClusterChannel, created: boolean): void {
    // the save went through, so the server holds a key now (a notice raised by an earlier 503 is stale), and the list
    // read that may be in flight was asked for before this change (QA-6, QA-7). The notice of a save that is still
    // unknown is NOT touched here: only the answer of that save settles it (`onLateAnswer`)
    this.cipherMissing.set(false);
    if (this.catalog()?.secretStorageAvailable === false) this.refreshCatalogQuietly();
    this.reconcileListRead();
    // a create and an update answer carry no `lastDelivery` (it is a field of the list): a new channel has none, an
    // updated one keeps the one the list showed. A created channel the list already holds (a Refresh read it while the
    // dialog was left) is replaced, not added twice.
    this.channels.update((list) =>
      created && !list.some((c) => c.id === saved.id)
        ? [...list, { ...saved, lastDelivery: null }]
        : list.map((c) => (c.id === saved.id ? { ...saved, lastDelivery: c.lastDelivery ?? null } : c)),
    );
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
    const ref = this.modal.confirm({
      nzTitle: this.translate.instant('channels.delete.title'),
      // a string content is rendered as HTML: the name is user text
      // <bdi>: a right-to-left override in the name must not reorder the rest of the question
      nzContent: this.translate.instant('channels.delete.body', {
        name: `<bdi>${escapeHtml(this.channelName(channel))}</bdi>`,
      }),
      nzOkText: this.translate.instant('common.delete'),
      nzOkDanger: true,
      nzCancelText: this.translate.instant('common.cancel'),
      // QA3-6: the focus starts on the safe answer (Cancel), not on the close button, and the dialog has a name and a description
      nzAutofocus: 'cancel',
      nzNoAnimation: prefersReducedMotion(), // QA4-4
      nzOnOk: () => this.doDelete(channel),
    });
    labelConfirmDialog(ref);
    guardDialogMotion(ref);
    focusDialogControl(ref, '[cdkfocusinitial]');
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
          this.focusAfterRemoval();
        },
        error: (err: unknown) => {
          const info = this.noteFailure(err);
          // gone already: the list was stale
          if (info.kind === 'notFound') {
            this.removeLocal(channel.id);
            this.focusAfterRemoval();
          }
          // the page's own words (a key of en.json), never the server's text; escaped like every toast text
          this.message.error(escapeHtml(this.translate.instant(info.messageKey)));
        },
      });
  }

  /**
   * The row a keyboard user acted on is gone, and so is the button that had focus: left alone, focus falls to the page
   * and the next Tab starts from the top (QA-9). It goes to the first control that is still there: Add (the place the
   * dialog's own Esc and Save return to), else Refresh, else the page title (`tabindex="-1"`). AFTER the next render: the
   * removal can change which of them is usable (a list that was at its limit had Add disabled, and a disabled button
   * takes no focus), and the DOM says so only after the render.
   */
  private focusAfterRemoval(): void {
    afterNextRender(
      () => {
        const root = this.host.nativeElement;
        const target =
          [root.querySelector<HTMLButtonElement>('[data-testid="channels-add"]'), root.querySelector<HTMLButtonElement>('[data-testid="channels-refresh"]')].find(
            (b) => b !== null && !b.disabled,
          ) ?? root.querySelector<HTMLElement>('h1');
        target?.focus();
      },
      { injector: this.injector },
    );
  }

  private removeLocal(id: string): void {
    this.rememberDeleted(`${this.clusterId()}/${id}`);
    this.reconcileListRead();
    this.channels.update((list) => list.filter((c) => c.id !== id));
    if (this.logChannelId() === id) this.logChannelId.set('');
    if (this.testOutcome()?.channelId === id) this.testOutcome.set(null);
  }

  /** Remembers a channel this page removed (the newest 256 only: a late answer is a matter of minutes). */
  private rememberDeleted(key: string): void {
    this.deleted.delete(key);
    this.deleted.add(key);
    if (this.deleted.size > 256) this.deleted.delete(this.deleted.values().next().value as string);
  }

  // ---- test send ----

  /**
   * A test of a kind that raises a real incident asks first, and so does a test of a kind the page cannot judge: the
   * catalog could not be read (503, network) or does not carry the kind, and PagerDuty and Opsgenie raise a REAL incident
   * and may page the people on call (QA-5). Only a kind the catalog knows NOT to raise one is sent without asking.
   */
  requestTest(channel: ClusterChannel): void {
    if (!this.canModify(channel) || this.isTesting(channel) || this.isTestBlocked(channel)) return;
    const kind = this.kindOf(channel);
    if (kind === null || kind.raisesIncident) {
      // a string title AND a string content are rendered as HTML (seen in the browser) and both the label and the kind
      // id are the server's text (QA-4, QA-5): shown as plain text first, then escaped like the name in the delete body
      const service = escapeHtml(plainServerText(kind?.label ?? channel.kind, 64));
      const ref = this.modal.confirm({
        nzTitle:
          kind === null
            ? this.translate.instant('channels.test.unknownTitle')
            : this.translate.instant('channels.test.incidentTitle', { service }),
        nzContent:
          kind === null
            ? this.translate.instant('channels.test.unknownBody', { kind: service })
            : this.translate.instant('channels.test.incidentBody', { service }),
        nzOkText: this.translate.instant('channels.test.send'),
        nzCancelText: this.translate.instant('common.cancel'),
        // QA3-6: this is the one safety question of the page: the focus starts on Cancel, the dialog has a name and a description
        nzAutofocus: 'cancel',
        nzNoAnimation: prefersReducedMotion(), // QA4-4
        nzOnOk: () => this.runTest(channel),
      });
      labelConfirmDialog(ref);
      guardDialogMotion(ref);
      focusDialogControl(ref, '[cdkfocusinitial]');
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
          if (result.logged) this.refreshQuietly();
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

  /**
   * Reads the list again without the spinner or an error banner (a failed refresh leaves what is shown): the
   * last delivery of every channel is a field of the list, so a test send that was logged is shown by reading it.
   */
  refreshQuietly(): void {
    // a read of the loud kind that is out (the spinner is up) stays loud: asking quietly would cancel it and leave the spinner
    this.requestList(this.listInFlight?.quiet ?? true);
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
