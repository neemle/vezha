import {
  Component,
  DestroyRef,
  computed,
  effect,
  inject,
  input,
  model,
  signal,
  untracked,
} from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { Subject, catchError, map, of, switchMap } from 'rxjs';
import { NzButtonModule } from 'ng-zorro-antd/button';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzTagModule } from 'ng-zorro-antd/tag';
import { TranslateModule } from '@ngx-translate/core';
import { ClusterChannelService } from '../../core/api/cluster-channel.service';
import {
  ChannelDelivery,
  ClusterChannel,
  DELIVERIES_DEFAULT_LIMIT,
} from '../../core/models/notification-channel.model';
import { ChannelErrorInfo, classifyChannelError } from '../../core/utils/channel-errors';
import { LocalDatetimePipe } from '../../shared/pipes';
import {
  outcomeColor,
  outcomeKey,
  outcomeRetryable,
  plainServerText,
  statusClassText,
} from './channel-outcome';

export const DELIVERY_PAGE_SIZES: readonly number[] = [25, 50, 100, 200];

let nextLogId = 0;

/**
 * VEZHA-208 S7c: the delivery log of ONE channel (the server has no cluster-wide log route): a
 * newest-first list read with the keyset cursor `beforeId` (the next page is the id of the last row).
 * Pages go Older / Newer; the cursors of the pages already read are kept, so Newer is a re-read of
 * a page the user has seen. A newer request cancels an older one still in flight (a slow answer
 * for a channel the user already left never replaces the list).
 *
 * The log holds no secret and no address: outcome words, status classes, timings, and a short
 * error text from the destination that is shown as plain text only.
 */
@Component({
  selector: 'app-channel-delivery-log',
  standalone: true,
  imports: [NzButtonModule, NzIconModule, NzTagModule, TranslateModule, LocalDatetimePipe],
  templateUrl: './channel-delivery-log.component.html',
  styleUrl: './channel-delivery-log.component.scss',
})
export class ChannelDeliveryLogComponent {
  private readonly api = inject(ClusterChannelService);
  private readonly destroyRef = inject(DestroyRef);

  readonly clusterId = input.required<string>();
  readonly channels = input.required<readonly ClusterChannel[]>();
  /** The channel to show; the page sets it from a row's "Delivery log" button. */
  readonly channelId = model<string>('');

  readonly uid = `dlog-${nextLogId++}`;
  readonly pageSizes = DELIVERY_PAGE_SIZES;

  readonly selected = signal<string>('');
  readonly pageSize = signal<number>(DELIVERY_PAGE_SIZES.includes(DELIVERIES_DEFAULT_LIMIT) ? DELIVERIES_DEFAULT_LIMIT : 50);
  readonly rows = signal<readonly ChannelDelivery[]>([]);
  readonly loading = signal(false);
  readonly error = signal<ChannelErrorInfo | null>(null);
  /** The `beforeId` of every page before the current one (undefined for the first page). */
  private readonly cursors = signal<readonly (number | undefined)[]>([]);
  private currentCursor: number | undefined = undefined;

  readonly pageNumber = computed(() => this.cursors().length + 1);
  readonly hasNewer = computed(() => this.cursors().length > 0);
  /** A full page means there may be older rows; a short one is the end. */
  readonly hasOlder = computed(() => this.rows().length >= this.pageSize());
  readonly selectedChannel = computed(() => this.channels().find((c) => c.id === this.selected()) ?? null);

  private readonly requests = new Subject<{ channelId: string; beforeId?: number; limit: number }>();

  constructor() {
    this.requests
      .pipe(
        switchMap((req) =>
          this.api.deliveries(this.clusterId(), req.channelId, { limit: req.limit, beforeId: req.beforeId }).pipe(
            map((rows) => ({ rows, err: null as unknown })),
            catchError((err: unknown) => of({ rows: null, err })),
          ),
        ),
        takeUntilDestroyed(this.destroyRef),
      )
      .subscribe(({ rows, err }) => {
        this.loading.set(false);
        if (rows !== null) {
          this.rows.set(rows);
          this.error.set(null);
        } else {
          this.rows.set([]);
          this.error.set(classifyChannelError(err));
        }
      });

    // The page picks a channel (or the list changed under it): start at the newest rows.
    effect(() => {
      const wanted = this.channelId();
      const ids = this.channels().map((c) => c.id);
      untracked(() => {
        if (wanted !== '' && ids.includes(wanted) && wanted !== this.selected()) {
          this.select(wanted);
        } else if (this.selected() !== '' && !ids.includes(this.selected())) {
          // the channel was deleted under the log
          this.select('');
        }
      });
    });
  }

  /** Switches channel and reads the newest page. */
  select(id: string): void {
    this.channelId.set(id);
    this.selected.set(id);
    this.cursors.set([]);
    this.currentCursor = undefined;
    this.rows.set([]);
    this.error.set(null);
    if (id !== '') this.load();
  }

  onSelect(event: Event): void {
    this.select((event.target as HTMLSelectElement).value);
  }

  onPageSize(event: Event): void {
    this.pageSize.set(Number((event.target as HTMLSelectElement).value));
    this.cursors.set([]);
    this.currentCursor = undefined;
    if (this.selected() !== '') this.load();
  }

  refresh(): void {
    if (this.selected() !== '') this.load();
  }

  older(): void {
    const rows = this.rows();
    if (rows.length === 0 || this.loading()) return;
    const last = rows[rows.length - 1].id;
    this.cursors.update((c) => [...c, this.currentCursor]);
    this.currentCursor = last;
    this.load();
  }

  newer(): void {
    const stack = this.cursors();
    if (stack.length === 0 || this.loading()) return;
    this.currentCursor = stack[stack.length - 1];
    this.cursors.set(stack.slice(0, -1));
    this.load();
  }

  private load(): void {
    this.loading.set(true);
    this.requests.next({
      channelId: this.selected(),
      beforeId: this.currentCursor,
      limit: this.pageSize(),
    });
  }

  // ---- display helpers ----

  channelLabel(channel: ClusterChannel): string {
    return channel.displayName ?? channel.kind;
  }

  severityKey(value: string): string {
    return value === 'warning' || value === 'critical' || value === 'clear'
      ? `channels.severity.${value}`
      : 'channels.severity.other';
  }

  originKey(value: string): string {
    return value === 'alert' || value === 'test' ? `channels.log.origin_${value}` : 'channels.log.origin_other';
  }

  outcomeKey = outcomeKey;
  outcomeColor = outcomeColor;
  outcomeRetryable = outcomeRetryable;
  statusClass = statusClassText;
  text = plainServerText;
}
