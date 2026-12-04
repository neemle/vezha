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

/** Which page of the history a request asks for (the server's keyset cursors, both directions). */
type Cursor = { kind: 'newest' } | { kind: 'before'; id: number } | { kind: 'after'; id: number };

interface LogRequest {
  cluster: string;
  channel: string;
  limit: number;
  cursor: Cursor;
}

interface LogAnswer {
  request: LogRequest;
  rows: readonly ChannelDelivery[] | null;
  err: unknown;
}

/**
 * VEZHA-208 S7c-2: the delivery HISTORY of the whole cluster (`GET .../notification-deliveries`, S7d-1), newest
 * first, optionally filtered to one channel (`channel=`). Pages are keyset pages by the id of the row at the
 * edge, in both directions: Older asks `before` = the id of the last row of the page, Newer asks `after` = the
 * id of the first row. A page shorter than the page size is the end of that direction; a newer or older answer
 * that holds no row leaves the page as it was and says so (the user is never left on an empty page). A newer
 * request cancels an older one still in flight (a slow answer for a filter the user already left never replaces
 * the list).
 *
 * The log holds no secret and no address: outcome words, status classes, timings, and a short error text from
 * the destination that is shown as plain text only. A channel that no longer exists (the log outlives it) is
 * shown as such.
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
  /** The channel filter ('' = every channel); the page sets it from a row's "Delivery log" button. */
  readonly channelId = model<string>('');

  readonly uid = `dlog-${nextLogId++}`;
  readonly pageSizes = DELIVERY_PAGE_SIZES;

  readonly selected = signal<string>('');
  readonly pageSize = signal<number>(DELIVERY_PAGE_SIZES.includes(DELIVERIES_DEFAULT_LIMIT) ? DELIVERIES_DEFAULT_LIMIT : 50);
  readonly rows = signal<readonly ChannelDelivery[]>([]);
  readonly loading = signal(false);
  /** Whether a first answer for the current filter has arrived (the empty state waits for it). */
  readonly loaded = signal(false);
  readonly error = signal<ChannelErrorInfo | null>(null);
  /** The current page is the newest one (nothing newer exists). */
  readonly atNewest = signal(true);
  /** The current page is the last one (nothing older exists). */
  readonly atOldest = signal(false);
  /** The last Older / Newer press found no row beyond the page: said in words under the table. */
  readonly edgeNotice = signal<'older' | 'newer' | null>(null);

  readonly hasNewer = computed(() => !this.atNewest());
  readonly hasOlder = computed(() => !this.atOldest());
  readonly selectedChannel = computed(() => this.channels().find((c) => c.id === this.selected()) ?? null);

  private readonly requests = new Subject<LogRequest>();
  private activeCluster: string | null = null;

  constructor() {
    this.requests
      .pipe(
        switchMap((request) =>
          this.api
            .deliveries(request.cluster, {
              channel: request.channel,
              limit: request.limit,
              ...(request.cursor.kind === 'before' ? { before: request.cursor.id } : {}),
              ...(request.cursor.kind === 'after' ? { after: request.cursor.id } : {}),
            })
            .pipe(
              map((rows): LogAnswer => ({ request, rows, err: null })),
              catchError((err: unknown) => of<LogAnswer>({ request, rows: null, err })),
            ),
        ),
        takeUntilDestroyed(this.destroyRef),
      )
      .subscribe((answer) => this.onAnswer(answer));

    // The page picks a channel (or the list changed under it, or the cluster did): start at the newest rows.
    effect(() => {
      const wanted = this.channelId();
      const ids = this.channels().map((c) => c.id);
      const cluster = this.clusterId();
      untracked(() => {
        if (this.activeCluster === null) {
          // the first look: the newest rows of the whole cluster (or of the channel the page already named)
          this.activeCluster = cluster;
          this.select(wanted !== '' && ids.includes(wanted) ? wanted : '');
        } else if (this.activeCluster !== cluster) {
          this.activeCluster = cluster;
          this.select('');
        } else if (wanted !== this.selected() && (wanted === '' || ids.includes(wanted))) {
          this.select(wanted);
        } else if (this.selected() !== '' && !ids.includes(this.selected())) {
          // the channel was deleted under the filter: back to every channel
          this.select('');
        }
      });
    });
  }

  /** Switches the filter and reads the newest page. */
  select(id: string): void {
    this.channelId.set(id);
    this.selected.set(id);
    this.rows.set([]);
    this.loaded.set(false);
    this.error.set(null);
    this.load({ kind: 'newest' });
  }

  onSelect(event: Event): void {
    this.select((event.target as HTMLSelectElement).value);
  }

  onPageSize(event: Event): void {
    this.pageSize.set(Number((event.target as HTMLSelectElement).value));
    this.load({ kind: 'newest' });
  }

  /** Reads the newest page again. */
  refresh(): void {
    this.load({ kind: 'newest' });
  }

  older(): void {
    const rows = this.rows();
    if (rows.length === 0 || this.loading() || this.atOldest()) return;
    this.load({ kind: 'before', id: rows[rows.length - 1].id });
  }

  newer(): void {
    const rows = this.rows();
    if (rows.length === 0 || this.loading() || this.atNewest()) return;
    this.load({ kind: 'after', id: rows[0].id });
  }

  private load(cursor: Cursor): void {
    this.loading.set(true);
    this.edgeNotice.set(null);
    this.requests.next({ cluster: this.clusterId(), channel: this.selected(), limit: this.pageSize(), cursor });
  }

  private onAnswer({ request, rows, err }: LogAnswer): void {
    this.loading.set(false);
    this.loaded.set(true);
    if (rows === null) {
      // the page already shown stays (a failed Older must not blank the list the user is reading)
      this.error.set(classifyChannelError(err));
      return;
    }
    this.error.set(null);
    const full = rows.length >= request.limit;
    switch (request.cursor.kind) {
      case 'newest':
        this.rows.set(rows);
        this.atNewest.set(true);
        this.atOldest.set(!full);
        return;
      case 'before':
        if (rows.length === 0) {
          // no older row: the page stays, and Older is over
          this.atOldest.set(true);
          this.edgeNotice.set('older');
          return;
        }
        this.rows.set(rows);
        this.atNewest.set(false); // we came from a newer page
        this.atOldest.set(!full);
        return;
      case 'after':
        if (rows.length === 0) {
          // nothing newer than the page: it is the newest
          this.atNewest.set(true);
          this.edgeNotice.set('newer');
          return;
        }
        this.rows.set(rows);
        this.atOldest.set(false); // we came from an older page
        this.atNewest.set(!full);
        return;
    }
  }

  // ---- display helpers ----

  channelLabel(channel: ClusterChannel): string {
    return channel.displayName ?? channel.kind;
  }

  /** The name of the channel a row went through; null when the channel was deleted (the log outlives it). */
  rowChannel(row: ChannelDelivery): string | null {
    const channel = this.channels().find((c) => c.id === row.channelId);
    return channel ? this.channelLabel(channel) : null;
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
