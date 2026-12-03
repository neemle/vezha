import { Injectable, inject } from '@angular/core';
import { HttpParams } from '@angular/common/http';
import { Observable, map } from 'rxjs';
import { ApiService } from './api.service';
import { ChannelCatalog, decodeChannelCatalog } from '../models/channel-kind-catalog';
import {
  ChannelDelivery,
  ChannelTestResult,
  ClusterChannel,
  ClusterDeliveryQuery,
  CreateClusterChannelDto,
  DELIVERIES_MAX_LIMIT,
  UpdateClusterChannelDto,
} from '../models/notification-channel.model';

/** Thrown into the stream when the catalog answer is 200 but cannot be read (its frame is wrong). */
export class ChannelCatalogUnusableError extends Error {
  constructor() {
    super('the channel catalog answer could not be read');
    this.name = 'ChannelCatalogUnusableError';
  }
}

/**
 * VEZHA-208 S7c / S7c-2: the typed client of the cluster notification channel routes (slices S7b-2
 * and S7d-1). All routes are under `/api/clusters/{cluster}/` and need the bearer token (the auth
 * interceptor adds it). Errors are left to the caller: the body is `{ error, code }` (see
 * `channel-errors.ts`).
 *
 * The id of a channel and the message id of a test send are made by the server, never sent.
 */
@Injectable({ providedIn: 'root' })
export class ClusterChannelService {
  private readonly api = inject(ApiService);

  private cluster(clusterId: string): string {
    return `/api/clusters/${encodeURIComponent(clusterId)}`;
  }

  private base(clusterId: string): string {
    return `${this.cluster(clusterId)}/notification-channels`;
  }

  /**
   * 200: the catalog of the kinds, the limits and whether the server can store a secret at all
   * (Manager or above, like the list). The browser revalidates it with the `ETag` by itself (the
   * answer is `Cache-Control: private, no-cache`); a 304 reaches this code as the same 200.
   * An answer whose frame cannot be read is an error (`ChannelCatalogUnusableError`).
   */
  catalog(clusterId: string): Observable<ChannelCatalog> {
    return this.api.get<unknown>(`${this.cluster(clusterId)}/notification-channel-kinds`).pipe(
      map((raw) => {
        const catalog = decodeChannelCatalog(raw);
        if (catalog === null) throw new ChannelCatalogUnusableError();
        return catalog;
      }),
    );
  }

  /**
   * 200: every channel of the cluster, oldest first, every secret redacted; each item carries
   * `lastDelivery` (null when nothing was ever sent through it): no per-channel read is needed.
   */
  list(clusterId: string): Observable<ClusterChannel[]> {
    return this.api.get<ClusterChannel[]>(this.base(clusterId));
  }

  /** 200: one channel (no `lastDelivery`). */
  get(clusterId: string, channelId: string): Observable<ClusterChannel> {
    return this.api.get<ClusterChannel>(`${this.base(clusterId)}/${encodeURIComponent(channelId)}`);
  }

  /** 201: the created channel. */
  create(clusterId: string, dto: CreateClusterChannelDto): Observable<ClusterChannel> {
    return this.api.post<ClusterChannel>(this.base(clusterId), dto);
  }

  /** 200: the channel at its new version. `dto.expectedVersion` is the version that was read. */
  update(
    clusterId: string,
    channelId: string,
    dto: UpdateClusterChannelDto,
  ): Observable<ClusterChannel> {
    return this.api.put<ClusterChannel>(
      `${this.base(clusterId)}/${encodeURIComponent(channelId)}`,
      dto,
    );
  }

  /** 204. */
  delete(clusterId: string, channelId: string): Observable<void> {
    return this.api.delete<void>(`${this.base(clusterId)}/${encodeURIComponent(channelId)}`);
  }

  /**
   * 200: what a test send did. The destination's refusal is DATA (`delivered: false`), not an
   * error; a test to PagerDuty or Opsgenie raises a real incident there. No body.
   */
  test(clusterId: string, channelId: string): Observable<ChannelTestResult> {
    return this.api.post<ChannelTestResult>(
      `${this.base(clusterId)}/${encodeURIComponent(channelId)}/test`,
      null,
    );
  }

  /**
   * 200: rows of the delivery history of ALL the channels of the cluster (a deleted channel's rows
   * included), newest first, paged by the id of the row at the edge of the page: `before` = the id of
   * the last row (Older), `after` = the id of the first row (Newer; 0 is the oldest page). The server
   * refuses both together, a value that is not digits and a repeated parameter (400): a value outside its
   * range is NOT sent. `channel` limits the history to one channel of this cluster (404 otherwise).
   */
  deliveries(clusterId: string, query: ClusterDeliveryQuery = {}): Observable<ChannelDelivery[]> {
    let params = new HttpParams();
    if (query.channel !== undefined && query.channel !== '') {
      params = params.set('channel', query.channel);
    }
    if (query.limit !== undefined && Number.isInteger(query.limit) && query.limit >= 1 && query.limit <= DELIVERIES_MAX_LIMIT) {
      params = params.set('limit', String(query.limit));
    }
    const before = query.before !== undefined && Number.isInteger(query.before) && query.before >= 1 ? query.before : undefined;
    const after = query.after !== undefined && Number.isInteger(query.after) && query.after >= 0 ? query.after : undefined;
    // never both (the server answers 400): a caller that asks for both gets the older page
    if (before !== undefined) params = params.set('before', String(before));
    else if (after !== undefined) params = params.set('after', String(after));
    return this.api.get<ChannelDelivery[]>(`${this.cluster(clusterId)}/notification-deliveries`, params);
  }
}
