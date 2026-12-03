import { Injectable, inject } from '@angular/core';
import { HttpParams } from '@angular/common/http';
import { Observable } from 'rxjs';
import { ApiService } from './api.service';
import {
  ChannelDelivery,
  ChannelTestResult,
  ClusterChannel,
  CreateClusterChannelDto,
  DeliveryQuery,
  UpdateClusterChannelDto,
} from '../models/notification-channel.model';

/**
 * VEZHA-208 S7c: the typed client of the cluster notification channel routes (slice S7b-2).
 * All routes are under `/api/clusters/{cluster}/notification-channels` and need the bearer token
 * (the auth interceptor adds it). Errors are left to the caller: the body is `{ error, code }`
 * (see `channel-errors.ts`).
 *
 * The id of a channel and the message id of a test send are made by the server, never sent.
 */
@Injectable({ providedIn: 'root' })
export class ClusterChannelService {
  private readonly api = inject(ApiService);

  private base(clusterId: string): string {
    return `/api/clusters/${encodeURIComponent(clusterId)}/notification-channels`;
  }

  /** 200: every channel of the cluster, oldest first, every secret redacted. */
  list(clusterId: string): Observable<ClusterChannel[]> {
    return this.api.get<ClusterChannel[]>(this.base(clusterId));
  }

  /** 200: one channel. */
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
   * 200: rows of the delivery log, newest first; the next page is `beforeId` = the id of the last
   * row. `limit` 1..200 (the server's default is 50), `beforeId` >= 1: a value outside is not sent.
   */
  deliveries(
    clusterId: string,
    channelId: string,
    query: DeliveryQuery = {},
  ): Observable<ChannelDelivery[]> {
    let params = new HttpParams();
    if (query.limit !== undefined && Number.isInteger(query.limit) && query.limit >= 1 && query.limit <= 200) {
      params = params.set('limit', String(query.limit));
    }
    if (query.beforeId !== undefined && Number.isInteger(query.beforeId) && query.beforeId >= 1) {
      params = params.set('beforeId', String(query.beforeId));
    }
    return this.api.get<ChannelDelivery[]>(
      `${this.base(clusterId)}/${encodeURIComponent(channelId)}/deliveries`,
      params,
    );
  }
}
