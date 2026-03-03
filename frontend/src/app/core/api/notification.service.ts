import { Injectable } from '@angular/core';
import { Observable } from 'rxjs';
import { ApiService } from './api.service';
import {
  NotificationChannel,
  CreateChannelDto,
  TelegramLinkResponse,
} from '../models/notification.model';

@Injectable({ providedIn: 'root' })
export class NotificationService {
  private readonly api: ApiService;
  private readonly basePath = '/api/notifications';

  constructor(api: ApiService) {
    this.api = api;
  }

  getChannels(): Observable<NotificationChannel[]> {
    return this.api.get<NotificationChannel[]>(`${this.basePath}/channels`);
  }

  createChannel(dto: CreateChannelDto): Observable<NotificationChannel> {
    return this.api.post<NotificationChannel>(
      `${this.basePath}/channels`,
      dto,
    );
  }

  updateDisplayName(id: string, displayName: string): Observable<NotificationChannel> {
    return this.api.put<NotificationChannel>(
      `${this.basePath}/channels/${id}/display-name`,
      { displayName },
    );
  }

  deleteChannel(id: string): Observable<void> {
    return this.api.delete<void>(`${this.basePath}/channels/${id}`);
  }

  generateTelegramLink(): Observable<TelegramLinkResponse> {
    return this.api.post<TelegramLinkResponse>(
      `${this.basePath}/telegram/link`,
      {},
    );
  }
}
