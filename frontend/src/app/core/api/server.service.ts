import { Injectable } from '@angular/core';
import { HttpParams } from '@angular/common/http';
import { Observable } from 'rxjs';
import { ApiService } from './api.service';
import {
  Server,
  OtpResponse,
  UpdateServerDto,
  PauseServerDto,
} from '../models/server.model';

@Injectable({ providedIn: 'root' })
export class ServerService {
  private readonly api: ApiService;
  private readonly basePath = '/api/servers';

  constructor(api: ApiService) {
    this.api = api;
  }

  getByCluster(clusterId: string, search?: string): Observable<Server[]> {
    let params = new HttpParams();
    if (search) {
      params = params.set('search', search);
    }
    return this.api.get<Server[]>(
      `${this.basePath}/cluster/${clusterId}`,
      params,
    );
  }

  getById(id: string): Observable<Server> {
    return this.api.get<Server>(`${this.basePath}/${id}`);
  }

  update(id: string, dto: UpdateServerDto): Observable<Server> {
    return this.api.put<Server>(`${this.basePath}/${id}`, dto);
  }

  togglePause(id: string, dto: PauseServerDto): Observable<Server> {
    return this.api.put<Server>(`${this.basePath}/${id}/pause`, dto);
  }

  delete(id: string): Observable<void> {
    return this.api.delete<void>(`${this.basePath}/${id}`);
  }

  generateJoinOtp(clusterId: string): Observable<OtpResponse> {
    return this.api.post<OtpResponse>(
      `${this.basePath}/${clusterId}/generate-otp`,
      {},
    );
  }

  generateReconnectOtp(serverId: string): Observable<OtpResponse> {
    return this.api.post<OtpResponse>(
      `${this.basePath}/${serverId}/reconnect-otp`,
      {},
    );
  }
}
