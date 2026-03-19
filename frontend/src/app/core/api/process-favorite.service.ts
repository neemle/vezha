import { Injectable } from '@angular/core';
import { Observable } from 'rxjs';
import { ApiService } from './api.service';
import {
  ProcessFavorite,
  CreateProcessFavoriteDto,
} from '../models/alert-rule.model';

@Injectable({ providedIn: 'root' })
export class ProcessFavoriteService {
  private readonly api: ApiService;

  constructor(api: ApiService) {
    this.api = api;
  }

  getByCluster(clusterId: string): Observable<ProcessFavorite[]> {
    return this.api.get<ProcessFavorite[]>(
      `/api/clusters/${clusterId}/process-favorites`,
    );
  }

  create(clusterId: string, dto: CreateProcessFavoriteDto): Observable<ProcessFavorite> {
    return this.api.post<ProcessFavorite>(`/api/clusters/${clusterId}/process-favorites`, dto);
  }

  delete(clusterId: string, id: string): Observable<void> {
    return this.api.delete<void>(`/api/clusters/${clusterId}/process-favorites/${id}`);
  }
}
