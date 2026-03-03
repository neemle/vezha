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
  private readonly basePath = '/api/process-favorites';

  constructor(api: ApiService) {
    this.api = api;
  }

  getByCluster(clusterId: string): Observable<ProcessFavorite[]> {
    return this.api.get<ProcessFavorite[]>(
      `${this.basePath}/cluster/${clusterId}`,
    );
  }

  create(dto: CreateProcessFavoriteDto): Observable<ProcessFavorite> {
    return this.api.post<ProcessFavorite>(this.basePath, dto);
  }

  delete(id: string): Observable<void> {
    return this.api.delete<void>(`${this.basePath}/${id}`);
  }
}
