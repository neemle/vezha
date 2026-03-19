import { Injectable } from '@angular/core';
import { Observable } from 'rxjs';
import { ApiService } from './api.service';
import {
  AlertRule,
  CreateAlertRuleDto,
  UpdateAlertRuleDto,
} from '../models/alert-rule.model';

@Injectable({ providedIn: 'root' })
export class AlertRuleService {
  private readonly api: ApiService;

  constructor(api: ApiService) {
    this.api = api;
  }

  getMyRules(): Observable<AlertRule[]> {
    return this.api.get<AlertRule[]>('/api/alert-rules');
  }

  getByCluster(clusterId: string): Observable<AlertRule[]> {
    return this.api.get<AlertRule[]>(`/api/clusters/${clusterId}/alert-rules`);
  }

  create(clusterId: string, dto: CreateAlertRuleDto): Observable<AlertRule> {
    return this.api.post<AlertRule>(`/api/clusters/${clusterId}/alert-rules`, dto);
  }

  update(clusterId: string, id: string, dto: UpdateAlertRuleDto): Observable<AlertRule> {
    return this.api.put<AlertRule>(`/api/clusters/${clusterId}/alert-rules/${id}`, dto);
  }

  delete(clusterId: string, id: string): Observable<void> {
    return this.api.delete<void>(`/api/clusters/${clusterId}/alert-rules/${id}`);
  }
}
