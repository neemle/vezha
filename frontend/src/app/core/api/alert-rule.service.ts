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
  private readonly basePath = '/api/alert-rules';

  constructor(api: ApiService) {
    this.api = api;
  }

  getMyRules(): Observable<AlertRule[]> {
    return this.api.get<AlertRule[]>(this.basePath);
  }

  getByCluster(clusterId: string): Observable<AlertRule[]> {
    return this.api.get<AlertRule[]>(`${this.basePath}/cluster/${clusterId}`);
  }

  create(dto: CreateAlertRuleDto): Observable<AlertRule> {
    return this.api.post<AlertRule>(this.basePath, dto);
  }

  update(id: string, dto: UpdateAlertRuleDto): Observable<AlertRule> {
    return this.api.put<AlertRule>(`${this.basePath}/${id}`, dto);
  }

  delete(id: string): Observable<void> {
    return this.api.delete<void>(`${this.basePath}/${id}`);
  }
}
