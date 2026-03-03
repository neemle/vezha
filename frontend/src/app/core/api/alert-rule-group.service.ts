import { Injectable } from '@angular/core';
import { Observable } from 'rxjs';
import { ApiService } from './api.service';
import {
  AlertRuleGroup,
  CreateAlertRuleGroupDto,
  UpdateAlertRuleGroupDto,
} from '../models/alert-rule.model';

@Injectable({ providedIn: 'root' })
export class AlertRuleGroupService {
  private readonly api: ApiService;
  private readonly basePath = '/api/alert-rule-groups';

  constructor(api: ApiService) {
    this.api = api;
  }

  getByCluster(clusterId: string): Observable<AlertRuleGroup[]> {
    return this.api.get<AlertRuleGroup[]>(
      `${this.basePath}/cluster/${clusterId}`,
    );
  }

  getById(id: string): Observable<AlertRuleGroup> {
    return this.api.get<AlertRuleGroup>(`${this.basePath}/${id}`);
  }

  create(dto: CreateAlertRuleGroupDto): Observable<AlertRuleGroup> {
    return this.api.post<AlertRuleGroup>(this.basePath, dto);
  }

  update(id: string, dto: UpdateAlertRuleGroupDto): Observable<AlertRuleGroup> {
    return this.api.put<AlertRuleGroup>(`${this.basePath}/${id}`, dto);
  }

  delete(id: string): Observable<void> {
    return this.api.delete<void>(`${this.basePath}/${id}`);
  }
}
