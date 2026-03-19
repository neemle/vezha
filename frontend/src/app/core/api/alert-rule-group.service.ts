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

  constructor(api: ApiService) {
    this.api = api;
  }

  getByCluster(clusterId: string): Observable<AlertRuleGroup[]> {
    return this.api.get<AlertRuleGroup[]>(
      `/api/clusters/${clusterId}/alert-rule-groups`,
    );
  }

  getById(clusterId: string, id: string): Observable<AlertRuleGroup> {
    return this.api.get<AlertRuleGroup>(`/api/clusters/${clusterId}/alert-rule-groups/${id}`);
  }

  create(clusterId: string, dto: CreateAlertRuleGroupDto): Observable<AlertRuleGroup> {
    return this.api.post<AlertRuleGroup>(`/api/clusters/${clusterId}/alert-rule-groups`, dto);
  }

  update(clusterId: string, id: string, dto: UpdateAlertRuleGroupDto): Observable<AlertRuleGroup> {
    return this.api.put<AlertRuleGroup>(`/api/clusters/${clusterId}/alert-rule-groups/${id}`, dto);
  }

  delete(clusterId: string, id: string): Observable<void> {
    return this.api.delete<void>(`/api/clusters/${clusterId}/alert-rule-groups/${id}`);
  }
}
