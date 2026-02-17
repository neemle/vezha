import { Injectable } from '@angular/core';
import { HttpParams } from '@angular/common/http';
import { Observable } from 'rxjs';
import { ApiService } from './api.service';
import { AuditLogPage } from '../models/audit-log.model';

@Injectable({ providedIn: 'root' })
export class AuditService {
  private readonly api: ApiService;
  private readonly basePath = '/api/audit';

  constructor(api: ApiService) {
    this.api = api;
  }

  getByCluster(
    clusterId: string,
    page: number = 1,
    pageSize: number = 50,
    from?: string,
    to?: string,
  ): Observable<AuditLogPage> {
    let params = new HttpParams()
      .set('page', page.toString())
      .set('pageSize', pageSize.toString());

    if (from) {
      params = params.set('from', from);
    }
    if (to) {
      params = params.set('to', to);
    }

    return this.api.get<AuditLogPage>(
      `${this.basePath}/cluster/${clusterId}`,
      params,
    );
  }
}
