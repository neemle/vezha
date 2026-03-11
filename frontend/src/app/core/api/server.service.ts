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
import {
  ServerLicenseAssignment,
  DailyLicenseLog,
} from '../models/platform-admin.model';
import {
  ServiceInfo,
  ServiceActionResult,
} from '../models/service.model';
import {
  ContainerInfo,
  ContainerActionResult,
} from '../models/container.model';
import {
  HistoricalMetricsResponse,
  MetricsRangeResponse,
} from '../models/historical-metrics.model';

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

  getLicenseAssignments(
    serverId: string,
  ): Observable<ServerLicenseAssignment[]> {
    return this.api.get<ServerLicenseAssignment[]>(
      `${this.basePath}/${serverId}/license-assignments`,
    );
  }

  assignLicense(
    serverId: string,
    licenseId: string,
  ): Observable<ServerLicenseAssignment> {
    return this.api.post<ServerLicenseAssignment>(
      `${this.basePath}/${serverId}/license-assignments`,
      { licenseId },
    );
  }

  getLicenseLog(
    serverId: string,
    from?: string,
    to?: string,
  ): Observable<DailyLicenseLog[]> {
    let params = new HttpParams();
    if (from) {
      params = params.set('from', from);
    }
    if (to) {
      params = params.set('to', to);
    }
    return this.api.get<DailyLicenseLog[]>(
      `${this.basePath}/${serverId}/license-log`,
      params,
    );
  }

  getServices(serverId: string): Observable<ServiceInfo[]> {
    return this.api.get<ServiceInfo[]>(
      `${this.basePath}/${serverId}/services`,
    );
  }

  controlService(
    serverId: string,
    serviceName: string,
    action: 'start' | 'stop' | 'restart',
  ): Observable<ServiceActionResult> {
    return this.api.post<ServiceActionResult>(
      `${this.basePath}/${serverId}/services/${encodeURIComponent(serviceName)}/${action}`,
      {},
    );
  }

  getContainers(serverId: string): Observable<ContainerInfo[]> {
    return this.api.get<ContainerInfo[]>(
      `${this.basePath}/${serverId}/docker/containers`,
    );
  }

  controlContainer(
    serverId: string,
    containerId: string,
    action: 'start' | 'stop' | 'restart',
  ): Observable<ContainerActionResult> {
    return this.api.post<ContainerActionResult>(
      `${this.basePath}/${serverId}/docker/containers/${encodeURIComponent(containerId)}/${action}`,
      {},
    );
  }

  getContainerLogs(
    serverId: string,
    containerId: string,
    tail = 1000,
  ): Observable<ContainerActionResult> {
    let params = new HttpParams().set('tail', tail.toString());
    return this.api.get<ContainerActionResult>(
      `${this.basePath}/${serverId}/docker/containers/${encodeURIComponent(containerId)}/logs`,
      params,
    );
  }

  pruneDockerImages(serverId: string): Observable<ContainerActionResult> {
    return this.api.post<ContainerActionResult>(
      `${this.basePath}/${serverId}/docker/images/prune`,
      {},
    );
  }

  getMetricsRange(
    serverId: string,
  ): Observable<MetricsRangeResponse> {
    return this.api.get<MetricsRangeResponse>(
      `${this.basePath}/${serverId}/metrics-range`,
    );
  }

  getHistoricalMetrics(
    serverId: string,
    from: string,
    to: string,
    intervalMinutes = 5,
  ): Observable<HistoricalMetricsResponse> {
    const params = new HttpParams()
      .set('from', from)
      .set('to', to)
      .set('intervalMinutes', intervalMinutes.toString());
    return this.api.get<HistoricalMetricsResponse>(
      `${this.basePath}/${serverId}/historical-metrics`,
      params,
    );
  }
}
