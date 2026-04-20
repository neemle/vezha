import { Injectable } from '@angular/core';
import { HttpParams } from '@angular/common/http';
import { Observable } from 'rxjs';
import { ApiService } from './api.service';
import {
  Server,
  OtpResponse,
  UpdateServerDto,
  PauseServerDto,
  UpgradeAgentResponse,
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
import {
  ForensicFetchChunk,
  ForensicStartResponse,
  ForensicStatusResponse,
} from '../models/web-forensics.model';

@Injectable({ providedIn: 'root' })
export class ServerService {
  private readonly api: ApiService;

  constructor(api: ApiService) {
    this.api = api;
  }

  private basePath(clusterId: string, serverId?: string): string {
    const base = `/api/clusters/${clusterId}/servers`;
    return serverId ? `${base}/${serverId}` : base;
  }

  getByCluster(clusterId: string, search?: string): Observable<Server[]> {
    let params = new HttpParams();
    if (search) {
      params = params.set('search', search);
    }
    return this.api.get<Server[]>(this.basePath(clusterId), params);
  }

  getById(clusterId: string, id: string): Observable<Server> {
    return this.api.get<Server>(this.basePath(clusterId, id));
  }

  update(clusterId: string, id: string, dto: UpdateServerDto): Observable<Server> {
    return this.api.put<Server>(this.basePath(clusterId, id), dto);
  }

  togglePause(clusterId: string, id: string, dto: PauseServerDto): Observable<Server> {
    return this.api.put<Server>(`${this.basePath(clusterId, id)}/pause`, dto);
  }

  upgradeAgent(clusterId: string, id: string): Observable<UpgradeAgentResponse> {
    return this.api.post<UpgradeAgentResponse>(
      `${this.basePath(clusterId, id)}/upgrade`,
      {},
    );
  }

  delete(clusterId: string, id: string): Observable<void> {
    return this.api.delete<void>(this.basePath(clusterId, id));
  }

  generateJoinOtp(clusterId: string): Observable<OtpResponse> {
    return this.api.post<OtpResponse>(
      `${this.basePath(clusterId)}/generate-otp`,
      {},
    );
  }

  generateReconnectOtp(clusterId: string, serverId: string): Observable<OtpResponse> {
    return this.api.post<OtpResponse>(
      `${this.basePath(clusterId, serverId)}/reconnect-otp`,
      {},
    );
  }

  getLicenseAssignments(
    clusterId: string,
    serverId: string,
  ): Observable<ServerLicenseAssignment[]> {
    return this.api.get<ServerLicenseAssignment[]>(
      `${this.basePath(clusterId, serverId)}/license-assignments`,
    );
  }

  assignLicense(
    clusterId: string,
    serverId: string,
    licenseId: string,
  ): Observable<ServerLicenseAssignment> {
    return this.api.post<ServerLicenseAssignment>(
      `${this.basePath(clusterId, serverId)}/license-assignments`,
      { licenseId },
    );
  }

  getLicenseLog(
    clusterId: string,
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
      `${this.basePath(clusterId, serverId)}/license-log`,
      params,
    );
  }

  getServices(clusterId: string, serverId: string): Observable<ServiceInfo[]> {
    return this.api.get<ServiceInfo[]>(
      `${this.basePath(clusterId, serverId)}/services`,
    );
  }

  controlService(
    clusterId: string,
    serverId: string,
    serviceName: string,
    action: 'start' | 'stop' | 'restart',
  ): Observable<ServiceActionResult> {
    return this.api.post<ServiceActionResult>(
      `${this.basePath(clusterId, serverId)}/services/${encodeURIComponent(serviceName)}/${action}`,
      {},
    );
  }

  getContainers(clusterId: string, serverId: string): Observable<ContainerInfo[]> {
    return this.api.get<ContainerInfo[]>(
      `${this.basePath(clusterId, serverId)}/docker/containers`,
    );
  }

  controlContainer(
    clusterId: string,
    serverId: string,
    containerId: string,
    action: 'start' | 'stop' | 'restart',
  ): Observable<ContainerActionResult> {
    return this.api.post<ContainerActionResult>(
      `${this.basePath(clusterId, serverId)}/docker/containers/${encodeURIComponent(containerId)}/${action}`,
      {},
    );
  }

  getContainerLogs(
    clusterId: string,
    serverId: string,
    containerId: string,
    tail = 1000,
  ): Observable<ContainerActionResult> {
    let params = new HttpParams().set('tail', tail.toString());
    return this.api.get<ContainerActionResult>(
      `${this.basePath(clusterId, serverId)}/docker/containers/${encodeURIComponent(containerId)}/logs`,
      params,
    );
  }

  pruneDockerImages(clusterId: string, serverId: string): Observable<ContainerActionResult> {
    return this.api.post<ContainerActionResult>(
      `${this.basePath(clusterId, serverId)}/docker/images/prune`,
      {},
    );
  }

  startForensicReport(
    clusterId: string,
    serverId: string,
    days = 7,
  ): Observable<ForensicStartResponse> {
    return this.api.post<ForensicStartResponse>(
      `${this.basePath(clusterId, serverId)}/web-stats/forensic-report`,
      { days },
    );
  }

  getForensicReportStatus(
    clusterId: string,
    serverId: string,
    reportId: string,
  ): Observable<ForensicStatusResponse> {
    return this.api.get<ForensicStatusResponse>(
      `${this.basePath(clusterId, serverId)}/web-stats/forensic-report/${encodeURIComponent(reportId)}`,
    );
  }

  fetchForensicReportChunk(
    clusterId: string,
    serverId: string,
    reportId: string,
    offset: number,
    maxBytes: number,
  ): Observable<ForensicFetchChunk> {
    const params = new HttpParams()
      .set('offset', offset.toString())
      .set('maxBytes', maxBytes.toString());
    return this.api.get<ForensicFetchChunk>(
      `${this.basePath(clusterId, serverId)}/web-stats/forensic-report/${encodeURIComponent(reportId)}/chunk`,
      params,
    );
  }

  deleteForensicReport(
    clusterId: string,
    serverId: string,
    reportId: string,
  ): Observable<{ ok: boolean }> {
    return this.api.delete<{ ok: boolean }>(
      `${this.basePath(clusterId, serverId)}/web-stats/forensic-report/${encodeURIComponent(reportId)}`,
    );
  }

  getMetricsRange(
    clusterId: string,
    serverId: string,
  ): Observable<MetricsRangeResponse> {
    return this.api.get<MetricsRangeResponse>(
      `${this.basePath(clusterId, serverId)}/metrics-range`,
    );
  }

  getHistoricalMetrics(
    clusterId: string,
    serverId: string,
    intervalMinutes = 5,
    from?: string,
    to?: string,
  ): Observable<HistoricalMetricsResponse> {
    let params = new HttpParams()
      .set('intervalMinutes', intervalMinutes.toString());
    if (from) {
      params = params.set('from', from);
    }
    if (to) {
      params = params.set('to', to);
    }
    return this.api.get<HistoricalMetricsResponse>(
      `${this.basePath(clusterId, serverId)}/historical-metrics`,
      params,
    );
  }
}
