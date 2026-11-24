import { Injectable } from '@angular/core';
import { Observable } from 'rxjs';
import { ApiService } from './api.service';
import { HttpParams } from '@angular/common/http';
import {
  UserLicense,
  LicenseResponse,
  CreateLicenseDto,
  PauseLicenseDto,
  AdminClusterDetail,
  IssueLicenseToServerDto,
  CustomerListResponse,
  AdminServerRow,
  AdminServerSortKey,
  AdminServerSortOrder,
  ServerLicenseAssignment,
  CancelLicenseDto,
  ServerDiskUsage,
} from '../models/platform-admin.model';
import {
  GeoBlock,
  CreateGeoBlockDto,
  GlobalGeoBlock,
} from '../models/geo-block.model';

@Injectable({ providedIn: 'root' })
export class PlatformAdminService {
  private readonly api: ApiService;
  private readonly basePath = '/api/platform-admin';

  constructor(api: ApiService) {
    this.api = api;
  }

  getUsers(): Observable<UserLicense[]> {
    return this.api.get<UserLicense[]>(`${this.basePath}/users`);
  }

  getCustomers(params: {
    page: number;
    pageSize: number;
    search?: string;
    sortField?: string;
    sortOrder?: string;
    from?: string;
    to?: string;
    includeDeleted?: boolean;
  }): Observable<CustomerListResponse> {
    let httpParams = new HttpParams()
      .set('page', params.page.toString())
      .set('pageSize', params.pageSize.toString());
    if (params.search) {
      httpParams = httpParams.set('search', params.search);
    }
    if (params.sortField) {
      httpParams = httpParams.set('sortField', params.sortField);
    }
    if (params.sortOrder) {
      httpParams = httpParams.set('sortOrder', params.sortOrder);
    }
    if (params.from) {
      httpParams = httpParams.set('from', params.from);
    }
    if (params.to) {
      httpParams = httpParams.set('to', params.to);
    }
    if (params.includeDeleted) {
      httpParams = httpParams.set('includeDeleted', 'true');
    }
    return this.api.get<CustomerListResponse>(
      `${this.basePath}/customers`,
      httpParams,
    );
  }

  blockCustomer(customerId: string): Observable<void> {
    return this.api.post<void>(
      `${this.basePath}/customers/${customerId}/block`,
      {},
    );
  }

  unblockCustomer(customerId: string): Observable<void> {
    return this.api.post<void>(
      `${this.basePath}/customers/${customerId}/unblock`,
      {},
    );
  }

  deleteCustomer(customerId: string): Observable<void> {
    return this.api.delete<void>(
      `${this.basePath}/customers/${customerId}`,
    );
  }

  getGeoBlocks(userId: string): Observable<GeoBlock[]> {
    return this.api.get<GeoBlock[]>(
      `${this.basePath}/geo-blocks/user/${userId}`,
    );
  }

  createGeoBlock(dto: CreateGeoBlockDto): Observable<GeoBlock> {
    return this.api.post<GeoBlock>(
      `${this.basePath}/geo-blocks/by-user`,
      dto,
    );
  }

  deleteGeoBlock(id: string): Observable<void> {
    return this.api.delete<void>(`${this.basePath}/geo-blocks/${id}`);
  }

  // ── Global geo-blocks ──

  getGlobalGeoBlocks(): Observable<GlobalGeoBlock[]> {
    return this.api.get<GlobalGeoBlock[]>(
      `${this.basePath}/global-geo-blocks`,
    );
  }

  createGlobalGeoBlock(
    level: string,
    code: string,
    blockType: string,
  ): Observable<GlobalGeoBlock> {
    return this.api.post<GlobalGeoBlock>(
      `${this.basePath}/global-geo-blocks`,
      { level, code, blockType },
    );
  }

  deleteGlobalGeoBlock(id: string): Observable<void> {
    return this.api.delete<void>(
      `${this.basePath}/global-geo-blocks/${id}`,
    );
  }

  // ── License management ──

  getClusters(ownerId?: string): Observable<AdminClusterDetail[]> {
    let params: HttpParams | undefined;
    if (ownerId) {
      params = new HttpParams().set('ownerId', ownerId);
    }
    return this.api.get<AdminClusterDetail[]>(
      `${this.basePath}/clusters`,
      params,
    );
  }

  getLicenses(customerId: string): Observable<LicenseResponse[]> {
    return this.api.get<LicenseResponse[]>(
      `${this.basePath}/customers/${customerId}/licenses`,
    );
  }

  createLicense(dto: CreateLicenseDto): Observable<LicenseResponse> {
    return this.api.post<LicenseResponse>(
      `${this.basePath}/licenses`,
      dto,
    );
  }

  pauseLicense(
    licenseId: string,
    dto: PauseLicenseDto,
  ): Observable<LicenseResponse> {
    return this.api.put<LicenseResponse>(
      `${this.basePath}/licenses/${licenseId}/pause`,
      dto,
    );
  }

  unpauseLicense(licenseId: string): Observable<LicenseResponse> {
    return this.api.put<LicenseResponse>(
      `${this.basePath}/licenses/${licenseId}/unpause`,
      {},
    );
  }

  deleteLicense(licenseId: string): Observable<void> {
    return this.api.delete<void>(
      `${this.basePath}/licenses/${licenseId}`,
    );
  }

  issueLicenseToServer(
    serverId: string,
    dto: IssueLicenseToServerDto,
  ): Observable<LicenseResponse> {
    return this.api.post<LicenseResponse>(
      `${this.basePath}/servers/${serverId}/issue-license`,
      dto,
    );
  }

  updateUserRole(
    userId: string,
    isPlatformAdmin: boolean,
  ): Observable<unknown> {
    return this.api.put(
      `${this.basePath}/users/${userId}/role`,
      { isPlatformAdmin },
    );
  }

  // ── Admin servers ──

  getAdminServers(
    ownerId?: string,
    clusterId?: string,
    sort?: AdminServerSortKey,
    order?: AdminServerSortOrder,
  ): Observable<AdminServerRow[]> {
    let params = new HttpParams();
    if (ownerId) params = params.set('ownerId', ownerId);
    if (clusterId) params = params.set('clusterId', clusterId);
    // no sort => no params: the backend default (by server name) applies
    if (sort) params = params.set('sort', sort);
    if (order) params = params.set('order', order);
    return this.api.get<AdminServerRow[]>(
      `${this.basePath}/servers`,
      params,
    );
  }

  blockServer(serverId: string): Observable<void> {
    return this.api.put<void>(
      `${this.basePath}/servers/${serverId}/block`,
      {},
    );
  }

  unblockServer(serverId: string): Observable<void> {
    return this.api.put<void>(
      `${this.basePath}/servers/${serverId}/unblock`,
      {},
    );
  }

  setIpStickMode(
    serverId: string,
    enabled: boolean,
  ): Observable<void> {
    return this.api.put<void>(
      `${this.basePath}/servers/${serverId}/ip-stick-mode`,
      { enabled },
    );
  }

  getServerLicenseAssignments(
    serverId: string,
  ): Observable<ServerLicenseAssignment[]> {
    return this.api.get<ServerLicenseAssignment[]>(
      `${this.basePath}/servers/${serverId}/license-assignments`,
    );
  }

  cancelLicense(
    licenseId: string,
    dto: CancelLicenseDto,
  ): Observable<LicenseResponse> {
    return this.api.put<LicenseResponse>(
      `${this.basePath}/licenses/${licenseId}/cancel`,
      dto,
    );
  }

  // ── Disk usage & cleanup ──

  getServerDiskUsage(): Observable<ServerDiskUsage[]> {
    return this.api.get<ServerDiskUsage[]>(
      `${this.basePath}/servers/disk-usage`,
    );
  }

  clearServerMetrics(serverId: string): Observable<void> {
    return this.api.post<void>(
      `${this.basePath}/servers/${serverId}/clear-metrics`,
      {},
    );
  }

  vacuumMetrics(): Observable<void> {
    return this.api.post<void>(
      `${this.basePath}/vacuum-metrics`,
      {},
    );
  }
}
