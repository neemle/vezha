import { Injectable } from '@angular/core';
import { Observable } from 'rxjs';
import { ApiService } from './api.service';
import { UserLicense } from '../models/platform-admin.model';
import { GeoBlock, CreateGeoBlockDto } from '../models/geo-block.model';
import {
  UpdateLicenseDto,
  SetPlatformPauseDto,
  UpdateIpPolicyDto,
} from '../models/platform-admin.model';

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

  updateLicense(
    userId: string,
    dto: UpdateLicenseDto,
  ): Observable<UserLicense> {
    return this.api.put<UserLicense>(
      `${this.basePath}/users/${userId}/license`,
      dto,
    );
  }

  setPlatformPause(
    userId: string,
    dto: SetPlatformPauseDto,
  ): Observable<UserLicense> {
    return this.api.put<UserLicense>(
      `${this.basePath}/users/${userId}/pause`,
      dto,
    );
  }

  updateIpPolicy(
    userId: string,
    dto: UpdateIpPolicyDto,
  ): Observable<UserLicense> {
    return this.api.put<UserLicense>(
      `${this.basePath}/users/${userId}/ip-policy`,
      dto,
    );
  }

  getGeoBlocks(userId: string): Observable<GeoBlock[]> {
    return this.api.get<GeoBlock[]>(
      `${this.basePath}/geo-blocks/${userId}`,
    );
  }

  createGeoBlock(dto: CreateGeoBlockDto): Observable<GeoBlock> {
    return this.api.post<GeoBlock>(`${this.basePath}/geo-blocks`, dto);
  }

  deleteGeoBlock(id: string): Observable<void> {
    return this.api.delete<void>(`${this.basePath}/geo-blocks/${id}`);
  }
}
