import { Injectable } from '@angular/core';
import { HttpParams } from '@angular/common/http';
import { Observable } from 'rxjs';
import { ApiService } from './api.service';
import {
  Cluster,
  CreateClusterDto,
  UpdateClusterDto,
  AddClusterMemberDto,
  UpdateClusterInvitationDto,
  UpdateClusterMemberDto,
  ClusterMember,
  ClusterInvitation,
} from '../models/cluster.model';

@Injectable({ providedIn: 'root' })
export class ClusterService {
  private readonly api: ApiService;
  private readonly basePath = '/api/clusters';

  constructor(api: ApiService) {
    this.api = api;
  }

  getAll(search?: string): Observable<Cluster[]> {
    let params = new HttpParams();
    if (search) {
      params = params.set('search', search);
    }
    return this.api.get<Cluster[]>(this.basePath, params);
  }

  getById(id: string): Observable<Cluster> {
    return this.api.get<Cluster>(`${this.basePath}/${id}`);
  }

  create(dto: CreateClusterDto): Observable<Cluster> {
    return this.api.post<Cluster>(this.basePath, dto);
  }

  update(id: string, dto: UpdateClusterDto): Observable<Cluster> {
    return this.api.put<Cluster>(`${this.basePath}/${id}`, dto);
  }

  delete(id: string): Observable<void> {
    return this.api.delete<void>(`${this.basePath}/${id}`);
  }

  addMember(clusterId: string, dto: AddClusterMemberDto): Observable<void> {
    return this.api.post<void>(`${this.basePath}/${clusterId}/members`, dto);
  }

  updateMemberRole(
    clusterId: string,
    userId: string,
    dto: UpdateClusterMemberDto,
  ): Observable<ClusterMember> {
    return this.api.put<ClusterMember>(
      `${this.basePath}/${clusterId}/members/${userId}`,
      dto,
    );
  }

  removeMember(clusterId: string, userId: string): Observable<void> {
    return this.api.delete<void>(
      `${this.basePath}/${clusterId}/members/${userId}`,
    );
  }

  getMembers(clusterId: string): Observable<ClusterMember[]> {
    return this.api.get<ClusterMember[]>(
      `${this.basePath}/${clusterId}/members`,
    );
  }

  getInvitations(clusterId: string): Observable<ClusterInvitation[]> {
    return this.api.get<ClusterInvitation[]>(
      `${this.basePath}/${clusterId}/invitations`,
    );
  }

  updateInvitationRole(
    clusterId: string,
    invitationId: string,
    dto: UpdateClusterInvitationDto,
  ): Observable<ClusterInvitation> {
    return this.api.put<ClusterInvitation>(
      `${this.basePath}/${clusterId}/invitations/${invitationId}`,
      dto,
    );
  }

  cancelInvitation(clusterId: string, invitationId: string): Observable<void> {
    return this.api.delete<void>(
      `${this.basePath}/${clusterId}/invitations/${invitationId}`,
    );
  }

  getMyRole(
    clusterId: string,
  ): Observable<{ role: string | null; isPlatformAdmin: boolean }> {
    return this.api.get<{ role: string | null; isPlatformAdmin: boolean }>(
      `${this.basePath}/${clusterId}/my-role`,
    );
  }
}
