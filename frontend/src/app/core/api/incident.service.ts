import { Injectable } from '@angular/core';
import { Observable } from 'rxjs';
import { ApiService } from './api.service';
import {
  Incident,
  IncidentEvent,
  IncidentListResponse,
  IncidentMetricSnapshot,
  ClusterStats,
} from '../models/incident.model';

@Injectable({ providedIn: 'root' })
export class IncidentService {
  private readonly api: ApiService;

  constructor(api: ApiService) {
    this.api = api;
  }

  getByCluster(
    clusterId: string,
    page = 1,
    pageSize = 20,
  ): Observable<IncidentListResponse> {
    return this.api.get<IncidentListResponse>(
      `/api/clusters/${clusterId}/incidents?page=${page}&pageSize=${pageSize}`,
    );
  }

  getById(clusterId: string, id: string): Observable<Incident> {
    return this.api.get<Incident>(
      `/api/clusters/${clusterId}/incidents/${id}`,
    );
  }

  getEvents(clusterId: string, id: string): Observable<IncidentEvent[]> {
    return this.api.get<IncidentEvent[]>(
      `/api/clusters/${clusterId}/incidents/${id}/events`,
    );
  }

  acknowledge(clusterId: string, id: string): Observable<Incident> {
    return this.api.post<Incident>(
      `/api/clusters/${clusterId}/incidents/${id}/acknowledge`,
      {},
    );
  }

  getMetricSnapshots(
    clusterId: string,
    incidentId: string,
  ): Observable<IncidentMetricSnapshot[]> {
    return this.api.get<IncidentMetricSnapshot[]>(
      `/api/clusters/${clusterId}/incidents/${incidentId}/metrics`,
    );
  }

  getClusterStats(clusterId: string): Observable<ClusterStats> {
    return this.api.get<ClusterStats>(
      `/api/clusters/${clusterId}/stats`,
    );
  }
}
