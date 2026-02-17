import { Injectable } from '@angular/core';
import { Observable } from 'rxjs';
import { ApiService } from './api.service';
import { Incident, IncidentEvent } from '../models/incident.model';

@Injectable({ providedIn: 'root' })
export class IncidentService {
  private readonly api: ApiService;
  private readonly basePath = '/api/incidents';

  constructor(api: ApiService) {
    this.api = api;
  }

  getByCluster(clusterId: string): Observable<Incident[]> {
    return this.api.get<Incident[]>(`${this.basePath}/cluster/${clusterId}`);
  }

  getById(id: string): Observable<Incident> {
    return this.api.get<Incident>(`${this.basePath}/${id}`);
  }

  getEvents(id: string): Observable<IncidentEvent[]> {
    return this.api.get<IncidentEvent[]>(`${this.basePath}/${id}/events`);
  }
}
