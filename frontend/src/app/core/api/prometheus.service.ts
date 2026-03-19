import { Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable } from 'rxjs';

@Injectable({ providedIn: 'root' })
export class PrometheusService {
  private readonly http: HttpClient;
  private readonly basePath = '/api/prometheus';

  constructor(http: HttpClient) {
    this.http = http;
  }

  getMetrics(userId: string, minutes = 5): Observable<string> {
    return this.http.get(`${this.basePath}/user/${userId}?minutes=${minutes}`, {
      responseType: 'text',
    });
  }

  getServerMetrics(serverId: string, minutes = 5): Observable<string> {
    return this.http.get(`${this.basePath}/server/${serverId}?minutes=${minutes}`, {
      responseType: 'text',
    });
  }
}
