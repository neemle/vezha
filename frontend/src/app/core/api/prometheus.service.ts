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

  getMetrics(userId: string): Observable<string> {
    return this.http.get(`${this.basePath}/user/${userId}`, {
      responseType: 'text',
    });
  }
}
