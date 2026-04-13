import {
  Component,
  inject,
  signal,
  OnInit,
  OnDestroy,
  input,
  NgZone,
} from '@angular/core';
import { NzCardModule } from 'ng-zorro-antd/card';
import { NzButtonModule } from 'ng-zorro-antd/button';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzTagModule } from 'ng-zorro-antd/tag';
import { NzTableModule } from 'ng-zorro-antd/table';
import { NzGridModule } from 'ng-zorro-antd/grid';
import { HttpErrorResponse } from '@angular/common/http';
import { TranslateModule } from '@ngx-translate/core';
import { DecimalPipe } from '@angular/common';
import { LoadingSpinnerComponent } from '../../shared/components';
import { EmptyStateComponent } from '../../shared/components';
import { ServerService } from '../../core/api/server.service';
import { AuthService } from '../../core/auth/auth.service';
import { Server } from '../../core/models/server.model';

interface WebTopUrl {
  path: string;
  count: number;
  avgTimeMs: number;
  bytes: number;
  status: number;
}

interface WebStatsEntry {
  serverType: string;
  vhost: string;
  requestsPerMin: number;
  status2xx: number;
  status3xx: number;
  status4xx: number;
  status5xx: number;
  avgResponseTimeMs: number;
  bytesSent: number;
  topByCount: WebTopUrl[];
  topByTime: WebTopUrl[];
}

@Component({
  selector: 'app-web-stats',
  standalone: true,
  imports: [
    NzCardModule,
    NzButtonModule,
    NzIconModule,
    NzTagModule,
    NzTableModule,
    NzGridModule,
    TranslateModule,
    DecimalPipe,
    LoadingSpinnerComponent,
    EmptyStateComponent,
  ],
  templateUrl: './web-stats.component.html',
  styleUrl: './web-stats.component.scss',
})
export class WebStatsComponent implements OnInit, OnDestroy {
  private readonly serverService = inject(ServerService);
  private readonly authService = inject(AuthService);
  private readonly zone = inject(NgZone);

  readonly clusterId = input.required<string>();
  readonly serverId = input.required<string>();

  readonly server = signal<Server | null>(null);
  readonly loading = signal(false);
  readonly errorMessage = signal('');
  readonly licenseError = signal(false);
  readonly connected = signal(false);
  readonly webStats = signal<WebStatsEntry[]>([]);

  private eventSource: EventSource | null = null;

  ngOnInit(): void {
    this.loadServer();
  }

  ngOnDestroy(): void {
    if (this.eventSource) {
      this.eventSource.onopen = null;
      this.eventSource.onmessage = null;
      this.eventSource.onerror = null;
      this.eventSource.close();
      this.eventSource = null;
    }
  }

  get currentStats(): WebStatsEntry | null {
    const ws = this.webStats();
    return ws.length > 0 ? ws[0] : null;
  }

  get errorRate(): number {
    const s = this.currentStats;
    if (!s || s.requestsPerMin === 0) return 0;
    return ((s.status4xx + s.status5xx) / s.requestsPerMin) * 100;
  }

  statusColor(status: number): string {
    if (status >= 200 && status < 300) return 'green';
    if (status >= 300 && status < 400) return 'blue';
    if (status >= 400 && status < 500) return 'orange';
    if (status >= 500) return 'red';
    return 'default';
  }

  formatBytes(bytes: number): string {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
    return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  }

  private loadServer(): void {
    this.loading.set(true);
    this.errorMessage.set('');

    this.serverService
      .getById(this.clusterId(), this.serverId())
      .subscribe({
        next: (server) => {
          this.server.set(server);
          this.loading.set(false);
          this.connectSSE();
        },
        error: (err: unknown) => {
          this.loading.set(false);
          if (err instanceof HttpErrorResponse) {
            this.errorMessage.set(`Failed to load server: ${err.statusText}`);
          } else {
            this.errorMessage.set('Failed to load server.');
          }
        },
      });
  }

  private connectSSE(): void {
    const token = this.authService.getAccessToken();
    if (!token) return;

    const base = `/api/clusters/${this.clusterId()}/servers/${this.serverId()}/live-telemetry`;
    const url = `${base}?includeWebStats=true&token=${encodeURIComponent(token)}`;
    this.eventSource = new EventSource(url);

    this.eventSource.onopen = () => {
      this.zone.run(() => this.connected.set(true));
    };

    this.eventSource.onmessage = (event: MessageEvent) => {
      const data = JSON.parse(event.data as string) as {
        webStats?: WebStatsEntry[];
      };
      if (data.webStats) {
        this.zone.run(() => this.webStats.set(data.webStats!));
      }
    };

    this.eventSource.onerror = () => {
      this.zone.run(() => {
        this.connected.set(false);
        if (this.eventSource?.readyState === EventSource.CLOSED) {
          this.licenseError.set(true);
        }
      });
    };
  }
}
