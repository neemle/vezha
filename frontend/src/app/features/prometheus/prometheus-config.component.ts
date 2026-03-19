import { Component, inject, signal, computed, OnInit } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { NzCardModule } from 'ng-zorro-antd/card';
import { NzButtonModule } from 'ng-zorro-antd/button';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzTableModule } from 'ng-zorro-antd/table';
import { NzTagModule } from 'ng-zorro-antd/tag';
import { NzTooltipModule } from 'ng-zorro-antd/tooltip';
import { NzSelectModule } from 'ng-zorro-antd/select';
import { TranslateModule } from '@ngx-translate/core';
import { NzMessageService } from 'ng-zorro-antd/message';
import { HttpErrorResponse } from '@angular/common/http';
import { LoadingSpinnerComponent } from '../../shared/components';
import { PrometheusService } from '../../core/api/prometheus.service';
import { ClusterService } from '../../core/api/cluster.service';
import { ServerService } from '../../core/api/server.service';
import { AuthService } from '../../core/auth/auth.service';
import { Cluster } from '../../core/models/cluster.model';
import { Server } from '../../core/models/server.model';

interface ParsedMetric {
  name: string;
  labels: string;
  value: string;
  help: string;
  type: string;
}

@Component({
  selector: 'app-prometheus-config',
  standalone: true,
  imports: [
    FormsModule,
    NzCardModule,
    NzButtonModule,
    NzIconModule,
    NzTableModule,
    NzTagModule,
    NzTooltipModule,
    NzSelectModule,
    TranslateModule,
    LoadingSpinnerComponent,
  ],
  templateUrl: './prometheus-config.component.html',
  styleUrl: './prometheus-config.component.scss',
})
export class PrometheusConfigComponent implements OnInit {
  private readonly prometheusService = inject(PrometheusService);
  private readonly clusterService = inject(ClusterService);
  private readonly serverService = inject(ServerService);
  private readonly authService = inject(AuthService);
  private readonly message = inject(NzMessageService);

  readonly hostname = window.location.hostname;
  readonly clusters = signal<Cluster[]>([]);
  readonly servers = signal<Server[]>([]);
  readonly selectedClusterId = signal<string | null>(null);
  readonly selectedServerId = signal<string | null>(null);
  readonly selectedMinutes = signal(5);

  readonly metricsLoading = signal(false);
  readonly metricsError = signal('');
  readonly metricsText = signal('');
  readonly metrics = computed(() => this.parseMetrics(this.metricsText()));

  readonly scrapePath = computed(() => {
    const user = this.authService.currentUser();
    const serverId = this.selectedServerId();
    const minutes = this.selectedMinutes();
    if (serverId) {
      return `/api/prometheus/server/${serverId}?minutes=${minutes}`;
    }
    return user
      ? `/api/prometheus/user/${user.id}?minutes=${minutes}`
      : '/api/prometheus/user/...?minutes=5';
  });

  readonly scrapeUrl = computed(() => {
    return window.location.origin + this.scrapePath();
  });

  ngOnInit(): void {
    this.clusterService.getAll().subscribe({
      next: (clusters) => {
        this.clusters.set(clusters);
        if (clusters.length > 0) {
          this.onClusterChange(clusters[0].id);
        }
      },
    });
  }

  onClusterChange(clusterId: string): void {
    this.selectedClusterId.set(clusterId);
    this.selectedServerId.set(null);
    this.servers.set([]);
    this.metricsText.set('');
    this.metricsError.set('');

    this.serverService.getByCluster(clusterId).subscribe({
      next: (servers) => {
        this.servers.set(servers);
        if (servers.length > 0) {
          this.onServerChange(servers[0].id);
        }
      },
    });
  }

  onServerChange(serverId: string): void {
    this.selectedServerId.set(serverId);
    this.testScrape();
  }

  onMinutesChange(minutes: number): void {
    this.selectedMinutes.set(minutes);
    if (this.selectedServerId()) {
      this.testScrape();
    }
  }

  testScrape(): void {
    const serverId = this.selectedServerId();
    const user = this.authService.currentUser();

    if (!serverId && !user) {
      this.metricsError.set('Select a server');
      return;
    }

    this.metricsLoading.set(true);
    this.metricsError.set('');
    this.metricsText.set('');

    const minutes = this.selectedMinutes();
    const obs = serverId
      ? this.prometheusService.getServerMetrics(serverId, minutes)
      : this.prometheusService.getMetrics(user!.id, minutes);

    obs.subscribe({
      next: (text) => {
        this.metricsText.set(text);
        this.metricsLoading.set(false);
      },
      error: (err: unknown) => {
        this.metricsLoading.set(false);
        if (err instanceof HttpErrorResponse) {
          this.metricsError.set(
            `Failed to fetch metrics: ${err.status} ${err.statusText}`,
          );
        } else {
          this.metricsError.set('Failed to fetch metrics.');
        }
      },
    });
  }

  copyUrl(): void {
    navigator.clipboard.writeText(this.scrapeUrl());
    this.message.success('URL copied to clipboard');
  }

  private parseMetrics(text: string): ParsedMetric[] {
    if (!text) return [];

    const lines = text.split('\n');
    const result: ParsedMetric[] = [];
    const helpMap = new Map<string, string>();
    const typeMap = new Map<string, string>();

    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed) continue;

      if (trimmed.startsWith('# HELP ')) {
        const rest = trimmed.substring(7);
        const spaceIdx = rest.indexOf(' ');
        if (spaceIdx > 0) {
          helpMap.set(rest.substring(0, spaceIdx), rest.substring(spaceIdx + 1));
        }
        continue;
      }

      if (trimmed.startsWith('# TYPE ')) {
        const rest = trimmed.substring(7);
        const spaceIdx = rest.indexOf(' ');
        if (spaceIdx > 0) {
          typeMap.set(rest.substring(0, spaceIdx), rest.substring(spaceIdx + 1));
        }
        continue;
      }

      if (trimmed.startsWith('#')) continue;

      const braceOpen = trimmed.indexOf('{');
      let name: string;
      let labels = '';
      let valueStr: string;

      if (braceOpen > 0) {
        name = trimmed.substring(0, braceOpen);
        const braceClose = trimmed.indexOf('}', braceOpen);
        if (braceClose > 0) {
          labels = trimmed.substring(braceOpen + 1, braceClose);
          valueStr = trimmed.substring(braceClose + 1).trim();
        } else {
          continue;
        }
      } else {
        const parts = trimmed.split(/\s+/);
        if (parts.length < 2) continue;
        name = parts[0];
        valueStr = parts[1];
      }

      result.push({
        name,
        labels,
        value: valueStr,
        help: helpMap.get(name) ?? '',
        type: typeMap.get(name) ?? '',
      });
    }

    return result;
  }
}
