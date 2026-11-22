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
import { ClosedStreamExplainer } from '../../core/services/closed-stream-explainer';
import { Server } from '../../core/models/server.model';

interface OffenderIp {
  ip: string;
  count4xx: number;
  count5xx: number;
  total: number;
  errorRatePct: number;
  lastSeen: string | null;
}

interface StreamWebEntry {
  serverType: string;
  containerKey: string;
  containerName: string;
  format: string;
  requestsPerMin: number;
  status2xx: number;
  status3xx: number;
  status4xx: number;
  status5xx: number;
  errorRatePct: number;
  topOffenders: OffenderIp[];
  offenderCount: number;
  worstErrorRatePct: number;
}

@Component({
  selector: 'app-stream-web',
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
  templateUrl: './stream-web.component.html',
  styleUrl: './stream-web.component.scss',
})
export class StreamWebComponent implements OnInit, OnDestroy {
  private readonly serverService = inject(ServerService);
  private readonly zone = inject(NgZone);

  readonly clusterId = input.required<string>();
  readonly serverId = input.required<string>();

  readonly server = signal<Server | null>(null);
  readonly loading = signal(false);
  readonly errorMessage = signal('');
  readonly licenseError = signal(false);
  /** VEZHA-221: the live stream was refused because access to the server was revoked. */
  readonly accessRevoked = signal(false);
  private readonly closedStream = new ClosedStreamExplainer();
  readonly connected = signal(false);
  readonly streamWeb = signal<StreamWebEntry[]>([]);

  private eventSource: EventSource | null = null;

  ngOnInit(): void {
    this.loadServer();
  }

  ngOnDestroy(): void {
    this.closedStream.destroy();
    if (this.eventSource) {
      this.eventSource.onopen = null;
      this.eventSource.onmessage = null;
      this.eventSource.onerror = null;
      this.eventSource.close();
      this.eventSource = null;
    }
  }

  trackEntry(_i: number, e: StreamWebEntry): string {
    return `${e.serverType}:${e.containerKey}`;
  }

  trackOffender(_i: number, o: OffenderIp): string {
    return o.ip;
  }

  severityColor(rate: number): string {
    if (rate >= 50) return 'red';
    if (rate >= 20) return 'orange';
    if (rate >= 5) return 'gold';
    return 'green';
  }

  shortTime(iso: string | null): string {
    if (!iso) return '';
    return iso.replace('T', ' ').slice(0, 19);
  }

  private loadServer(): void {
    this.loading.set(true);
    this.errorMessage.set('');

    this.serverService.getById(this.clusterId(), this.serverId()).subscribe({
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
    if (typeof EventSource === 'undefined') return;
    const base = `/api/clusters/${this.clusterId()}/servers/${this.serverId()}/live-telemetry`;
    const url = `${base}?includeStreamWeb=true`;
    this.eventSource = new EventSource(url, { withCredentials: true });

    this.eventSource.onopen = () => {
      this.zone.run(() => this.connected.set(true));
    };

    this.eventSource.onmessage = (event: MessageEvent) => {
      const data = JSON.parse(event.data as string) as {
        streamWeb?: StreamWebEntry[];
      };
      if (data.streamWeb) {
        this.zone.run(() => this.streamWeb.set(data.streamWeb!));
      }
    };

    this.eventSource.onerror = () => {
      this.zone.run(() => {
        this.connected.set(false);
        if (this.eventSource?.readyState === EventSource.CLOSED) {
          void this.explainClosedStream();
        }
      });
    };
  }

  /**
   * VEZHA-221: the EventSource ended CLOSED. Ask the server's detail route
   * once whether access was revoked; anything else keeps the licence message.
   */
  private async explainClosedStream(): Promise<void> {
    const verdict = await this.closedStream.explain(this.clusterId(), this.serverId());
    if (verdict === null) return;
    this.zone.run(() => {
      if (verdict === 'revoked') this.accessRevoked.set(true);
      else this.licenseError.set(true);
    });
  }
}
