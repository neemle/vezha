import { Component, inject, signal, OnDestroy, OnInit } from '@angular/core';
import { NzCardModule } from 'ng-zorro-antd/card';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzStatisticModule } from 'ng-zorro-antd/statistic';
import { NzGridModule } from 'ng-zorro-antd/grid';
import { NzTagModule } from 'ng-zorro-antd/tag';
import { TranslateModule } from '@ngx-translate/core';
import { KeyValuePipe } from '@angular/common';
import { WebSocketService, WebSocketConnection } from '../../core/services/websocket.service';
import { AdminDashboardSnapshot } from '../../core/models/admin-dashboard.model';

@Component({
  selector: 'app-admin-dashboard',
  standalone: true,
  imports: [
    NzCardModule,
    NzIconModule,
    NzStatisticModule,
    NzGridModule,
    NzTagModule,
    TranslateModule,
    KeyValuePipe,
  ],
  templateUrl: './admin-dashboard.component.html',
  styleUrl: './admin-dashboard.component.scss',
})
export class AdminDashboardComponent implements OnInit, OnDestroy {
  private readonly wsService = inject(WebSocketService);
  private connection: WebSocketConnection | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;

  readonly snapshot = signal<AdminDashboardSnapshot | null>(null);
  readonly connected = signal(false);

  ngOnInit(): void {
    this.connect();
  }

  ngOnDestroy(): void {
    this.cleanup();
  }

  private connect(): void {
    this.connection = this.wsService.connect('/api/platform-admin/dashboard');
    const ws = this.connection.ws;

    ws.onopen = () => {
      this.connected.set(true);
    };

    ws.onmessage = (event: MessageEvent) => {
      const data = JSON.parse(event.data as string) as AdminDashboardSnapshot;
      this.snapshot.set(data);
    };

    ws.onclose = () => {
      this.connected.set(false);
      this.scheduleReconnect();
    };

    ws.onerror = () => {
      this.connected.set(false);
    };
  }

  private scheduleReconnect(): void {
    if (this.reconnectTimer !== null) return;
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      this.connect();
    }, 3000);
  }

  private cleanup(): void {
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    this.connection?.close();
    this.connection = null;
  }
}
