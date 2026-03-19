import {
  Component,
  inject,
  signal,
  OnInit,
  OnDestroy,
  input,
  ElementRef,
  AfterViewInit,
  viewChild,
} from '@angular/core';
import { NzCardModule } from 'ng-zorro-antd/card';
import { NzTagModule } from 'ng-zorro-antd/tag';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { HttpErrorResponse } from '@angular/common/http';
import { TranslateModule } from '@ngx-translate/core';
import { Terminal } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import { LoadingSpinnerComponent } from '../../shared/components';
import { ServerService } from '../../core/api/server.service';
import { WebSocketService, WebSocketConnection } from '../../core/services/websocket.service';
import { Server } from '../../core/models/server.model';

@Component({
  selector: 'app-container-exec',
  standalone: true,
  imports: [NzCardModule, NzTagModule, NzIconModule, TranslateModule, LoadingSpinnerComponent],
  templateUrl: './container-exec.component.html',
  styleUrl: './container-exec.component.scss',
})
export class ContainerExecComponent implements OnInit, AfterViewInit, OnDestroy {
  private readonly serverService = inject(ServerService);
  private readonly wsService = inject(WebSocketService);

  readonly clusterId = input.required<string>();
  readonly serverId = input.required<string>();
  readonly containerId = input.required<string>();
  readonly terminalContainer = viewChild<ElementRef<HTMLElement>>('terminalContainer');

  readonly server = signal<Server | null>(null);
  readonly loading = signal(false);
  readonly errorMessage = signal('');
  readonly connected = signal(false);

  private terminal: Terminal | null = null;
  private fitAddon: FitAddon | null = null;
  private wsConn: WebSocketConnection | null = null;
  private resizeObserver: ResizeObserver | null = null;

  ngOnInit(): void {
    this.loadServer();
  }

  ngAfterViewInit(): void {
    // Terminal init happens after server load
  }

  ngOnDestroy(): void {
    this.resizeObserver?.disconnect();
    this.wsConn?.close();
    this.terminal?.dispose();
  }

  private loadServer(): void {
    this.loading.set(true);
    this.errorMessage.set('');

    this.serverService.getById(this.clusterId(), this.serverId()).subscribe({
      next: (server) => {
        this.server.set(server);
        this.loading.set(false);
        setTimeout(() => this.initTerminal(), 0);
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

  private initTerminal(): void {
    const container = this.terminalContainer()?.nativeElement;
    if (!container) return;

    this.terminal = new Terminal({
      cursorBlink: true,
      fontSize: 14,
      fontFamily: "'Courier New', monospace",
      theme: {
        background: '#1e1e1e',
        foreground: '#d4d4d4',
        cursor: '#d4d4d4',
        selectionBackground: '#264f78',
      },
    });

    this.fitAddon = new FitAddon();
    this.terminal.loadAddon(this.fitAddon);
    this.terminal.open(container);
    this.fitAddon.fit();

    const wsPath = `/api/clusters/${this.clusterId()}/servers/${this.serverId()}/docker/containers/${this.containerId()}/exec`;
    this.wsConn = this.wsService.connect(wsPath);
    const ws = this.wsConn.ws;

    ws.onopen = () => {
      this.connected.set(true);
      this.sendResize();
    };

    ws.onmessage = (event: MessageEvent) => {
      const data = new Uint8Array(event.data as ArrayBuffer);
      this.terminal?.write(data);
    };

    ws.onclose = () => {
      this.connected.set(false);
      this.terminal?.write('\r\n\x1b[31m--- Session ended ---\x1b[0m\r\n');
    };

    ws.onerror = () => {
      this.connected.set(false);
    };

    this.terminal.onData((data: string) => {
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(new TextEncoder().encode(data));
      }
    });

    this.resizeObserver = new ResizeObserver(() => {
      this.fitAddon?.fit();
      this.sendResize();
    });
    this.resizeObserver.observe(container);
  }

  private sendResize(): void {
    if (!this.terminal || !this.wsConn || this.wsConn.ws.readyState !== WebSocket.OPEN) return;
    const payload = JSON.stringify({
      action: 'resize',
      rows: this.terminal.rows,
      cols: this.terminal.cols,
    });
    this.wsConn.ws.send(new TextEncoder().encode(payload));
  }
}
