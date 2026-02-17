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
import { MatCardModule } from '@angular/material/card';
import { MatChipsModule } from '@angular/material/chips';
import { MatIconModule } from '@angular/material/icon';
import { HttpErrorResponse } from '@angular/common/http';
import { Terminal } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import { LoadingSpinnerComponent } from '../../shared/components/loading-spinner.component';
import { ServerService } from '../../core/api/server.service';
import { WebSocketService, WebSocketConnection } from '../../core/services/websocket.service';
import { Server } from '../../core/models/server.model';

@Component({
  selector: 'app-terminal',
  standalone: true,
  imports: [MatCardModule, MatChipsModule, MatIconModule, LoadingSpinnerComponent],
  template: `
    <div class="page-container">
      @if (loading()) {
        <app-loading-spinner message="Loading server..." />
      } @else if (errorMessage()) {
        <div class="error-message">{{ errorMessage() }}</div>
      } @else if (server()) {
        <div class="page-header">
          <h1>Terminal: {{ server()!.name || server()!.hostname }}</h1>
          <mat-chip-set>
            <mat-chip [class.online]="connected()" [class.offline]="!connected()">
              {{ connected() ? 'Connected' : 'Disconnected' }}
            </mat-chip>
          </mat-chip-set>
        </div>
        <mat-card class="terminal-card">
          <mat-card-content>
            <div class="terminal-container" #terminalContainer></div>
          </mat-card-content>
        </mat-card>
      }
    </div>
  `,
  styles: `
    .terminal-card {
      padding: 0;
      overflow: hidden;
    }

    .terminal-container {
      height: calc(100vh - 200px);
      min-height: 400px;
      background: #1e1e1e;
      padding: 4px;
    }

    .online {
      --mdc-chip-label-text-color: #4caf50;
    }

    .offline {
      --mdc-chip-label-text-color: #ff9800;
    }
  `,
})
export class TerminalComponent implements OnInit, AfterViewInit, OnDestroy {
  private readonly serverService = inject(ServerService);
  private readonly wsService = inject(WebSocketService);

  readonly serverId = input.required<string>();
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

    this.serverService.getById(this.serverId()).subscribe({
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
      fontFamily: "'Roboto Mono', 'Courier New', monospace",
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

    // Connect WebSocket
    this.wsConn = this.wsService.connect(`/api/servers/${this.serverId()}/terminal`);
    const ws = this.wsConn.ws;

    ws.onopen = () => {
      this.connected.set(true);
      // Send initial resize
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

    // User input → WebSocket
    this.terminal.onData((data: string) => {
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(new TextEncoder().encode(data));
      }
    });

    // Resize handling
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
