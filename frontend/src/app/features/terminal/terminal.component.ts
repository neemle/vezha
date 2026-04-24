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
  selector: 'app-terminal',
  standalone: true,
  imports: [NzCardModule, NzTagModule, NzIconModule, TranslateModule, LoadingSpinnerComponent],
  templateUrl: './terminal.component.html',
  styleUrl: './terminal.component.scss',
})
export class TerminalComponent implements OnInit, AfterViewInit, OnDestroy {
  private readonly serverService = inject(ServerService);
  private readonly wsService = inject(WebSocketService);

  readonly clusterId = input.required<string>();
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

  /**
   * Auto-reconnect / stale-detection state.
   *
   * Even with the agent's 30 s heartbeat, the WS can wedge — a proxy
   * can silently half-close the TCP, a pod can restart, NATS can
   * hiccup. We track the last inbound frame timestamp and, if nothing
   * arrives for `STALE_THRESHOLD_MS`, we force-close and reconnect.
   *
   * On any close (stale, network error, intentional) we retry with
   * exponential back-off capped at `RECONNECT_MAX_MS`, resetting the
   * counter on a successful `onopen`. The component is torn down on
   * navigation, which cancels everything via `ngOnDestroy`.
   */
  private readonly STALE_THRESHOLD_MS = 75_000; // 2.5 × heartbeat interval
  private readonly WATCHDOG_POLL_MS = 10_000;
  private readonly RECONNECT_BASE_MS = 1_000;
  private readonly RECONNECT_MAX_MS = 10_000;
  private lastRxAt = 0;
  private staleTimer: number | null = null;
  private reconnectTimer: number | null = null;
  private reconnectAttempts = 0;
  private disposed = false;

  ngOnInit(): void {
    this.loadServer();
  }

  ngAfterViewInit(): void {
    // Terminal init happens after server load
  }

  ngOnDestroy(): void {
    this.disposed = true;
    this.cancelStaleWatchdog();
    this.cancelReconnectTimer();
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

    // User input → whatever WebSocket is current. Single listener
    // survives reconnects because xterm owns it for the lifetime of
    // the Terminal instance.
    this.terminal.onData((data: string) => {
      const ws = this.wsConn?.ws;
      if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send(new TextEncoder().encode(data));
      }
    });

    // Resize handling
    this.resizeObserver = new ResizeObserver(() => {
      this.fitAddon?.fit();
      this.sendResize();
    });
    this.resizeObserver.observe(container);

    this.openWebSocket();
  }

  /** (Re)open the terminal WebSocket. Safe to call from reconnect. */
  private openWebSocket(): void {
    if (this.disposed) return;
    // Tear down any lingering socket before replacing it.
    if (this.wsConn) {
      this.wsConn.ws.onopen = null;
      this.wsConn.ws.onmessage = null;
      this.wsConn.ws.onclose = null;
      this.wsConn.ws.onerror = null;
      this.wsConn.close();
      this.wsConn = null;
    }

    this.wsConn = this.wsService.connect(
      `/api/clusters/${this.clusterId()}/servers/${this.serverId()}/terminal`,
    );
    const ws = this.wsConn.ws;
    this.lastRxAt = Date.now();

    ws.onopen = () => {
      this.connected.set(true);
      // A successful connect resets the back-off ladder.
      this.reconnectAttempts = 0;
      // Send initial resize so the remote PTY matches the xterm
      // viewport (it may have changed while we were reconnecting).
      this.sendResize();
      this.armStaleWatchdog();
    };

    ws.onmessage = (event: MessageEvent) => {
      this.lastRxAt = Date.now();
      const data = new Uint8Array(event.data as ArrayBuffer);
      // Empty frames are the agent's 30 s keepalive heartbeat —
      // they're just here to keep the pipeline warm. Skip the
      // `terminal.write` so xterm doesn't waste a render pass.
      if (data.byteLength > 0) this.terminal?.write(data);
    };

    ws.onclose = () => {
      this.connected.set(false);
      this.cancelStaleWatchdog();
      this.scheduleReconnect();
    };

    ws.onerror = () => {
      this.connected.set(false);
    };
  }

  /** Periodically check whether we've received any bytes recently.
   *  If the socket appears open but nothing has come through for
   *  longer than `STALE_THRESHOLD_MS`, force-close so `onclose`
   *  triggers the reconnect path. */
  private armStaleWatchdog(): void {
    this.cancelStaleWatchdog();
    this.staleTimer = setInterval(() => {
      if (this.disposed) return;
      const ws = this.wsConn?.ws;
      if (!ws || ws.readyState !== WebSocket.OPEN) return;
      const idle = Date.now() - this.lastRxAt;
      if (idle > this.STALE_THRESHOLD_MS) {
        this.terminal?.write(
          '\r\n\x1b[33m[no data for ' +
            Math.round(idle / 1000) +
            's, reconnecting…]\x1b[0m\r\n',
        );
        // Force close — onclose will schedule a reconnect.
        this.wsConn?.close();
      }
    }, this.WATCHDOG_POLL_MS) as unknown as number;
  }

  private cancelStaleWatchdog(): void {
    if (this.staleTimer !== null) {
      clearInterval(this.staleTimer);
      this.staleTimer = null;
    }
  }

  /** Exponential back-off: 1 s, 2 s, 4 s, …, capped at 10 s. */
  private scheduleReconnect(): void {
    if (this.disposed) return;
    if (this.reconnectTimer !== null) return; // already scheduled
    this.reconnectAttempts += 1;
    const delay = Math.min(
      this.RECONNECT_MAX_MS,
      this.RECONNECT_BASE_MS * Math.pow(2, this.reconnectAttempts - 1),
    );
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      this.openWebSocket();
    }, delay) as unknown as number;
  }

  private cancelReconnectTimer(): void {
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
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
