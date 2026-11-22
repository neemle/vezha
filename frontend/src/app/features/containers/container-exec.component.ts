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
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import { Terminal } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import { LoadingSpinnerComponent } from '../../shared/components';
import { ServerService } from '../../core/api/server.service';
import { serverAccessProbeUrl } from '../../core/services/access-probe';
import { WebSocketService, ReconnectingConnection } from '../../core/services/websocket.service';
import {
  RestartBanner,
  TERMINAL_SCROLLBACK_LINES,
  writeSessionSeparator,
  writeViewportHome,
} from '../../core/services/terminal-session';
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
  private readonly translate = inject(TranslateService);

  readonly clusterId = input.required<string>();
  readonly serverId = input.required<string>();
  readonly containerId = input.required<string>();
  readonly terminalContainer = viewChild<ElementRef<HTMLElement>>('terminalContainer');

  readonly server = signal<Server | null>(null);
  readonly loading = signal(false);
  readonly errorMessage = signal('');
  readonly connected = signal(false);
  /** VEZHA-221: access to this server was revoked; the socket stopped retrying. */
  readonly revoked = signal(false);

  private terminal: Terminal | null = null;
  private fitAddon: FitAddon | null = null;
  private wsConn: ReconnectingConnection | null = null;
  private resizeObserver: ResizeObserver | null = null;
  /** VEZHA-242: "agent restarted: new session" notice (role=status). */
  readonly restartBanner = new RestartBanner();
  /** See terminal.component.ts: dedupes separators on a rapid flap. */
  private outputSinceSeparator = true;
  private noteSinceSeparator = false;

  ngOnInit(): void {
    this.loadServer();
  }

  ngAfterViewInit(): void {
    // Terminal init happens after server load
  }

  ngOnDestroy(): void {
    this.restartBanner.hide();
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
      // VEZHA-242: the buffer survives reconnects, so bound it explicitly.
      scrollback: TERMINAL_SCROLLBACK_LINES,
      fontSize: 14,
      // See terminal.component.ts for rationale on the font stack
      // and the full ANSI palette.
      fontFamily: "'JetBrains Mono', 'Fira Code', 'Cascadia Mono', 'Consolas', 'Menlo', 'Courier New', monospace",
      theme: {
        background: '#1e1e1e',
        foreground: '#d4d4d4',
        cursor: '#d4d4d4',
        cursorAccent: '#1e1e1e',
        selectionBackground: '#264f78',
        black: '#000000',
        red: '#cd3131',
        green: '#0dbc79',
        yellow: '#e5e510',
        blue: '#2472c8',
        magenta: '#bc3fbc',
        cyan: '#11a8cd',
        white: '#e5e5e5',
        brightBlack: '#666666',
        brightRed: '#f14c4c',
        brightGreen: '#23d18b',
        brightYellow: '#f5f543',
        brightBlue: '#3b8eea',
        brightMagenta: '#d670d6',
        brightCyan: '#29b8db',
        brightWhite: '#ffffff',
      },
    });

    this.fitAddon = new FitAddon();
    this.terminal.loadAddon(this.fitAddon);
    this.terminal.open(container);
    this.fitAddon.fit();

    this.terminal.onData((data: string) => {
      this.wsConn?.send(new TextEncoder().encode(data));
    });

    this.resizeObserver = new ResizeObserver(() => {
      this.fitAddon?.fit();
      this.sendResize();
    });
    this.resizeObserver.observe(container);

    const wsPath = `/api/clusters/${this.clusterId()}/servers/${this.serverId()}/docker/containers/${this.containerId()}/exec`;
    this.wsConn = this.wsService.connectReconnecting(wsPath, {
      // VEZHA-221: see terminal.component.ts.
      accessProbeUrl: serverAccessProbeUrl(this.clusterId(), this.serverId()),
      onRevoked: () => {
        this.restartBanner.hide();
        this.connected.set(false);
        this.revoked.set(true);
        const note = this.translate.instant('accessRevoked.terminalNote');
        this.terminal?.write(`\r\n\x1b[31m${note}\x1b[0m\r\n`);
      },
      // VEZHA-147: see terminal.component.ts: the exec session ended for good.
      onSessionEnded: () => {
        this.restartBanner.hide();
        this.connected.set(false);
        this.terminal?.write('\r\n\x1b[33m[session ended]\x1b[0m\r\n');
      },
      onOpen: () => {
        this.connected.set(true);
        this.sendResize();
      },
      // VEZHA-242: see terminal.component.ts. The old buffer stays; a
      // separator marks the new exec session, and a role=status notice
      // makes it visible outside the canvas too. Never for the first
      // connect or after a revocation.
      onReconnected: () => {
        if (this.revoked() || !this.terminal) return;
        this.restartBanner.show();
        if (!this.outputSinceSeparator) {
          // See terminal.component.ts: keep the new PTY at the origin.
          if (this.noteSinceSeparator) {
            this.noteSinceSeparator = false;
            writeViewportHome(this.terminal);
          }
          return;
        }
        this.outputSinceSeparator = false;
        this.noteSinceSeparator = false;
        writeSessionSeparator(this.terminal, this.translate.instant('sessionRestart.banner'));
      },
      onMessage: (ev) => {
        const data = new Uint8Array(ev.data as ArrayBuffer);
        if (data.byteLength > 0) {
          this.outputSinceSeparator = true;
          this.terminal?.write(data);
        }
      },
      onReconnecting: ({ reason, idleMs, delayMs }) => {
        this.connected.set(false);
        const note =
          reason === 'stale'
            ? `[no data for ${Math.round(idleMs / 1000)}s, reconnecting in ${Math.round(delayMs / 1000)}s…]`
            : `[disconnected, reconnecting in ${Math.round(delayMs / 1000)}s…]`;
        this.noteSinceSeparator = true;
        this.terminal?.write(`\r\n\x1b[33m${note}\x1b[0m\r\n`);
      },
    });
  }

  private sendResize(): void {
    if (!this.terminal || !this.wsConn?.isConnected()) return;
    const payload = JSON.stringify({
      action: 'resize',
      rows: this.terminal.rows,
      cols: this.terminal.cols,
    });
    this.wsConn.send(new TextEncoder().encode(payload));
  }
}
