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
  TERMINAL_SCROLLBACK_LINES,
  writeSessionSeparator,
  writeViewportHome,
} from '../../core/services/terminal-session';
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
  private readonly translate = inject(TranslateService);

  readonly clusterId = input.required<string>();
  readonly serverId = input.required<string>();
  readonly terminalContainer = viewChild<ElementRef<HTMLElement>>('terminalContainer');

  readonly server = signal<Server | null>(null);
  readonly loading = signal(false);
  readonly errorMessage = signal('');
  readonly connected = signal(false);
  /** VEZHA-221: access to this server was revoked; the socket stopped retrying. */
  readonly revoked = signal(false);

  private terminal: Terminal | null = null;
  private fitAddon: FitAddon | null = null;
  /**
   * Reconnecting connection — owns its own retry + stale-detection.
   * Null until after `initTerminal` runs (i.e. after server load).
   */
  private wsConn: ReconnectingConnection | null = null;
  private resizeObserver: ResizeObserver | null = null;
  /**
   * True while there is content since the last separator (starts true: the
   * first session's text or its disconnect notes count). Dedupes separators
   * on a rapid flap.
   */
  private outputSinceSeparator = true;
  /** A reconnect note was written since the last separator (see onReconnected). */
  private noteSinceSeparator = false;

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
      // VEZHA-242: the buffer survives reconnects, so bound it explicitly.
      scrollback: TERMINAL_SCROLLBACK_LINES,
      fontSize: 14,
      // Courier New ships everywhere but renders box-drawing and CJK
      // glyphs poorly. Stack a couple of better fixed-width fonts in
      // front; if none are present the user sees the original Courier
      // fallback exactly like before.
      fontFamily: "'JetBrains Mono', 'Fira Code', 'Cascadia Mono', 'Consolas', 'Menlo', 'Courier New', monospace",
      theme: {
        // VS Code dark+ palette. The previous theme set only
        // foreground/background/cursor and relied on xterm.js's
        // built-in ANSI defaults, which are quite muted — bash's
        // colored prompt (`[root@host ~]#` is normally ANSI 32 / 31)
        // came out almost unreadable on the dark background. Setting
        // the full 16-color palette explicitly fixes the prompt and
        // anything else that uses ANSI color escapes (ls --color, htop
        // headers, mc, etc.).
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

    // User input → the reconnecting WS. The connection wraps a
    // rotating socket, so the listener survives every reconnect.
    this.terminal.onData((data: string) => {
      this.wsConn?.send(new TextEncoder().encode(data));
    });

    // Resize handling
    this.resizeObserver = new ResizeObserver(() => {
      this.fitAddon?.fit();
      this.sendResize();
    });
    this.resizeObserver.observe(container);

    this.wsConn = this.wsService.connectReconnecting(
      `/api/clusters/${this.clusterId()}/servers/${this.serverId()}/terminal`,
      {
        // VEZHA-221: after a disconnect ask the server's detail route why;
        // a 403/404 means access was revoked and the socket stops retrying.
        accessProbeUrl: serverAccessProbeUrl(this.clusterId(), this.serverId()),
        onRevoked: () => {
          this.connected.set(false);
          this.revoked.set(true);
          const note = this.translate.instant('accessRevoked.terminalNote');
          this.terminal?.write(`\r\n\x1b[31m${note}\x1b[0m\r\n`);
        },
        // VEZHA-147: the shell exited (or could not start): the session is
        // over for good. No reconnect (a new shell would be opened and ended
        // again in a loop); the xterm and its scrollback stay.
        onSessionEnded: () => {
          this.connected.set(false);
          this.terminal?.write('\r\n\x1b[33m[session ended]\x1b[0m\r\n');
        },
        onOpen: () => {
          this.connected.set(true);
          // Resend viewport dimensions so the new PTY matches the
          // xterm size, especially after a reconnect where the
          // browser window may have been resized during the outage.
          this.sendResize();
        },
        // VEZHA-242: the agent opened a NEW shell. The old PTY is gone
        // server-side, but the xterm instance and its (bounded) scrollback
        // are kept so the user keeps the context; only a separator is
        // appended. (Before, the buffer was wiped here with RIS + reset().)
        // Fires only for a re-open, never for the first connect and never
        // after a revocation stop.
        onReconnected: () => {
          if (this.revoked() || !this.terminal) return;
          // One separator per new session: a flap that opens and closes
          // before any output arrives must not stack separators.
          if (!this.outputSinceSeparator) {
            // The flap printed only a "[disconnected...]" note into the
            // empty viewport: push it away so the new PTY keeps the origin.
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
          // Agent heartbeat frames are zero-length; skip the render.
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
      },
    );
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
