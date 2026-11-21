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
        onOpen: ({ reconnect }) => {
          this.connected.set(true);
          // Wipe the xterm buffer + scrollback before the new PTY
          // starts emitting. The WS reconnect tears the old PTY
          // down server-side (cmd.exe, Far Manager, vim — all gone),
          // so there's nothing to preserve, only stale rows to clear.
          //
          // Without this, ConPTY's init bytes from the new session
          // get appended below the dead PTY's last frame. Far Manager
          // and any TUI that doesn't enter the alt-screen buffer
          // draws on top, but its origin is shifted down by the
          // leftover rows — and mouse clicks land on the wrong cell
          // for the difference.
          //
          // This is purely a client-side display reset; no PTY,
          // shell, or running process is affected.
          //
          // \x1bc is the VT-100 RIS (Reset to Initial State) escape
          // — fully resets character attributes, scroll regions,
          // alternate buffer, and any decorations xterm.js was
          // tracking. xterm.reset() alone doesn't always wipe
          // accumulated decorations on its own; the explicit RIS is
          // belt-and-suspenders.
          this.terminal?.write('\x1bc');
          this.terminal?.reset();
          // Resend viewport dimensions so the new PTY matches the
          // xterm size, especially after a reconnect where the
          // browser window may have been resized during the outage.
          this.sendResize();
          if (reconnect) {
            this.terminal?.write(
              '\x1b[32m[reconnected]\x1b[0m\r\n',
            );
          }
        },
        onMessage: (ev) => {
          const data = new Uint8Array(ev.data as ArrayBuffer);
          // Agent heartbeat frames are zero-length; skip the render.
          if (data.byteLength > 0) this.terminal?.write(data);
        },
        onReconnecting: ({ reason, idleMs, delayMs }) => {
          this.connected.set(false);
          const note =
            reason === 'stale'
              ? `[no data for ${Math.round(idleMs / 1000)}s, reconnecting in ${Math.round(delayMs / 1000)}s…]`
              : `[disconnected, reconnecting in ${Math.round(delayMs / 1000)}s…]`;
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
