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
import { LoadingSpinnerComponent } from '../../shared/components';
import { ServerService } from '../../core/api/server.service';
import { WebSocketService, ReconnectingConnection } from '../../core/services/websocket.service';
import { Server } from '../../core/models/server.model';

@Component({
  selector: 'app-vnc',
  standalone: true,
  imports: [NzCardModule, NzTagModule, NzIconModule, TranslateModule, LoadingSpinnerComponent],
  templateUrl: './vnc.component.html',
  styleUrl: './vnc.component.scss',
})
export class VncComponent implements OnInit, AfterViewInit, OnDestroy {
  private readonly serverService = inject(ServerService);
  private readonly wsService = inject(WebSocketService);

  readonly clusterId = input.required<string>();
  readonly serverId = input.required<string>();
  readonly vncCanvas = viewChild<ElementRef<HTMLCanvasElement>>('vncCanvas');

  readonly server = signal<Server | null>(null);
  readonly loading = signal(false);
  readonly errorMessage = signal('');
  readonly connected = signal(false);

  private wsConn: ReconnectingConnection | null = null;
  private canvasWidth = 0;
  private canvasHeight = 0;

  ngOnInit(): void {
    this.loadServer();
  }

  ngAfterViewInit(): void {
    // Canvas init happens after server load
  }

  ngOnDestroy(): void {
    this.wsConn?.close();
  }

  onMouseMove(event: MouseEvent): void {
    this.sendMouseEvent('mousemove', event);
  }

  onMouseDown(event: MouseEvent): void {
    this.sendMouseEvent('mousedown', event);
  }

  onMouseUp(event: MouseEvent): void {
    this.sendMouseEvent('mouseup', event);
  }

  onKeyDown(event: KeyboardEvent): void {
    event.preventDefault();
    this.sendInputEvent({ type: 'keydown', key: event.key });
  }

  onKeyUp(event: KeyboardEvent): void {
    event.preventDefault();
    this.sendInputEvent({ type: 'keyup', key: event.key });
  }

  private loadServer(): void {
    this.loading.set(true);
    this.errorMessage.set('');

    this.serverService.getById(this.clusterId(), this.serverId()).subscribe({
      next: (server) => {
        this.server.set(server);
        this.loading.set(false);
        setTimeout(() => this.initVnc(), 0);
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

  private initVnc(): void {
    const canvas = this.vncCanvas()?.nativeElement;
    if (!canvas) return;

    const ctx = canvas.getContext('2d');
    this.wsConn = this.wsService.connectReconnecting(
      `/api/clusters/${this.clusterId()}/servers/${this.serverId()}/vnc`,
      {
        // VNC frames arrive ~10 fps, so anything past 10 s of silence
        // is almost certainly a stall. Be more aggressive than the
        // terminal's 75 s here.
        staleThresholdMs: 15_000,
        // VNC protocol interprets every Binary frame as an input
        // event (mouse / key). Disable the empty-frame client
        // keepalive — the never-idle downstream video flow already
        // keeps middleboxes warm.
        clientKeepaliveMs: 0,
        onOpen: () => this.connected.set(true),
        onReconnecting: () => this.connected.set(false),
        onMessage: (ev) => {
          const data = ev.data as ArrayBuffer;
          if (!data || (data as ArrayBuffer).byteLength === 0) return;
          const blob = new Blob([data], { type: 'image/jpeg' });
          const url = URL.createObjectURL(blob);
          const img = new Image();
          img.onload = () => {
            if (canvas.width !== img.width || canvas.height !== img.height) {
              canvas.width = img.width;
              canvas.height = img.height;
              this.canvasWidth = img.width;
              this.canvasHeight = img.height;
            }
            ctx?.drawImage(img, 0, 0);
            URL.revokeObjectURL(url);
          };
          img.src = url;
        },
      },
    );
  }

  private sendMouseEvent(type: string, event: MouseEvent): void {
    const canvas = this.vncCanvas()?.nativeElement;
    if (!canvas || !this.wsConn?.isConnected()) return;
    if (this.canvasWidth === 0 || this.canvasHeight === 0) return;

    const rect = canvas.getBoundingClientRect();
    const scaleX = this.canvasWidth / rect.width;
    const scaleY = this.canvasHeight / rect.height;
    const x = Math.round((event.clientX - rect.left) * scaleX);
    const y = Math.round((event.clientY - rect.top) * scaleY);

    this.sendInputEvent({ type, x, y, button: event.button });
  }

  private sendInputEvent(data: Record<string, unknown>): void {
    this.wsConn?.send(new TextEncoder().encode(JSON.stringify(data)));
  }
}
