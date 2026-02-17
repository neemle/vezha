import { Injectable, inject } from '@angular/core';
import { AuthService } from '../auth/auth.service';

export interface WebSocketConnection {
  ws: WebSocket;
  close(): void;
}

@Injectable({ providedIn: 'root' })
export class WebSocketService {
  private readonly authService = inject(AuthService);

  connect(path: string): WebSocketConnection {
    const token = this.authService.getAccessToken();
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const host = window.location.host;
    const url = `${protocol}//${host}${path}${path.includes('?') ? '&' : '?'}token=${encodeURIComponent(token ?? '')}`;

    const ws = new WebSocket(url);
    ws.binaryType = 'arraybuffer';

    return {
      ws,
      close() {
        if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
          ws.close();
        }
      },
    };
  }
}
