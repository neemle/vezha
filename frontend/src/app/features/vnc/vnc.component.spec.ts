import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { provideHttpClientTesting } from '@angular/common/http/testing';
import { TranslateModule } from '@ngx-translate/core';
import { VncComponent, VNC_CLIENT_KEEPALIVE_MS } from './vnc.component';
import { ServerService } from '../../core/api/server.service';
import { WebSocketService } from '../../core/services/websocket.service';
import { of, throwError } from 'rxjs';

describe('VncComponent', () => {
  let component: VncComponent;
  let fixture: ComponentFixture<VncComponent>;
  let serverServiceSpy: { getById: ReturnType<typeof vi.fn> };
  let webSocketServiceSpy: {
    connect: ReturnType<typeof vi.fn>;
    connectReconnecting: ReturnType<typeof vi.fn>;
  };

  const createConnection = () => ({
    ws: {
      readyState: 1,
      onopen: null as ((this: WebSocket, ev: Event) => unknown) | null,
      onmessage: null as ((this: WebSocket, ev: MessageEvent) => unknown) | null,
      onclose: null as ((this: WebSocket, ev: CloseEvent) => unknown) | null,
      onerror: null as ((this: WebSocket, ev: Event) => unknown) | null,
      send: vi.fn(),
    },
    close: vi.fn(),
  });

  const createReconnectingConnection = () => ({
    socket: () => null,
    send: vi.fn().mockReturnValue(false),
    isConnected: () => false,
    reconnectNow: vi.fn(),
    close: vi.fn(),
  });

  beforeEach(async () => {
    serverServiceSpy = { getById: vi.fn() };
    webSocketServiceSpy = {
      connect: vi.fn(),
      connectReconnecting: vi.fn(),
    };
    webSocketServiceSpy.connect.mockReturnValue(createConnection());
    webSocketServiceSpy.connectReconnecting.mockReturnValue(
      createReconnectingConnection(),
    );

    serverServiceSpy.getById.mockReturnValue(of({
      id: 'test-id',
      name: 'Test Server',
      hostname: 'test.example.com',
      status: 'online'
    }));

    await TestBed.configureTestingModule({
      imports: [VncComponent, TranslateModule.forRoot()],
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        { provide: ServerService, useValue: serverServiceSpy },
        { provide: WebSocketService, useValue: webSocketServiceSpy }
      ]
    }).compileComponents();

    fixture = TestBed.createComponent(VncComponent);
    component = fixture.componentInstance;
    fixture.componentRef.setInput('clusterId', 'cluster-1');
    fixture.componentRef.setInput('serverId', 'test-id');
  });

  it('should create', () => {
    fixture.detectChanges();
    expect(component).toBeTruthy();
  });

  it('should render after initialization', () => {
    fixture.detectChanges();
    const compiled = fixture.nativeElement as HTMLElement;
    expect(compiled).toBeTruthy();
  });

  it('should handle server load failure gracefully', () => {
    serverServiceSpy.getById.mockReturnValue(
      throwError(() => new Error('Server not found')),
    );

    fixture.detectChanges();
    expect(component).toBeTruthy();
  });

  /**
   * VEZHA-222: the agent reaps a VNC session after 30 min without a message from
   * the backend, so a viewer that only watches must send the empty-frame
   * keepalive (an empty frame stamps the agent's activity and is not an input
   * event). Disabling it (0) would get a watching viewer reaped silently.
   */
  it('connects with the empty-frame keepalive well inside the agent idle bound', async () => {
    fixture.detectChanges();
    await vi.waitFor(() => expect(webSocketServiceSpy.connectReconnecting).toHaveBeenCalledTimes(1));
    const opts = webSocketServiceSpy.connectReconnecting.mock.calls[0][1] as {
      clientKeepaliveMs?: number;
    };
    expect(opts.clientKeepaliveMs).toBe(VNC_CLIENT_KEEPALIVE_MS);
    expect(opts.clientKeepaliveMs).toBeGreaterThan(0);
    expect(opts.clientKeepaliveMs).toBeLessThanOrEqual(5 * 60_000); // agent bound is 30 min
  });
});
