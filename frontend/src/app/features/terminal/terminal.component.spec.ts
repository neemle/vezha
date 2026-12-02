import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { provideHttpClientTesting } from '@angular/common/http/testing';
import { TranslateModule } from '@ngx-translate/core';
import { TerminalComponent } from './terminal.component';
import { ServerService } from '../../core/api/server.service';
import { WebSocketService } from '../../core/services/websocket.service';
import { of, throwError } from 'rxjs';
import { made } from '../../core/testing/fake-xterm.testing';

// One shared fake for every spec that mounts an xterm view (see the helper: isolate:false). This
// spec used the real xterm, so when it ran first in a worker it bound the REAL Terminal into
// TerminalComponent and terminal.reconnect.spec.ts then saw no terminal of its own fake.
vi.mock('@xterm/xterm', async () => (await import('../../core/testing/fake-xterm.testing')).fakeXtermModule);
vi.mock('@xterm/addon-fit', async () => (await import('../../core/testing/fake-xterm.testing')).fakeFitAddonModule);

describe('TerminalComponent', () => {
  let component: TerminalComponent;
  let fixture: ComponentFixture<TerminalComponent>;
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

  // Thin stand-in for the reconnecting connection. The component
  // never looks at the returned object in tests, but the
  // terminal/initialization paths still call `connectReconnecting()`
  // and expect it to return something callable.
  const createReconnectingConnection = () => ({
    socket: () => null,
    send: vi.fn().mockReturnValue(false),
    isConnected: () => false,
    reconnectNow: vi.fn(),
    close: vi.fn(),
  });

  beforeEach(async () => {
    made.terminals.length = 0;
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
      imports: [TerminalComponent, TranslateModule.forRoot()],
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        { provide: ServerService, useValue: serverServiceSpy },
        { provide: WebSocketService, useValue: webSocketServiceSpy }
      ]
    }).compileComponents();

    fixture = TestBed.createComponent(TerminalComponent);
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
});
