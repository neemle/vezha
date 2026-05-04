import { TestBed } from '@angular/core/testing';
import { WebSocketService } from './websocket.service';
import { AuthService } from '../auth/auth.service';

class MockWebSocket {
  url: string;
  binaryType = '';
  readyState = 0;
  constructor(url: string) { this.url = url; }
  close() {}
}

describe('WebSocketService', () => {
  let service: WebSocketService;
  let authServiceSpy: {
    silentRefresh: ReturnType<typeof vi.fn>;
  };
  let originalWebSocket: typeof WebSocket;

  beforeEach(() => {
    originalWebSocket = (window as unknown as Record<string, unknown>)['WebSocket'] as typeof WebSocket;
    (window as unknown as Record<string, unknown>)['WebSocket'] = MockWebSocket;

    authServiceSpy = {
      // Used by `connectReconnecting`'s pre-reconnect cookie refresh.
      // Not exercised by the simple `connect()` tests below, but the
      // injector still asks for AuthService so we provide a stub.
      silentRefresh: vi.fn().mockResolvedValue(true),
    };

    TestBed.configureTestingModule({
      providers: [
        WebSocketService,
        { provide: AuthService, useValue: authServiceSpy }
      ]
    });

    service = TestBed.inject(WebSocketService);
  });

  afterEach(() => {
    (window as unknown as Record<string, unknown>)['WebSocket'] = originalWebSocket;
  });

  it('should be created', () => {
    expect(service).toBeTruthy();
  });

  it('connect() returns a defined connection', () => {
    const connection = service.connect('/api/ws/terminal');
    expect(connection).toBeDefined();
  });

  it('connect() works for different paths', () => {
    const connection = service.connect('/ws/test');
    expect(connection).toBeTruthy();
  });
});
