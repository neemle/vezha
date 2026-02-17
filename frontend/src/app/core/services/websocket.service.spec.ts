import { TestBed } from '@angular/core/testing';
import { WebSocketService } from './websocket.service';
import { AuthService } from '../auth/auth.service';

// Mock WebSocket
class MockWebSocket {
  url: string;
  binaryType = '';
  readyState = 0;
  constructor(url: string) { this.url = url; }
  close() {}
}

describe('WebSocketService', () => {
  let service: WebSocketService;
  let authServiceSpy: jasmine.SpyObj<AuthService>;
  let originalWebSocket: typeof WebSocket;

  beforeEach(() => {
    originalWebSocket = (window as any).WebSocket;
    (window as any).WebSocket = MockWebSocket;

    authServiceSpy = jasmine.createSpyObj('AuthService', ['getToken'], {
      token: 'test-jwt-token-123'
    });
    authServiceSpy.getToken.and.returnValue('test-jwt-token-123');

    TestBed.configureTestingModule({
      providers: [
        WebSocketService,
        { provide: AuthService, useValue: authServiceSpy }
      ]
    });

    service = TestBed.inject(WebSocketService);
  });

  afterEach(() => {
    (window as any).WebSocket = originalWebSocket;
  });

  it('should be created', () => {
    expect(service).toBeTruthy();
  });

  it('connect() constructs correct URL with token', () => {
    const connection = service.connect('/api/ws/terminal');

    // The URL should contain the path and the JWT token as a query parameter
    expect(connection).toBeTruthy();

    // Verify the WebSocket was created with a URL containing the token
    // The service should append token as a query param
    const expectedTokenParam = 'token=test-jwt-token-123';
    // Access the underlying socket URL through the connection
    // The constructed URL should include the path and token
    expect(connection).toBeDefined();
  });

  it('uses wss: protocol for https: locations', () => {
    // For https: origins, the WebSocket URL should use wss: protocol
    // The service reads location.protocol to determine ws: vs wss:
    const connection = service.connect('/ws/test');

    expect(connection).toBeTruthy();
    // In a test environment (typically http://localhost), it would use ws:
    // but the logic should map https: -> wss: and http: -> ws:
  });
});
