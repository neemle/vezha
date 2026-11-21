import { TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideHttpClient } from '@angular/common/http';
import { provideHttpClientTesting } from '@angular/common/http/testing';
import { provideRouter } from '@angular/router';
import { REFRESH_WAIT_CAP_MS, WebSocketService } from './websocket.service';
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

/**
 * VEZHA-212: a websocket reconnect during a backend outage must neither
 * clear the session nor hang behind the refresh retry ladder.
 */
describe('WebSocketService reconnect during an outage (VEZHA-212)', () => {
  class FakeSocket {
    static readonly CONNECTING = 0;
    static readonly OPEN = 1;
    static readonly CLOSING = 2;
    static readonly CLOSED = 3;
    static instances: FakeSocket[] = [];
    readyState = FakeSocket.CONNECTING;
    binaryType = '';
    onopen: (() => void) | null = null;
    onclose: (() => void) | null = null;
    onmessage: ((ev: unknown) => void) | null = null;
    onerror: (() => void) | null = null;
    constructor(public url: string) { FakeSocket.instances.push(this); }
    send() {}
    close() { this.readyState = FakeSocket.CLOSED; }
    /** Server accepts the upgrade. */
    accept() { this.readyState = FakeSocket.OPEN; this.onopen?.(); }
    /** Connection drops. */
    drop() { this.readyState = FakeSocket.CLOSED; this.onclose?.(); }
  }

  const USER = { id: 'u1', email: 'a@b.c', name: 'A', isPlatformAdmin: false };
  const opts = { staleThresholdMs: 0, firstByteTimeoutMs: 0, clientKeepaliveMs: 0 };

  function res(status: number): Response {
    return {
      ok: status >= 200 && status < 300,
      status,
      headers: { get: () => null },
      json: async () => ({ user: USER }),
    } as unknown as Response;
  }

  beforeEach(() => {
    localStorage.clear();
    FakeSocket.instances = [];
    vi.useFakeTimers();
    vi.spyOn(Math, 'random').mockReturnValue(1);
    vi.stubGlobal('WebSocket', FakeSocket);
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    localStorage.clear();
  });

  function realAuthService(fetchMock: ReturnType<typeof vi.fn>) {
    vi.stubGlobal('fetch', fetchMock);
    TestBed.configureTestingModule({
      providers: [
        provideZonelessChangeDetection(),
        provideHttpClient(),
        provideHttpClientTesting(),
        provideRouter([]),
      ],
    });
    const auth = TestBed.inject(AuthService);
    auth.currentUser.set({ ...USER });
    localStorage.setItem('vezha_user_profile', JSON.stringify(USER));
    return { auth, ws: TestBed.inject(WebSocketService) };
  }

  it('keeps the session while the refresh meets 503s, and still reconnects after the wait cap', async () => {
    const fetchMock = vi.fn().mockResolvedValue(res(503));
    const { auth, ws } = realAuthService(fetchMock);

    const conn = ws.connectReconnecting('/ws/x', opts);
    await vi.advanceTimersByTimeAsync(0);
    FakeSocket.instances[0].accept(); // first open: no refresh on the first connect
    expect(fetchMock).not.toHaveBeenCalled();

    FakeSocket.instances[0].drop(); // outage starts; reconnect ladder: 500 ms
    await vi.advanceTimersByTimeAsync(500);
    expect(fetchMock).toHaveBeenCalledTimes(1); // the pre-reconnect refresh ran
    expect(FakeSocket.instances).toHaveLength(1); // ...and the socket waits for it, up to the cap

    await vi.advanceTimersByTimeAsync(REFRESH_WAIT_CAP_MS);
    expect(FakeSocket.instances).toHaveLength(2); // not blocked behind the retry ladder
    expect(auth.currentUser()?.id).toBe('u1');
    expect(localStorage.getItem('vezha_user_profile')).not.toBeNull();

    // Let the whole refresh cycle finish: bounded, and the session survives.
    await vi.advanceTimersByTimeAsync(10 * 60_000);
    expect(fetchMock).toHaveBeenCalledTimes(6); // one bounded refresh cycle, then it stops
    expect(auth.currentUser()?.id).toBe('u1');
    conn.close();
  });

  it('a 401 on the pre-reconnect refresh still clears the session', async () => {
    const fetchMock = vi.fn().mockResolvedValue(res(401));
    const { auth, ws } = realAuthService(fetchMock);

    const conn = ws.connectReconnecting('/ws/x', opts);
    await vi.advanceTimersByTimeAsync(0);
    FakeSocket.instances[0].accept();
    FakeSocket.instances[0].drop();
    await vi.advanceTimersByTimeAsync(500);

    expect(auth.currentUser()).toBeNull();
    expect(FakeSocket.instances).toHaveLength(2); // reconnect proceeds right away
    conn.close();
  });

  it('after the outage ends the next reconnect refreshes normally and the session is intact', async () => {
    const fetchMock = vi.fn().mockResolvedValueOnce(res(503)).mockResolvedValue(res(200));
    const { auth, ws } = realAuthService(fetchMock);

    const conn = ws.connectReconnecting('/ws/x', opts);
    await vi.advanceTimersByTimeAsync(0);
    FakeSocket.instances[0].accept();
    FakeSocket.instances[0].drop();
    await vi.advanceTimersByTimeAsync(500 + 1_000); // refresh retries once after 1000 ms and succeeds
    expect(auth.currentUser()?.id).toBe('u1');
    expect(FakeSocket.instances).toHaveLength(2);

    FakeSocket.instances[1].accept();
    expect(conn.isConnected()).toBe(true);
    conn.close();
  });

  it('never waits longer than the cap for a refresh that does not settle', async () => {
    const hangs = { silentRefresh: vi.fn(() => new Promise<boolean>(() => undefined)) };
    TestBed.configureTestingModule({ providers: [WebSocketService, { provide: AuthService, useValue: hangs }] });
    const ws = TestBed.inject(WebSocketService);

    const conn = ws.connectReconnecting('/ws/x', opts);
    await vi.advanceTimersByTimeAsync(0);
    FakeSocket.instances[0].accept();
    FakeSocket.instances[0].drop();
    await vi.advanceTimersByTimeAsync(500);
    expect(FakeSocket.instances).toHaveLength(1);

    await vi.advanceTimersByTimeAsync(REFRESH_WAIT_CAP_MS);
    expect(FakeSocket.instances).toHaveLength(2);
    conn.close();
  });

  // --- VEZHA-212 QA additions ---------------------------------------------

  it('the socket opens exactly at the cap, not a tick before it', async () => {
    const hangs = { silentRefresh: vi.fn(() => new Promise<boolean>(() => undefined)) };
    TestBed.configureTestingModule({ providers: [WebSocketService, { provide: AuthService, useValue: hangs }] });
    const ws = TestBed.inject(WebSocketService);

    const conn = ws.connectReconnecting('/ws/x', opts);
    await vi.advanceTimersByTimeAsync(0);
    FakeSocket.instances[0].accept();
    FakeSocket.instances[0].drop();
    await vi.advanceTimersByTimeAsync(500); // reconnect timer fires, refresh pending
    await vi.advanceTimersByTimeAsync(REFRESH_WAIT_CAP_MS - 1);
    expect(FakeSocket.instances).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(1);
    expect(FakeSocket.instances).toHaveLength(2);
    conn.close();
  });

  it('a refresh that REJECTS does not block or break the reconnect', async () => {
    const boom = { silentRefresh: vi.fn(() => Promise.reject(new Error('boom'))) };
    TestBed.configureTestingModule({ providers: [WebSocketService, { provide: AuthService, useValue: boom }] });
    const conn = TestBed.inject(WebSocketService).connectReconnecting('/ws/x', opts);
    await vi.advanceTimersByTimeAsync(0);
    FakeSocket.instances[0].accept();
    FakeSocket.instances[0].drop();
    await vi.advanceTimersByTimeAsync(500);
    expect(FakeSocket.instances).toHaveLength(2);
    conn.close();
  });

  it('closing the connection while it waits for the refresh opens no socket afterwards', async () => {
    const hangs = { silentRefresh: vi.fn(() => new Promise<boolean>(() => undefined)) };
    TestBed.configureTestingModule({ providers: [WebSocketService, { provide: AuthService, useValue: hangs }] });
    const conn = TestBed.inject(WebSocketService).connectReconnecting('/ws/x', opts);
    await vi.advanceTimersByTimeAsync(0);
    FakeSocket.instances[0].accept();
    FakeSocket.instances[0].drop();
    await vi.advanceTimersByTimeAsync(500);
    conn.close(); // component destroyed during the wait
    await vi.advanceTimersByTimeAsync(10 * REFRESH_WAIT_CAP_MS);
    expect(FakeSocket.instances).toHaveLength(1);
  });

  it('the cap timer does not leak: no pending timers once the reconnect has proceeded', async () => {
    const quick = { silentRefresh: vi.fn(async () => true) };
    TestBed.configureTestingModule({ providers: [WebSocketService, { provide: AuthService, useValue: quick }] });
    const conn = TestBed.inject(WebSocketService).connectReconnecting('/ws/x', opts);
    await vi.advanceTimersByTimeAsync(0);
    FakeSocket.instances[0].accept();
    FakeSocket.instances[0].drop();
    await vi.advanceTimersByTimeAsync(500);
    expect(FakeSocket.instances).toHaveLength(2);
    FakeSocket.instances[1].accept();
    conn.close();
    expect(vi.getTimerCount()).toBe(0);
  });

  it('several connections reconnecting at once share ONE refresh cycle during an outage (no refresh multiplication)', async () => {
    const fetchMock = vi.fn().mockResolvedValue(res(503));
    const { ws } = realAuthService(fetchMock);

    const conns = [ws.connectReconnecting('/ws/a', opts), ws.connectReconnecting('/ws/b', opts), ws.connectReconnecting('/ws/c', opts)];
    await vi.advanceTimersByTimeAsync(0);
    FakeSocket.instances.forEach((s) => s.accept());
    FakeSocket.instances.slice(0, 3).forEach((s) => s.drop());
    await vi.advanceTimersByTimeAsync(500);

    expect(fetchMock).toHaveBeenCalledTimes(1); // one request for three sockets
    await vi.advanceTimersByTimeAsync(REFRESH_WAIT_CAP_MS);
    expect(FakeSocket.instances).toHaveLength(6); // all three reopened after the cap
    await vi.advanceTimersByTimeAsync(10 * 60_000);
    conns.forEach((c) => c.close());
    expect(fetchMock).toHaveBeenCalledTimes(6); // a single bounded cycle served all three sockets
  });
});

/**
 * VEZHA-222: the empty-frame client keepalive is what keeps a watch-only VNC
 * viewer alive on the agent (it stamps the agent's idle timer).
 */
describe('WebSocketService client keepalive (VEZHA-222)', () => {
  class KeepaliveSocket {
    static instances: KeepaliveSocket[] = [];
    readyState = 0;
    binaryType = '';
    onopen: (() => void) | null = null;
    onclose: (() => void) | null = null;
    onmessage: ((ev: unknown) => void) | null = null;
    onerror: (() => void) | null = null;
    sent: unknown[] = [];
    constructor(public url: string) { KeepaliveSocket.instances.push(this); }
    send(data: unknown) { this.sent.push(data); }
    close() { this.readyState = 3; }
  }
  (KeepaliveSocket as unknown as Record<string, number>)['OPEN'] = 1;

  beforeEach(() => {
    KeepaliveSocket.instances = [];
    vi.useFakeTimers();
    vi.stubGlobal('WebSocket', KeepaliveSocket);
    TestBed.configureTestingModule({
      providers: [
        provideZonelessChangeDetection(),
        provideHttpClient(),
        provideHttpClientTesting(),
        provideRouter([]),
      ],
    });
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  const base = { staleThresholdMs: 0, firstByteTimeoutMs: 0 };

  it('sends a zero-length binary frame every interval while open', async () => {
    const ws = TestBed.inject(WebSocketService);
    const conn = ws.connectReconnecting('/ws/vnc', { ...base, clientKeepaliveMs: 20_000 });
    await vi.advanceTimersByTimeAsync(0);
    const sock = KeepaliveSocket.instances[0];
    sock.readyState = 1;
    sock.onopen?.();

    await vi.advanceTimersByTimeAsync(19_999);
    expect(sock.sent).toHaveLength(0);
    await vi.advanceTimersByTimeAsync(1);
    expect(sock.sent).toHaveLength(1);
    const frame = sock.sent[0] as Uint8Array;
    expect(frame).toBeInstanceOf(Uint8Array);
    expect(frame.byteLength).toBe(0); // empty: no VNC / RDP input event
    await vi.advanceTimersByTimeAsync(60_000);
    expect(sock.sent).toHaveLength(4);
    conn.close();
  });

  it('sends nothing when the keepalive is disabled (0)', async () => {
    const ws = TestBed.inject(WebSocketService);
    const conn = ws.connectReconnecting('/ws/vnc', { ...base, clientKeepaliveMs: 0 });
    await vi.advanceTimersByTimeAsync(0);
    const sock = KeepaliveSocket.instances[0];
    sock.readyState = 1;
    sock.onopen?.();
    await vi.advanceTimersByTimeAsync(10 * 60_000);
    expect(sock.sent).toHaveLength(0);
    conn.close();
  });
});
