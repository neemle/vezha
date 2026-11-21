import { TestBed } from '@angular/core/testing';
import { ReconnectingOptions, WebSocketService } from './websocket.service';
import { AuthService } from '../auth/auth.service';

/**
 * VEZHA-242: `onReconnected` fires once per successful RE-open (a new
 * agent-side session) and never for the first open, a failed upgrade, a
 * revocation stop or after `close()`.
 */
describe('WebSocketService onReconnected (VEZHA-242)', () => {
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
    send() { /* not needed */ }
    close() { this.readyState = FakeSocket.CLOSED; }
    accept() { this.readyState = FakeSocket.OPEN; this.onopen?.(); }
    drop() { this.readyState = FakeSocket.CLOSED; this.onclose?.(); }
  }

  const PROBE_URL = '/api/clusters/c1/servers/s1';
  let onOpen: ReturnType<typeof vi.fn>;
  let onReconnected: ReturnType<typeof vi.fn>;
  let onRevoked: ReturnType<typeof vi.fn>;
  let fetchMock: ReturnType<typeof vi.fn>;

  function connect(extra: Record<string, unknown> = {}) {
    TestBed.configureTestingModule({
      providers: [WebSocketService, { provide: AuthService, useValue: { silentRefresh: vi.fn(async () => true) } }],
    });
    const options = {
      staleThresholdMs: 0,
      firstByteTimeoutMs: 0,
      clientKeepaliveMs: 0,
      onOpen,
      onReconnected,
      onRevoked,
      ...extra,
    } as ReconnectingOptions;
    return TestBed.inject(WebSocketService).connectReconnecting('/api/clusters/c1/servers/s1/terminal', options);
  }

  const last = () => FakeSocket.instances[FakeSocket.instances.length - 1];

  beforeEach(() => {
    FakeSocket.instances = [];
    onOpen = vi.fn();
    onReconnected = vi.fn();
    onRevoked = vi.fn();
    fetchMock = vi.fn();
    vi.useFakeTimers();
    vi.spyOn(Math, 'random').mockReturnValue(1);
    vi.stubGlobal('WebSocket', FakeSocket);
    vi.stubGlobal('fetch', fetchMock);
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('is not called for the first open', async () => {
    const conn = connect();
    await vi.advanceTimersByTimeAsync(0);
    last().accept();
    expect(onOpen).toHaveBeenCalledWith({ reconnect: false, attempt: 0 });
    expect(onReconnected).not.toHaveBeenCalled();
    conn.close();
  });

  it('is called once, after onOpen, for each re-open (not per failed attempt)', async () => {
    const conn = connect();
    await vi.advanceTimersByTimeAsync(0);
    last().accept();
    last().drop(); // the agent's stream ended

    // Two upgrades fail before the third succeeds: still one notification.
    for (let i = 0; i < 2; i++) {
      await vi.advanceTimersByTimeAsync(5000);
      last().drop();
    }
    expect(onReconnected).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(5000);
    last().accept();
    expect(onReconnected).toHaveBeenCalledTimes(1);
    expect(onReconnected).toHaveBeenCalledWith({ attempt: 3 });
    expect(onOpen.mock.invocationCallOrder[1]).toBeLessThan(onReconnected.mock.invocationCallOrder[0]);

    // A second restart is a second notification.
    last().drop();
    await vi.advanceTimersByTimeAsync(5000);
    last().accept();
    expect(onReconnected).toHaveBeenCalledTimes(2);
    conn.close();
  });

  it('is not called after a revocation stop', async () => {
    fetchMock.mockResolvedValue({
      ok: false,
      status: 403,
      headers: { get: () => 'application/json' },
      body: null,
    } as unknown as Response);
    const conn = connect({ accessProbeUrl: PROBE_URL });
    await vi.advanceTimersByTimeAsync(0);
    last().accept();
    last().drop();
    await vi.advanceTimersByTimeAsync(0);
    expect(onRevoked).toHaveBeenCalledTimes(1);

    await vi.advanceTimersByTimeAsync(60_000);
    expect(FakeSocket.instances).toHaveLength(1); // no reconnect, so no new session
    expect(onReconnected).not.toHaveBeenCalled();
    conn.close();
  });

  it('is not called once the connection was closed', async () => {
    const conn = connect();
    await vi.advanceTimersByTimeAsync(0);
    const first = last();
    first.accept();
    conn.close();
    first.onopen?.(); // detached: a stray late event reaches nobody
    expect(onReconnected).not.toHaveBeenCalled();
  });
});
