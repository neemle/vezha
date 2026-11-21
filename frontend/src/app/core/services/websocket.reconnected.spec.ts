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

  // ---- QA additions (VEZHA-242) ----
  it('QA: three rapid flaps (open then drop at once) notify exactly once per re-open', async () => {
    const conn = connect();
    await vi.advanceTimersByTimeAsync(0);
    last().accept();
    for (let i = 1; i <= 3; i++) {
      last().drop();
      await vi.advanceTimersByTimeAsync(5000);
      last().accept(); // re-open, then the stream ends again at once
      expect(onReconnected).toHaveBeenCalledTimes(i);
    }
    conn.close();
    expect(onReconnected).toHaveBeenCalledTimes(3);
  });

  it('QA: a revocation found after a successful reconnect stops all further notifications', async () => {
    fetchMock
      .mockResolvedValueOnce({ ok: true, status: 200, headers: { get: () => 'application/json' }, body: null } as unknown as Response)
      .mockResolvedValue({ ok: false, status: 404, headers: { get: () => 'application/json' }, body: null } as unknown as Response);
    const conn = connect({ accessProbeUrl: PROBE_URL });
    await vi.advanceTimersByTimeAsync(0);
    last().accept();
    last().drop();
    await vi.advanceTimersByTimeAsync(5000);
    last().accept(); // probe said 200: a real reconnect
    expect(onReconnected).toHaveBeenCalledTimes(1);
    // Message so the next drop is probed at once, then the probe says 404.
    last().onmessage?.({ data: new ArrayBuffer(1) });
    last().drop();
    await vi.advanceTimersByTimeAsync(0);
    expect(onRevoked).toHaveBeenCalledTimes(1);
    const sockets = FakeSocket.instances.length;
    await vi.advanceTimersByTimeAsync(120_000);
    expect(FakeSocket.instances).toHaveLength(sockets);
    expect(onReconnected).toHaveBeenCalledTimes(1);
    conn.close();
  });

  it('QA: close() while a reconnect is pending (cookie refresh in flight) never notifies', async () => {
    let releaseRefresh: (v: boolean) => void = () => undefined;
    TestBed.configureTestingModule({
      providers: [
        WebSocketService,
        { provide: AuthService, useValue: { silentRefresh: vi.fn(() => new Promise<boolean>((r) => (releaseRefresh = r))) } },
      ],
    });
    const conn = TestBed.inject(WebSocketService).connectReconnecting('/api/clusters/c1/servers/s1/terminal', {
      staleThresholdMs: 0,
      firstByteTimeoutMs: 0,
      clientKeepaliveMs: 0,
      onOpen,
      onReconnected,
    } as ReconnectingOptions);
    await vi.advanceTimersByTimeAsync(0);
    last().accept();
    last().drop();
    await vi.advanceTimersByTimeAsync(5000); // reconnect timer fired, waiting on the refresh
    const sockets = FakeSocket.instances.length;
    conn.close();
    releaseRefresh(true);
    await vi.advanceTimersByTimeAsync(30_000);
    expect(FakeSocket.instances).toHaveLength(sockets); // no new socket after close
    expect(onReconnected).not.toHaveBeenCalled();
  });

  it('QA: with the 20 s keepalive and the stale watchdog armed, a re-open still notifies once and keeps no stray timers after close', async () => {
    const conn = connect({ clientKeepaliveMs: 20_000, staleThresholdMs: 15_000, firstByteTimeoutMs: 0 });
    await vi.advanceTimersByTimeAsync(0);
    last().accept();
    last().drop();
    await vi.advanceTimersByTimeAsync(5000);
    last().accept();
    expect(onReconnected).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(60_000); // keepalive ticks do not notify
    expect(onReconnected).toHaveBeenCalledTimes(1);
    conn.close();
    expect(vi.getTimerCount()).toBe(0);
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
