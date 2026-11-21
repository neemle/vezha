import { TestBed } from '@angular/core/testing';
import { ReconnectingOptions, WebSocketService } from './websocket.service';
import { AuthService } from '../auth/auth.service';
import { ACCESS_PROBE_TIMEOUT_MS } from './access-probe';

/**
 * VEZHA-221: a revoked user's terminal / VNC / exec socket must stop
 * reconnecting and say why. The browser hides the HTTP status of a failed
 * upgrade, so the service asks the server's detail route ONCE per disconnect.
 */
describe('WebSocketService revocation (VEZHA-221)', () => {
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
    sent: unknown[] = [];
    send(data: unknown) { this.sent.push(data); }
    close() { this.readyState = FakeSocket.CLOSED; }
    accept() { this.readyState = FakeSocket.OPEN; this.onopen?.(); }
    drop() { this.readyState = FakeSocket.CLOSED; this.onclose?.(); }
  }

  const PROBE_URL = '/api/clusters/c1/servers/s1';
  const MIN_PROBE_GAP_MS = 15_000;

  /** A fetch answer: status plus an optional content type. */
  function answer(status: number, contentType: string | null = 'application/json'): Response {
    return {
      ok: status >= 200 && status < 300,
      status,
      headers: { get: (name: string) => (name.toLowerCase() === 'content-type' ? contentType : null) },
      body: null,
    } as unknown as Response;
  }

  let fetchMock: ReturnType<typeof vi.fn>;
  let onRevoked: ReturnType<typeof vi.fn>;
  let onReconnecting: ReturnType<typeof vi.fn>;

  function connect(extra: Record<string, unknown> = {}) {
    TestBed.configureTestingModule({
      providers: [WebSocketService, { provide: AuthService, useValue: { silentRefresh: vi.fn(async () => true) } }],
    });
    const options = {
      staleThresholdMs: 0,
      firstByteTimeoutMs: 0,
      clientKeepaliveMs: 0,
      accessProbeUrl: PROBE_URL,
      onRevoked,
      onReconnecting,
      ...extra,
    } as ReconnectingOptions;
    return TestBed.inject(WebSocketService).connectReconnecting('/api/clusters/c1/servers/s1/terminal', options);
  }

  const probeCalls = () => fetchMock.mock.calls.filter((c) => c[0] === PROBE_URL).length;

  beforeEach(() => {
    FakeSocket.instances = [];
    onRevoked = vi.fn();
    onReconnecting = vi.fn();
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

  /** Open the first socket and let it be cut by the backend. */
  async function openThenCut() {
    await vi.advanceTimersByTimeAsync(0);
    FakeSocket.instances[0].accept();
    FakeSocket.instances[0].drop();
    await vi.advanceTimersByTimeAsync(0);
  }

  for (const status of [403, 404]) {
    it(`a ${status} probe stops the reconnect loop and reports the revoked state`, async () => {
      fetchMock.mockResolvedValue(answer(status));
      const conn = connect();
      await openThenCut();

      expect(probeCalls()).toBe(1);
      expect(fetchMock.mock.calls[0][0]).toBe(PROBE_URL);
      expect(onRevoked).toHaveBeenCalledTimes(1);
      expect(onReconnecting).not.toHaveBeenCalled();

      await vi.advanceTimersByTimeAsync(10 * 60_000);
      expect(FakeSocket.instances).toHaveLength(1); // never reconnected
      expect(probeCalls()).toBe(1); // and never probed again
      expect(conn.isConnected()).toBe(false);
      expect(vi.getTimerCount()).toBe(0);
      conn.close();
    });
  }

  it('a 403 that is not the backend (an HTML proxy page) is no verdict: it keeps reconnecting', async () => {
    fetchMock.mockResolvedValue(answer(403, 'text/html'));
    const conn = connect();
    await openThenCut();

    expect(onRevoked).not.toHaveBeenCalled();
    expect(onReconnecting).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(500);
    expect(FakeSocket.instances).toHaveLength(2);
    conn.close();
  });

  it('a 503 probe keeps reconnecting with the bounded, jittered backoff', async () => {
    fetchMock.mockResolvedValue(answer(503));
    const conn = connect();
    await openThenCut();

    // random = 1: the top of the jitter window, 500 ms doubling to the 5 s cap
    const delays: number[] = [];
    for (let i = 0; i < 7; i++) {
      delays.push(onReconnecting.mock.calls[i][0].delayMs as number);
      await vi.advanceTimersByTimeAsync(delays[i]);
      FakeSocket.instances[FakeSocket.instances.length - 1].drop(); // the upgrade fails again
      await vi.advanceTimersByTimeAsync(0);
    }
    expect(delays).toEqual([500, 1000, 2000, 4000, 5000, 5000, 5000]);
    expect(onRevoked).not.toHaveBeenCalled();
    conn.close();
  });

  it('the backoff is jittered inside [half, full] of the ladder step', async () => {
    (Math.random as unknown as ReturnType<typeof vi.fn>).mockReturnValue(0);
    fetchMock.mockResolvedValue(answer(503));
    const conn = connect();
    await openThenCut();
    expect(onReconnecting.mock.calls[0][0].delayMs).toBe(250);
    conn.close();
  });

  it('a network error on the probe keeps reconnecting', async () => {
    fetchMock.mockRejectedValue(new TypeError('Failed to fetch'));
    const conn = connect();
    await openThenCut();

    expect(onRevoked).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(500);
    expect(FakeSocket.instances).toHaveLength(2);
    FakeSocket.instances[1].accept();
    expect(conn.isConnected()).toBe(true);
    conn.close();
  });

  it('a 200 probe (still readable, e.g. a plain demotion) keeps reconnecting', async () => {
    fetchMock.mockResolvedValue(answer(200));
    const conn = connect();
    await openThenCut();
    expect(onRevoked).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(500);
    expect(FakeSocket.instances).toHaveLength(2);
    conn.close();
  });

  it('a probe that never answers is cut at its bound and the reconnect goes on', async () => {
    fetchMock.mockImplementation(
      (_url: string, init: { signal: AbortSignal }) =>
        new Promise((_resolve, reject) => {
          init.signal.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')));
        }),
    );
    const conn = connect();
    await openThenCut();
    expect(onReconnecting).not.toHaveBeenCalled(); // still asking

    await vi.advanceTimersByTimeAsync(ACCESS_PROBE_TIMEOUT_MS);
    expect(onReconnecting).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(500);
    expect(FakeSocket.instances).toHaveLength(2);
    expect(onRevoked).not.toHaveBeenCalled();
    conn.close();
  });

  it('probes once per disconnect, and not again while the reconnects keep failing fast', async () => {
    fetchMock.mockResolvedValue(answer(503));
    const conn = connect();
    await openThenCut();
    expect(probeCalls()).toBe(1);

    // three upgrades in a row fail inside the minimum gap: no further probe
    for (let i = 0; i < 3; i++) {
      await vi.advanceTimersByTimeAsync(onReconnecting.mock.calls[i][0].delayMs as number);
      FakeSocket.instances[FakeSocket.instances.length - 1].drop();
      await vi.advanceTimersByTimeAsync(0);
    }
    expect(probeCalls()).toBe(1);

    // past the gap the next failed upgrade is probed once more
    await vi.advanceTimersByTimeAsync(MIN_PROBE_GAP_MS);
    FakeSocket.instances[FakeSocket.instances.length - 1].drop();
    await vi.advanceTimersByTimeAsync(0);
    expect(probeCalls()).toBe(2);
    conn.close();
  });

  it('a socket that opened again is probed at once on its next disconnect', async () => {
    fetchMock.mockResolvedValue(answer(503));
    const conn = connect();
    await openThenCut();
    await vi.advanceTimersByTimeAsync(500);
    FakeSocket.instances[1].accept(); // healthy again, a moment later
    FakeSocket.instances[1].onmessage?.({ data: 'prompt' }); // and it delivered data
    FakeSocket.instances[1].drop();
    await vi.advanceTimersByTimeAsync(0);
    expect(probeCalls()).toBe(2);
    conn.close();
  });

  it('QA: a server that accepts and closes at once costs one probe, not one per cycle', async () => {
    fetchMock.mockResolvedValue(answer(200));
    const conn = connect();
    await vi.advanceTimersByTimeAsync(0);
    for (let i = 0; i < 6; i++) {
      const sock = FakeSocket.instances[FakeSocket.instances.length - 1];
      sock.accept(); // upgrade succeeds ...
      sock.drop(); // ... and the server hangs up without a single frame
      await vi.advanceTimersByTimeAsync(0);
      await vi.advanceTimersByTimeAsync(onReconnecting.mock.calls[i][0].delayMs as number);
    }
    expect(FakeSocket.instances.length).toBeGreaterThanOrEqual(7);
    expect(probeCalls()).toBe(1);
    conn.close();
  });

  it('QA: a 401 probe (idle cookie expired) is retried once after the refresh, then the verdict stands', async () => {
    fetchMock.mockResolvedValueOnce(answer(401)).mockResolvedValue(answer(403));
    const conn = connect();
    await openThenCut();
    expect(probeCalls()).toBe(1);
    expect(onRevoked).not.toHaveBeenCalled();

    // the reconnect (cookie refreshed) is refused; this disconnect is probed at
    // once although the gap has not passed
    await vi.advanceTimersByTimeAsync(500);
    FakeSocket.instances[1].drop();
    await vi.advanceTimersByTimeAsync(0);
    expect(probeCalls()).toBe(2);
    expect(onRevoked).toHaveBeenCalledTimes(1);
    conn.close();
  });

  it('QA: a 401 retry that is answered 401 again does not chain into more probes', async () => {
    fetchMock.mockResolvedValue(answer(401));
    const conn = connect();
    await openThenCut();
    for (let i = 0; i < 4; i++) {
      await vi.advanceTimersByTimeAsync(onReconnecting.mock.calls[i][0].delayMs as number);
      FakeSocket.instances[FakeSocket.instances.length - 1].drop();
      await vi.advanceTimersByTimeAsync(0);
    }
    expect(probeCalls()).toBe(2); // the first and its single retry
    expect(onRevoked).not.toHaveBeenCalled();
    conn.close();
  });

  it('QA: revoked fires exactly once even when the socket close arrives again', async () => {
    fetchMock.mockResolvedValue(answer(403));
    const conn = connect();
    await openThenCut();
    FakeSocket.instances[0].drop(); // a late duplicate close event
    await vi.advanceTimersByTimeAsync(60_000);
    expect(onRevoked).toHaveBeenCalledTimes(1);
    expect(probeCalls()).toBe(1);
    conn.close();
  });

  it('closing the connection while the probe is pending reports nothing and reconnects nothing', async () => {
    let settle: (r: Response) => void = () => undefined;
    fetchMock.mockImplementation(() => new Promise<Response>((resolve) => { settle = resolve; }));
    const conn = connect();
    await openThenCut();
    conn.close(); // the component is destroyed during the probe
    settle(answer(403));
    await vi.advanceTimersByTimeAsync(10 * 60_000);

    expect(onRevoked).not.toHaveBeenCalled();
    expect(onReconnecting).not.toHaveBeenCalled();
    expect(FakeSocket.instances).toHaveLength(1);
  });

  it('without an accessProbeUrl nothing is probed and the old loop is unchanged', async () => {
    const conn = connect({ accessProbeUrl: undefined });
    await openThenCut();
    expect(fetchMock).not.toHaveBeenCalled();
    expect(onReconnecting).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(500);
    expect(FakeSocket.instances).toHaveLength(2);
    conn.close();
  });

  // VEZHA-222 x VEZHA-221: the client keepalive (an empty frame the CLIENT sends)
  // is not a frame the server delivered, so it must neither lift the probe gap
  // nor outlive a revocation.
  it('client keepalive frames do not lift the probe gap: a drop right after one is not probed again', async () => {
    fetchMock.mockResolvedValue(answer(503));
    const conn = connect({ clientKeepaliveMs: 2_000 });
    await openThenCut(); // probe 1 at t=0
    expect(probeCalls()).toBe(1);

    await vi.advanceTimersByTimeAsync(500); // backoff, second socket
    const second = FakeSocket.instances[1];
    second.accept();
    await vi.advanceTimersByTimeAsync(4_000); // two keepalives sent, nothing received
    expect(second.sent.length).toBeGreaterThanOrEqual(2);
    second.drop();
    await vi.advanceTimersByTimeAsync(0);

    expect(probeCalls()).toBe(1); // still inside the 15 s gap
    expect(onReconnecting).toHaveBeenCalledTimes(2);
    conn.close();
  });

  it('a socket that delivered a frame lifts the gap even with the keepalive running', async () => {
    fetchMock.mockResolvedValue(answer(503));
    const conn = connect({ clientKeepaliveMs: 2_000 });
    await openThenCut();
    await vi.advanceTimersByTimeAsync(500);
    const second = FakeSocket.instances[1];
    second.accept();
    second.onmessage?.({ data: new ArrayBuffer(1) });
    second.drop();
    await vi.advanceTimersByTimeAsync(0);
    expect(probeCalls()).toBe(2);
    conn.close();
  });

  it('a revoked connection leaves no keepalive timer and sends nothing more', async () => {
    fetchMock.mockResolvedValue(answer(403));
    const conn = connect({ clientKeepaliveMs: 2_000 });
    await vi.advanceTimersByTimeAsync(0);
    const first = FakeSocket.instances[0];
    first.accept();
    await vi.advanceTimersByTimeAsync(2_000);
    expect(first.sent).toHaveLength(1);
    first.drop();
    await vi.advanceTimersByTimeAsync(0);

    expect(onRevoked).toHaveBeenCalledTimes(1);
    expect(vi.getTimerCount()).toBe(0);
    await vi.advanceTimersByTimeAsync(60_000);
    expect(first.sent).toHaveLength(1);
    expect(FakeSocket.instances).toHaveLength(1);
    conn.close();
  });

  it('a revoked connection ignores a later reconnectNow()', async () => {
    fetchMock.mockResolvedValue(answer(403));
    const conn = connect();
    await openThenCut();
    conn.reconnectNow();
    await vi.advanceTimersByTimeAsync(60_000);
    expect(FakeSocket.instances).toHaveLength(1);
    expect(probeCalls()).toBe(1);
    conn.close();
  });
});
