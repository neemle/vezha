import { TestBed } from '@angular/core/testing';
import {
  ReconnectingOptions,
  SESSION_ENDED_CLOSE_REASON,
  WebSocketService,
} from './websocket.service';
import { AuthService } from '../auth/auth.service';

/**
 * VEZHA-147: the backend now closes a tunnel socket when the agent side ends.
 * A close for a SESSION the agent reported over (the shell exited, or failed to
 * start) must not be retried: a successful reopen resets the back-off, so a
 * shell that ends at once would respawn about every 0.5 s with an audit row
 * each time. Every other close (the agent's connection ended = an agent
 * restart, network loss, 1006, the stale watchdog) keeps reconnecting.
 */
describe('WebSocketService session end (VEZHA-147)', () => {
  class FakeSocket {
    static readonly CONNECTING = 0;
    static readonly OPEN = 1;
    static readonly CLOSING = 2;
    static readonly CLOSED = 3;
    static instances: FakeSocket[] = [];
    readyState = FakeSocket.CONNECTING;
    binaryType = '';
    onopen: (() => void) | null = null;
    onclose: ((ev: { code: number; reason: string }) => void) | null = null;
    onmessage: ((ev: unknown) => void) | null = null;
    onerror: (() => void) | null = null;
    constructor(public url: string) {
      FakeSocket.instances.push(this);
    }
    send() {}
    close() {
      this.readyState = FakeSocket.CLOSED;
    }
    accept() {
      this.readyState = FakeSocket.OPEN;
      this.onopen?.();
    }
    /** The server's close frame arrived. */
    closedBy(code: number, reason: string) {
      this.readyState = FakeSocket.CLOSED;
      this.onclose?.({ code, reason });
    }
  }

  const PROBE_URL = '/api/clusters/c1/servers/s1';
  let onSessionEnded: ReturnType<typeof vi.fn>;
  let onReconnecting: ReturnType<typeof vi.fn>;
  let onReconnected: ReturnType<typeof vi.fn>;
  let fetchMock: ReturnType<typeof vi.fn>;

  function connect(extra: Record<string, unknown> = {}) {
    TestBed.configureTestingModule({
      providers: [
        WebSocketService,
        { provide: AuthService, useValue: { silentRefresh: vi.fn(async () => true) } },
      ],
    });
    const options = {
      staleThresholdMs: 0,
      firstByteTimeoutMs: 0,
      clientKeepaliveMs: 0,
      onSessionEnded,
      onReconnecting,
      onReconnected,
      ...extra,
    } as ReconnectingOptions;
    return TestBed.inject(WebSocketService).connectReconnecting(
      '/api/clusters/c1/servers/s1/terminal',
      options,
    );
  }

  beforeEach(() => {
    FakeSocket.instances = [];
    onSessionEnded = vi.fn();
    onReconnecting = vi.fn();
    onReconnected = vi.fn();
    fetchMock = vi.fn(async () => ({
      ok: true,
      status: 200,
      headers: { get: () => 'application/json' },
      body: null,
    }));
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

  it('the wire reason is the one the backend sends', () => {
    // rust-backend grpc_modes.rs SESSION_ENDED_CLOSE_REASON, pinned there as well
    expect(SESSION_ENDED_CLOSE_REASON).toBe('the session ended');
  });

  it('a close with the session-ended reason does not reconnect and reports the end once', async () => {
    const conn = connect({ accessProbeUrl: PROBE_URL });
    await vi.advanceTimersByTimeAsync(0);
    FakeSocket.instances[0].accept();
    FakeSocket.instances[0].closedBy(1000, SESSION_ENDED_CLOSE_REASON);
    await vi.advanceTimersByTimeAsync(0);

    expect(onSessionEnded).toHaveBeenCalledTimes(1);
    expect(onReconnecting).not.toHaveBeenCalled();

    // a shell that ended must stay ended: no new socket, no probe, no timers left
    await vi.advanceTimersByTimeAsync(10 * 60_000);
    expect(FakeSocket.instances).toHaveLength(1);
    expect(fetchMock).not.toHaveBeenCalled();
    expect(conn.isConnected()).toBe(false);
    expect(vi.getTimerCount()).toBe(0);
    conn.close();
  });

  it('a shell that exits at once does not respawn in a loop (the case QA found)', async () => {
    // every socket is opened, then closed by the backend with the session-ended
    // reason right away: before the fix the service reopened about every 0.5 s
    const conn = connect();
    for (let round = 0; round < 3; round++) {
      await vi.advanceTimersByTimeAsync(0);
      const sock = FakeSocket.instances[FakeSocket.instances.length - 1];
      sock.accept();
      sock.closedBy(1000, SESSION_ENDED_CLOSE_REASON);
      await vi.advanceTimersByTimeAsync(60_000);
    }
    expect(FakeSocket.instances).toHaveLength(1);
    expect(onReconnected).not.toHaveBeenCalled();
    expect(onSessionEnded).toHaveBeenCalledTimes(1);
    conn.close();
  });

  const reconnectingCloses: Array<[string, number, string]> = [
    ["the agent's connection ended (an agent restart)", 1000, "the agent's connection ended"],
    ['a network loss without a close frame (1006)', 1006, ''],
    ['a normal close with no reason', 1000, ''],
    ['the stale watchdog and the first-byte timeout (1000)', 1000, 'stale'],
    ['the session-ended text with another code', 1011, SESSION_ENDED_CLOSE_REASON],
    ['a different text', 1000, 'the session ended.'],
  ];
  for (const [what, code, reason] of reconnectingCloses) {
    it(`still reconnects after ${what}`, async () => {
      const conn = connect();
      await vi.advanceTimersByTimeAsync(0);
      FakeSocket.instances[0].accept();
      FakeSocket.instances[0].closedBy(code, reason);
      await vi.advanceTimersByTimeAsync(0);

      expect(onSessionEnded).not.toHaveBeenCalled();
      expect(onReconnecting).toHaveBeenCalledTimes(1);
      await vi.advanceTimersByTimeAsync(10_000);
      expect(FakeSocket.instances).toHaveLength(2);
      FakeSocket.instances[1].accept();
      expect(onReconnected).toHaveBeenCalledTimes(1);
      conn.close();
    });
  }

  it('an agent restart reconnects and the reconnected session may still end for good', async () => {
    const conn = connect();
    await vi.advanceTimersByTimeAsync(0);
    FakeSocket.instances[0].accept();
    // the agent restarted: its stream ended, the tunnel closed with the stream-end reason
    FakeSocket.instances[0].closedBy(1000, "the agent's connection ended");
    await vi.advanceTimersByTimeAsync(10_000);
    expect(FakeSocket.instances).toHaveLength(2);
    FakeSocket.instances[1].accept();
    expect(onReconnected).toHaveBeenCalledTimes(1);
    // the new shell exits: now it stays ended
    FakeSocket.instances[1].closedBy(1000, SESSION_ENDED_CLOSE_REASON);
    await vi.advanceTimersByTimeAsync(60_000);
    expect(FakeSocket.instances).toHaveLength(2);
    expect(onSessionEnded).toHaveBeenCalledTimes(1);
    conn.close();
  });

  it('a close without a close event (older fakes, a destroyed socket) reconnects as before', async () => {
    const conn = connect();
    await vi.advanceTimersByTimeAsync(0);
    FakeSocket.instances[0].accept();
    (FakeSocket.instances[0].onclose as unknown as () => void)();
    await vi.advanceTimersByTimeAsync(10_000);
    expect(FakeSocket.instances).toHaveLength(2);
    expect(onSessionEnded).not.toHaveBeenCalled();
    conn.close();
  });
});
