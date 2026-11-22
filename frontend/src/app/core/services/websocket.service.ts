import { Injectable, inject } from '@angular/core';
import { AuthService } from '../auth/auth.service';
import { probeServerAccess } from './access-probe';

/**
 * Raw one-shot WebSocket connection — exposed for callers that need
 * full control (tests, legacy paths). For new code prefer
 * `connectReconnecting()` so you get stale-detection + retry for free.
 */
export interface WebSocketConnection {
  ws: WebSocket;
  close(): void;
}

export interface ReconnectingOptions {
  /**
   * How long to wait between inbound frames before we assume the
   * pipeline has stalled and force a reconnect. Set to 0 to disable.
   * Default 45 s — covers one missed 30 s heartbeat with slack.
   */
  staleThresholdMs?: number;
  /**
   * Grace period after a fresh (re)connect during which we expect to
   * see *any* inbound traffic. If the new socket opens but produces
   * zero frames within this window, the pipeline downstream of the
   * WS is probably still broken and waiting another full
   * `staleThresholdMs` is pointless — reconnect immediately.
   *
   * Default 10 s. Set to 0 to disable (fall back to stale watchdog
   * only). In practice a healthy session emits an initial prompt or
   * a heartbeat within 1–2 s of connect, so 10 s is very generous.
   */
  firstByteTimeoutMs?: number;
  /**
   * Interval at which the client emits a zero-length Binary frame
   * to keep middleboxes warm in the *upstream* direction (browser →
   * backend → NATS → ingress). The agent-side heartbeat already
   * handles the downstream leg; this closes the other half.
   *
   * Default 20 s. Set to 0 to disable. The empty frame is
   * indistinguishable from "user hit keys but typed nothing" so the
   * backend forwards it to the agent which writes 0 bytes to the
   * PTY (bash ignores) — pure pipeline plumbing, no protocol side
   * effect.
   */
  clientKeepaliveMs?: number;
  /** First back-off. Doubles each attempt, capped at `maxBackoffMs`. */
  initialBackoffMs?: number;
  /** Upper bound for back-off. Default 10 s. */
  maxBackoffMs?: number;
  /** Called every time the socket opens (including reconnects). */
  onOpen?: (ctx: { reconnect: boolean; attempt: number }) => void;
  /**
   * VEZHA-242: called once per successful RE-open, right after `onOpen`: the
   * socket that just opened replaced one that ended, so the agent side is a
   * NEW session (a new shell / a fresh VNC session). Never called for the
   * first open, and never after `close()` or a revocation stop (those detach
   * the socket handlers first). Views use it to show "agent restarted: new
   * session" instead of keeping their own first-connect state. `attempt` is
   * the number of retries that preceded this open.
   */
  onReconnected?: (ctx: { attempt: number }) => void;
  /** Called for every inbound message. */
  onMessage?: (ev: MessageEvent) => void;
  /** Called when a reconnect is scheduled (after close or stale). */
  onReconnecting?: (ctx: {
    reason: 'close' | 'stale' | 'error';
    idleMs: number;
    delayMs: number;
    attempt: number;
  }) => void;
  /** Called once the user explicitly closes or the component tears down. */
  onClose?: () => void;
  /**
   * VEZHA-221: HTTP route (a GET that runs the same server-access gate as
   * the socket, normally `serverAccessProbeUrl(clusterId, serverId)`) used to
   * learn WHY a socket ended. The browser hides the status of a failed
   * upgrade and the backend ends a revoked tunnel without a close frame, so
   * after a disconnect the service asks this route once (at most once per
   * disconnect, and at most once per `ACCESS_PROBE_MIN_GAP_MS` while upgrades
   * keep failing) before it schedules the next reconnect. A 403/404 from the
   * backend means access was revoked: the service stops for good and calls
   * `onRevoked`. Network errors, timeouts, 401 and 5xx are no verdict and the
   * bounded, jittered reconnect ladder goes on. Omit to never probe.
   */
  accessProbeUrl?: string;
  /**
   * VEZHA-221: called once when the probe found access revoked. The service
   * has already stopped (no further reconnects, no further probes); the
   * caller shows the reason. Not called by `close()`.
   */
  onRevoked?: () => void;
  /**
   * VEZHA-147: called once when the socket closed with the SESSION_ENDED close
   * reason: the agent reported the session itself over (the shell exited, the
   * docker exec ended, the VNC capture stopped). The service has already
   * stopped (no reconnect, no access probe), because a reconnect would open a
   * NEW session that ends at once for a shell that cannot start: a respawn
   * loop. The caller shows "[session ended]". Every other close (the agent's
   * connection ended, network loss, 1006, a stale socket) still reconnects.
   * Not called by `close()`.
   */
  onSessionEnded?: () => void;
}

export interface ReconnectingConnection {
  /** Currently active socket (or null during reconnect). */
  readonly socket: () => WebSocket | null;
  /** Queue-less send. Returns `false` if the socket isn't open. */
  send(data: string | ArrayBuffer | ArrayBufferView): boolean;
  /** `true` once the *first* open has completed and the socket is OPEN. */
  isConnected(): boolean;
  /** Force a reconnect now (closes current socket if open). */
  reconnectNow(): void;
  /** Tear down permanently — no further retries. */
  close(): void;
}

/** Longest a reconnect waits for the pre-reconnect cookie refresh. */
export const REFRESH_WAIT_CAP_MS = 5_000;

/**
 * Least time between two access probes of one connection while its upgrades
 * keep failing (VEZHA-221). A socket that delivered a frame lifts the limit, so the first
 * disconnect of a healthy session is always probed at once; during an outage
 * or an unexplained rejection the probes stay at most 4 a minute, a third of
 * the failed upgrades the ladder makes.
 */
export const ACCESS_PROBE_MIN_GAP_MS = 15_000;

/**
 * VEZHA-147: the reason of the close frame (code 1000) the backend sends when
 * the AGENT reported the tunnel's session over. It is the one close the
 * reconnecting socket does not retry. The backend's other tunnel close
 * ("the agent's connection ended": the agent's stream ended, e.g. an agent
 * restart) carries a different reason and is retried. Keep in step with
 * `SESSION_ENDED_CLOSE_REASON` in rust-backend grpc_modes.rs.
 */
export const SESSION_ENDED_CLOSE_REASON = 'the session ended';

@Injectable({ providedIn: 'root' })
export class WebSocketService {
  private readonly auth = inject(AuthService);

  /** TASK-039-D, closed in v1.11.30. WebSocket URLs no longer carry
   *  the access token in a `?token=` query string (browser history,
   *  proxy access logs, and Referer headers were leaking it).
   *  Same-origin upgrades attach the auth_token cookie automatically;
   *  the backend reads it via the existing extract_bearer_token
   *  cookie fallback. */
  private buildUrl(path: string): string {
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const host = window.location.host;
    return `${protocol}//${host}${path}`;
  }

  /**
   * Open a single WebSocket. The caller owns the `ws` and is
   * responsible for all lifecycle. Kept for back-compat.
   */
  connect(path: string): WebSocketConnection {
    const ws = new WebSocket(this.buildUrl(path));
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

  /**
   * Open a WebSocket with automatic reconnect + stale-detection.
   *
   * Behaviour:
   *   * Watchdog polls every 10 s. If the socket looks OPEN but
   *     nothing has arrived in `staleThresholdMs`, it force-closes
   *     the socket, which triggers the same reconnect path as a
   *     network drop.
   *   * On any close (network, server, stale-watchdog) we retry
   *     with exponential back-off starting at `initialBackoffMs`
   *     and capped at `maxBackoffMs`. A successful `onopen` resets
   *     the ladder.
   *   * `onMessage` is called with the same `MessageEvent` each WS
   *     fires, so callers see one stream regardless of how many
   *     underlying sockets existed. Binary frames carry an
   *     `ArrayBuffer` in `event.data` (we set `binaryType` for you).
   *   * Zero-byte frames (agents use these as tunnel heartbeats)
   *     still invoke `onMessage` — callers filter them out if they
   *     don't want the render tick.
   *   * `reconnectNow()` tears the current socket and reconnects
   *     immediately (useful after an auth token refresh).
   *   * `close()` cancels everything permanently and fires `onClose`.
   *     (A revocation stop fires `onRevoked` instead, not `onClose`.)
   *   * VEZHA-221: with `accessProbeUrl` set, each disconnect is
   *     followed by one authenticated probe GET before the next
   *     reconnect (rate-limited, see `ACCESS_PROBE_MIN_GAP_MS`). A
   *     403/404 from the backend means access to the server was
   *     revoked: no further reconnects, `onRevoked` fires once.
   *     Anything else keeps the bounded, jittered ladder going.
   */
  connectReconnecting(
    path: string,
    opts: ReconnectingOptions = {},
  ): ReconnectingConnection {
    // Tight defaults: the agent heartbeats every 30 s, so after 45 s
    // of silence the pipeline is definitely stalled. Catching it at
    // 45 s instead of 75 s means a single bad reconnect cycle
    // recovers in ~45 s total instead of ~85 s. Watchdog polls every
    // 5 s so we don't sit past the threshold by up to a full
    // tick. Back-off is snappier too — 0.5 s first, capped at 5 s.
    const staleThresholdMs = opts.staleThresholdMs ?? 45_000;
    const firstByteTimeoutMs = opts.firstByteTimeoutMs ?? 10_000;
    const clientKeepaliveMs = opts.clientKeepaliveMs ?? 20_000;
    const initialBackoffMs = opts.initialBackoffMs ?? 500;
    const maxBackoffMs = opts.maxBackoffMs ?? 5_000;
    const watchdogPollMs = 5_000;

    let ws: WebSocket | null = null;
    let lastRxAt = 0;
    let gotAnyFrame = false;
    let firstByteTimer: ReturnType<typeof setTimeout> | null = null;
    let staleTimer: ReturnType<typeof setInterval> | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    let keepaliveTimer: ReturnType<typeof setInterval> | null = null;
    let attempt = 0;
    let disposed = false;
    let hadFirstOpen = false;
    // VEZHA-221: when the access probe last ran (-Infinity = never / lifted
    // by a successful open) and whether one is in flight.
    let lastProbeAt = Number.NEGATIVE_INFINITY;
    let probing = false;
    // A probe answered 401 (the idle access cookie had expired): the next
    // disconnect, which follows the cookie refresh, may probe once more
    // without waiting out the gap. Armed only by a 401 that was not itself
    // such a retry, so it cannot chain.
    let reprobeAfterAuth = false;
    // Empty Uint8Array used as the client keepalive payload. Reused
    // across ticks — no allocation per interval.
    const EMPTY_FRAME = new Uint8Array(0);

    const cancelStale = () => {
      if (staleTimer !== null) {
        clearInterval(staleTimer);
        staleTimer = null;
      }
    };
    const cancelFirstByte = () => {
      if (firstByteTimer !== null) {
        clearTimeout(firstByteTimer);
        firstByteTimer = null;
      }
    };
    const cancelKeepalive = () => {
      if (keepaliveTimer !== null) {
        clearInterval(keepaliveTimer);
        keepaliveTimer = null;
      }
    };
    const cancelReconnect = () => {
      if (reconnectTimer !== null) {
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
    };

    const scheduleReconnect = (
      reason: 'close' | 'stale' | 'error',
      idleMs: number,
    ) => {
      if (disposed) return;
      if (reconnectTimer !== null) return;
      attempt += 1;
      // Bounded exponential ladder with "equal jitter" (VEZHA-212 style):
      // uniformly in [step/2, step], so tabs that lost the same backend
      // do not retry in lockstep, and never above `maxBackoffMs`.
      const step = Math.min(
        maxBackoffMs,
        initialBackoffMs * Math.pow(2, attempt - 1),
      );
      const delayMs = Math.round(step / 2 + Math.random() * (step / 2));
      opts.onReconnecting?.({ reason, idleMs, delayMs, attempt });
      reconnectTimer = setTimeout(() => {
        reconnectTimer = null;
        open();
      }, delayMs);
    };

    /**
     * VEZHA-221: a socket ended. Before the next reconnect, learn once
     * whether access to the server was revoked (the backend sends no close
     * frame, the browser hides the upgrade status). 403/404 from the
     * backend: stop for good and tell the caller. Anything else (network
     * error, timeout, 401, 5xx, 2xx): the ordinary ladder. One probe per
     * disconnect, never while one is in flight, and at most one per
     * `ACCESS_PROBE_MIN_GAP_MS` while upgrades keep failing.
     */
    const probeThenReconnect = async (
      reason: 'close' | 'stale' | 'error',
      idleMs: number,
    ): Promise<void> => {
      const url = opts.accessProbeUrl;
      if (
        !url ||
        disposed ||
        probing ||
        reconnectTimer !== null ||
        (!reprobeAfterAuth && Date.now() - lastProbeAt < ACCESS_PROBE_MIN_GAP_MS)
      ) {
        scheduleReconnect(reason, idleMs);
        return;
      }
      probing = true;
      const wasReprobe = reprobeAfterAuth;
      reprobeAfterAuth = false;
      lastProbeAt = Date.now();
      let verdict: Awaited<ReturnType<typeof probeServerAccess>> = 'unknown';
      try {
        verdict = await probeServerAccess(url);
      } finally {
        probing = false;
      }
      if (disposed) return; // closed (component destroyed) while we asked
      if (verdict === 'unauthenticated' && !wasReprobe) reprobeAfterAuth = true;
      if (verdict === 'revoked') {
        giveUpRevoked();
        return;
      }
      scheduleReconnect(reason, idleMs);
    };

    /** Stop for good: access to the server was revoked. */
    const giveUpRevoked = () => {
      disposed = true;
      cancelStale();
      cancelFirstByte();
      cancelKeepalive();
      cancelReconnect();
      if (ws) {
        ws.onopen = null;
        ws.onmessage = null;
        ws.onclose = null;
        ws.onerror = null;
        try {
          if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
            ws.close();
          }
        } catch { /* ignore */ }
        ws = null;
      }
      opts.onRevoked?.();
    };

    /** Stop for good: the agent reported the session over (VEZHA-147). */
    const giveUpSessionEnded = () => {
      if (disposed) return;
      disposed = true;
      cancelStale();
      cancelFirstByte();
      cancelKeepalive();
      cancelReconnect();
      if (ws) {
        ws.onopen = null;
        ws.onmessage = null;
        ws.onclose = null;
        ws.onerror = null;
        ws = null;
      }
      opts.onSessionEnded?.();
    };

    const armWatchdog = () => {
      if (staleThresholdMs <= 0) return;
      cancelStale();
      staleTimer = setInterval(() => {
        if (disposed) return;
        if (!ws || ws.readyState !== WebSocket.OPEN) return;
        const idleMs = Date.now() - lastRxAt;
        if (idleMs > staleThresholdMs) {
          // Force close → onclose → scheduleReconnect. The close
          // reason here is informational only; the server sees a
          // 1000 close.
          try { ws.close(1000, 'stale'); } catch { /* already closing */ }
        }
      }, watchdogPollMs);
    };

    /**
     * Refresh the auth_token cookie before reconnects.
     *
     * The backend mints `auth_token` with `Max-Age` equal to the
     * Keycloak access-token lifespan — Keycloak's default is 5
     * minutes. After ~5 min idle the browser drops the cookie. The
     * next WebSocket upgrade then arrives with no `auth_token` cookie
     * and the backend rejects with 401, which the browser surfaces
     * to JS as a generic close (code 1006) — there's no way for the
     * WS path to trigger Angular's HttpInterceptor refresh.
     *
     * Without intervention, every reconnect after the 5-minute mark
     * fails the same way and the FE shows "[disconnected,
     * reconnecting in Ns…]" forever. The user sees a terminal /
     * VNC / live-view session that never recovers.
     *
     * Fix: hit `/api/auth/refresh-cookie` before each reconnect so
     * the cookie is fresh when the upgrade hits the backend. We
     * skip the very first connect (cookies are still warm; we'd
     * just add a request to the open path). Refresh failures are
     * non-fatal — the open() below still runs; if the cookie really
     * is gone the user will land on the login page via the normal
     * 401 path on the next HTTP request.
     *
     * VEZHA-212: during a backend outage the refresh retries with its own
     * bounded backoff and keeps the session (only 401/403 clears it).
     * The reconnect must not sit behind that whole ladder, so we wait for
     * the refresh at most `REFRESH_WAIT_CAP_MS` and then open the socket
     * anyway; the refresh keeps running (shared, bounded) in the
     * background and the ladder in `scheduleReconnect` drives the next try.
     */
    const refreshCookieIfReconnect = async (): Promise<void> => {
      if (!hadFirstOpen) return;
      let capTimer: ReturnType<typeof setTimeout> | null = null;
      try {
        await Promise.race([
          this.auth.silentRefresh(),
          new Promise<void>((resolve) => {
            capTimer = setTimeout(resolve, REFRESH_WAIT_CAP_MS);
          }),
        ]);
      } catch {
        /* ignore — open() proceeds; cookie may still be valid */
      } finally {
        if (capTimer !== null) clearTimeout(capTimer);
      }
    };

    const open = () => {
      if (disposed) return;
      // Replace any existing socket.
      if (ws) {
        ws.onopen = null;
        ws.onmessage = null;
        ws.onclose = null;
        ws.onerror = null;
        try {
          if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
            ws.close();
          }
        } catch { /* ignore */ }
      }

      // Refresh cookie BEFORE creating the new WebSocket. Async
      // wrapper because `open()` itself stays sync — we kick the
      // socket creation into a microtask so callers (scheduleReconnect
      // setTimeout, etc.) don't have to await us.
      void refreshCookieIfReconnect().then(() => {
        if (disposed) return;
        openSocketNow();
      });
    };

    const openSocketNow = () => {
      const sock = new WebSocket(this.buildUrl(path));
      sock.binaryType = 'arraybuffer';
      ws = sock;
      lastRxAt = Date.now();
      gotAnyFrame = false;

      sock.onopen = () => {
        const reconnect = hadFirstOpen;
        hadFirstOpen = true;
        opts.onOpen?.({ reconnect, attempt });
        // VEZHA-242: a re-open is a new agent-side session.
        if (reconnect) opts.onReconnected?.({ attempt });
        // A successful connection resets the back-off ladder.
        attempt = 0;
        armWatchdog();
        armFirstByte();
        armKeepalive();
      };

      sock.onmessage = (ev: MessageEvent) => {
        lastRxAt = Date.now();
        // First byte — cancel the short grace timer; the pipeline
        // is visibly alive. The regular stale watchdog takes over.
        if (!gotAnyFrame) {
          gotAnyFrame = true;
          cancelFirstByte();
          // A socket that delivered data is a healthy session: its next drop
          // is probed at once. Lifting the gap on a bare open would let a
          // server that accepts and closes at once cost one probe per cycle.
          lastProbeAt = Number.NEGATIVE_INFINITY;
          reprobeAfterAuth = false;
        }
        opts.onMessage?.(ev);
      };

      sock.onclose = (ev?: CloseEvent) => {
        cancelStale();
        cancelFirstByte();
        cancelKeepalive();
        // VEZHA-147: the agent ended the session: stop for good. Only a
        // normal close (1000) with exactly this reason counts; the stale
        // watchdog's own close and every other reason keep reconnecting.
        if (ev && ev.code === 1000 && ev.reason === SESSION_ENDED_CLOSE_REASON) {
          giveUpSessionEnded();
          return;
        }
        const idleMs = Date.now() - lastRxAt;
        if (opts.accessProbeUrl) {
          void probeThenReconnect('close', idleMs);
        } else {
          scheduleReconnect('close', idleMs);
        }
      };

      sock.onerror = () => {
        // Don't reconnect here — onclose will fire right after and
        // own the reconnect. Double-scheduling is guarded anyway.
      };
    };

    const armFirstByte = () => {
      if (firstByteTimeoutMs <= 0) return;
      cancelFirstByte();
      firstByteTimer = setTimeout(() => {
        firstByteTimer = null;
        if (disposed || gotAnyFrame) return;
        // Socket opened but never emitted a frame — the pipeline
        // downstream of the WS is dead on arrival. Force a reconnect
        // instead of waiting the full stale threshold.
        try { ws?.close(1000, 'first-byte-timeout'); } catch { /* ignore */ }
      }, firstByteTimeoutMs);
    };

    const armKeepalive = () => {
      if (clientKeepaliveMs <= 0) return;
      cancelKeepalive();
      keepaliveTimer = setInterval(() => {
        if (disposed) return;
        if (!ws || ws.readyState !== WebSocket.OPEN) return;
        try { ws.send(EMPTY_FRAME); } catch { /* ignore — close will clean up */ }
      }, clientKeepaliveMs);
    };

    open();

    return {
      socket: () => ws,
      send(data) {
        if (ws && ws.readyState === WebSocket.OPEN) {
          ws.send(data);
          return true;
        }
        return false;
      },
      isConnected() {
        return !!ws && ws.readyState === WebSocket.OPEN;
      },
      reconnectNow() {
        if (disposed) return;
        try { ws?.close(1000, 'manual-reconnect'); } catch { /* ignore */ }
      },
      close() {
        disposed = true;
        cancelStale();
        cancelFirstByte();
        cancelKeepalive();
        cancelReconnect();
        if (ws) {
          ws.onopen = null;
          ws.onmessage = null;
          ws.onclose = null;
          ws.onerror = null;
          try {
            if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
              ws.close();
            }
          } catch { /* ignore */ }
          ws = null;
        }
        opts.onClose?.();
      },
    };
  }
}
