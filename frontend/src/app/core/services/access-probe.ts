/**
 * Why did my stream end? (VEZHA-221)
 *
 * The browser hides the HTTP status of a failed WebSocket upgrade (the page
 * only sees a generic close, code 1006) and of a failed EventSource (only
 * `readyState === CLOSED`). The backend ends a revoked session without a
 * close frame and without a final event (a 60 s watchdog tick cuts it, see
 * rust-backend/TESTING.md "Session watchdog"), so the client has to ask.
 *
 * The question is one cheap authenticated GET of the server's detail route
 * `GET /api/clusters/{cluster}/servers/{server}`. It runs the same membership
 * gate as the live-telemetry stream (a member, a cluster owner, an access-grant
 * holder or a platform admin passes; anyone else gets 403, a deleted server
 * 404), and `require_user` answers 403 for a blocked or deleted account first.
 * The terminal / VNC / docker-exec tunnels use the stricter Admin gate: a user
 * who was only demoted to Manager or Viewer still reads the server, so the
 * probe answers `accessible` and the tunnel keeps retrying with its bounded
 * backoff (known limit, see TESTING.md).
 *
 * Callers must probe at most ONCE per disconnect and never in a loop.
 */

/** What the probe learned. */
export type AccessProbeResult =
  /** 403 / 404 from the backend: access to the server was withdrawn. */
  | 'revoked'
  /** 2xx: the server is still readable by this session. */
  | 'accessible'
  /**
   * 401: no usable session cookie (an idle tab's access cookie expires before
   * the refresh runs). No verdict on the user's access, but a caller that is
   * about to refresh the cookie may ask once more afterwards.
   */
  | 'unauthenticated'
  /** Network error, timeout, 5xx, a 403/404 that is not the backend's own: no verdict. */
  | 'unknown';

/** Longest the probe waits for an answer; a hung proxy must not park a reconnect. */
export const ACCESS_PROBE_TIMEOUT_MS = 5_000;

/** The route the probe asks: the server's detail route. */
export function serverAccessProbeUrl(clusterId: string, serverId: string): string {
  return `/api/clusters/${encodeURIComponent(clusterId)}/servers/${encodeURIComponent(serverId)}`;
}

/**
 * One authenticated GET of `url`, classified. Never throws, never retries.
 *
 * A 403 / 404 counts as `revoked` only when it comes with a JSON body, which
 * is what the backend's `ApiError` always answers: an HTML 403/404 page of a
 * proxy or ingress in front of the backend is NOT a verdict on the user's
 * access and must not end a session that is merely behind a flaky proxy.
 * Uses `fetch` with the session cookie, exactly the credentials the WebSocket
 * upgrade carries.
 */
export async function probeServerAccess(
  url: string,
  timeoutMs: number = ACCESS_PROBE_TIMEOUT_MS,
): Promise<AccessProbeResult> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(url, {
      method: 'GET',
      credentials: 'include',
      cache: 'no-store',
      headers: { Accept: 'application/json' },
      signal: controller.signal,
    });
    try {
      await response.body?.cancel();
    } catch {
      /* the body is not needed */
    }
    if (response.status === 403 || response.status === 404) {
      const type = response.headers?.get('content-type') ?? '';
      return type.toLowerCase().includes('application/json') ? 'revoked' : 'unknown';
    }
    if (response.status === 401) return 'unauthenticated';
    return response.ok ? 'accessible' : 'unknown';
  } catch {
    return 'unknown';
  } finally {
    clearTimeout(timer);
  }
}
