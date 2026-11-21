import { probeServerAccess, serverAccessProbeUrl } from './access-probe';

/**
 * What a live-telemetry page should say about an EventSource that ended
 * CLOSED (VEZHA-221).
 *
 * A CLOSED EventSource means the browser got a refusal and gave up; it hides
 * which one, and the backend ends a revoked stream without a final event. The
 * page therefore asks the server's detail route once (see `access-probe.ts`):
 *   - `revoked`: 403/404 from the backend, access to the server was withdrawn,
 *     show the "access revoked" card;
 *   - `other`: anything else (still readable, 401, 5xx, network error, a
 *     proxy's HTML 403): keep the licence message such a refusal always showed.
 *
 * One instance per page. `explain` answers at most ONCE per instance (a CLOSED
 * source never reopens, and the probe must never loop) and `null` once the
 * page was destroyed, so a late answer sets nothing.
 */
export class ClosedStreamExplainer {
  private used = false;
  private destroyed = false;

  /** `null`: already explained, or the page is gone. */
  async explain(clusterId: string, serverId: string): Promise<'revoked' | 'other' | null> {
    if (this.used || this.destroyed) return null;
    this.used = true;
    const verdict = await probeServerAccess(serverAccessProbeUrl(clusterId, serverId));
    if (this.destroyed) return null;
    return verdict === 'revoked' ? 'revoked' : 'other';
  }

  /** Call from `ngOnDestroy`. */
  destroy(): void {
    this.destroyed = true;
  }
}
