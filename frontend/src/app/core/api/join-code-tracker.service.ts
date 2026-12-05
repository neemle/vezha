import { Injectable } from '@angular/core';

/** What the page knows about the join code it minted last for a cluster: when, and until when. Never the code. */
export interface OutstandingJoinCode {
  mintedAt: number;
  expiresAt: number;
}

/**
 * VEZHA-208 E-UX1 (e2e finding 7): a cluster holds ONE outstanding join code, so minting a second one
 * silently voids the first, and the agent that was about to use it is refused with "Invalid or expired
 * code". The server cannot be asked whether a code is outstanding (that would be a read route of its
 * own), so the browser remembers the expiry of the code it minted: the Servers page asks before it
 * voids a code that is still alive, even after the operator left the page and came back.
 *
 * Only the instants are kept, in memory: not the code (the secret is shown once, on the card), not in
 * storage. A code minted from another browser or by another member is not known here; the server's
 * answer to the mint (`replacedPrevious`) tells about that one after the fact.
 */
@Injectable({ providedIn: 'root' })
export class JoinCodeTracker {
  private readonly minted = new Map<string, OutstandingJoinCode>();

  /** Remembers the code a mint of `clusterId` returned. A malformed expiry remembers nothing. */
  remember(clusterId: string, expiresAtIso: string, now: number = Date.now()): void {
    const expiresAt = Date.parse(expiresAtIso);
    if (Number.isNaN(expiresAt)) {
      this.minted.delete(clusterId);
      return;
    }
    this.minted.set(clusterId, { mintedAt: now, expiresAt });
  }

  /** The code of `clusterId` that is still valid at `now`, or null (none minted here, or it has expired). */
  outstanding(clusterId: string, now: number = Date.now()): OutstandingJoinCode | null {
    const known = this.minted.get(clusterId);
    if (known === undefined) return null;
    if (known.expiresAt <= now) {
      this.minted.delete(clusterId);
      return null;
    }
    return known;
  }

  /** The cluster's code is gone (the cluster page was left for good, a test). */
  forget(clusterId: string): void {
    this.minted.delete(clusterId);
  }
}
