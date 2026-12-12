import { JoinCodeTracker } from './join-code-tracker.service';

/**
 * VEZHA-208 E-UX1 (finding 7): the browser remembers WHEN the join code it minted expires (never the code),
 * so the Servers page can ask before it voids a code that is still alive.
 * Planted failures: keep a code after it expired; key the memory by anything but the cluster; store the code.
 */
describe('JoinCodeTracker', () => {
  const NOW = Date.parse('2026-12-05T10:00:00Z');
  const IN_10_MIN = '2026-12-05T10:10:00Z';

  it('knows nothing before a mint', () => {
    expect(new JoinCodeTracker().outstanding('c1', NOW)).toBeNull();
  });

  it('a code minted now is outstanding until its expiry, with the instants of the mint', () => {
    const tracker = new JoinCodeTracker();
    tracker.remember('c1', IN_10_MIN, NOW);
    expect(tracker.outstanding('c1', NOW + 1000)).toEqual({ mintedAt: NOW, expiresAt: Date.parse(IN_10_MIN) });
    expect(tracker.outstanding('c1', Date.parse(IN_10_MIN) - 1)).not.toBeNull();
  });

  it('is not outstanding at its expiry or after (the server redeems with a strict "after now")', () => {
    const tracker = new JoinCodeTracker();
    tracker.remember('c1', IN_10_MIN, NOW);
    expect(tracker.outstanding('c1', Date.parse(IN_10_MIN))).toBeNull();
    expect(tracker.outstanding('c1', Date.parse(IN_10_MIN) + 60_000)).toBeNull();
    // and it stays forgotten
    expect(tracker.outstanding('c1', NOW)).toBeNull();
  });

  it('a cluster has its own code: another cluster is not asked about', () => {
    const tracker = new JoinCodeTracker();
    tracker.remember('c1', IN_10_MIN, NOW);
    expect(tracker.outstanding('c2', NOW + 1000)).toBeNull();
  });

  it('a second mint replaces the first one of the cluster', () => {
    const tracker = new JoinCodeTracker();
    tracker.remember('c1', IN_10_MIN, NOW);
    tracker.remember('c1', '2026-12-05T10:15:00Z', NOW + 300_000);
    expect(tracker.outstanding('c1', NOW + 301_000)).toEqual({
      mintedAt: NOW + 300_000,
      expiresAt: Date.parse('2026-12-05T10:15:00Z'),
    });
  });

  it('a malformed expiry remembers nothing (and drops what was there)', () => {
    const tracker = new JoinCodeTracker();
    tracker.remember('c1', IN_10_MIN, NOW);
    tracker.remember('c1', 'not a date', NOW);
    expect(tracker.outstanding('c1', NOW)).toBeNull();
  });

  it('forget drops the cluster', () => {
    const tracker = new JoinCodeTracker();
    tracker.remember('c1', IN_10_MIN, NOW);
    tracker.forget('c1');
    expect(tracker.outstanding('c1', NOW + 1)).toBeNull();
  });

  it('holds instants only: nothing in it is the code', () => {
    const tracker = new JoinCodeTracker();
    tracker.remember('c1', IN_10_MIN, NOW);
    expect(JSON.stringify(tracker.outstanding('c1', NOW + 1))).toBe(
      JSON.stringify({ mintedAt: NOW, expiresAt: Date.parse(IN_10_MIN) }),
    );
  });
});
