import { INGEST_KIND_RANK, ingestKindOf, isIngesting, type IngestStateInput } from './server-ingest';

/**
 * VEZHA-208 E-UX2: two more states the backend now tells. F-6: a server of a blocked, deleted or paused
 * owner has its agent refused at the hello, so it is never "ingesting" whatever its licence says.
 * F-11: when the licence lookup failed nothing is known, so the page does not draw "ingesting" either.
 * Planted failures: `ownerBlocked` after the licence (or not at all); `licenceUnknown` mapped to
 * ingesting; `licenceUnknown` before the pause or the row's Ignore; two kinds with the same rank.
 */
const base: IngestStateInput = { ingestMode: 'Active', platformPaused: false };

describe('ingestKindOf, E-UX2', () => {
  it('an owner who is out outranks every other fact (the agent never gets as far as a policy)', () => {
    for (const platformPaused of [false, true]) {
      for (const ingestMode of ['Active', 'Ignore']) {
        expect(ingestKindOf({ ingestMode, platformPaused, ingestBlockedReason: 'ownerBlocked' })).toBe('ownerBlocked');
      }
    }
    expect(isIngesting({ ...base, ingestBlockedReason: 'ownerBlocked' })).toBe(false);
  });

  it('a failed licence lookup is "unknown": not ingesting, not a licence claim, but the pause and the Ignore still win', () => {
    const unknown: IngestStateInput = { ...base, ingestBlockedReason: 'licenceUnknown' };
    expect(ingestKindOf(unknown)).toBe('unknown');
    expect(isIngesting(unknown)).toBe(false);
    expect(ingestKindOf({ ...unknown, platformPaused: true })).toBe('platformPaused');
    expect(ingestKindOf({ ...unknown, ingestMode: 'Ignore' })).toBe('ignored');
  });

  it('every kind has its own rank, the healthy one first', () => {
    const ranks = Object.values(INGEST_KIND_RANK);
    expect(new Set(ranks).size).toBe(ranks.length);
    expect(INGEST_KIND_RANK.ingesting).toBe(Math.min(...ranks));
    expect(Object.keys(INGEST_KIND_RANK).sort()).toEqual(
      ['ignored', 'ingesting', 'licenceRequired', 'ownerBlocked', 'platformPaused', 'unknown'],
    );
  });
});
