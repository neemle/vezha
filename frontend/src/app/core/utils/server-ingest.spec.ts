import { INGEST_KIND_RANK, ingestKindOf, isIngesting, type IngestStateInput } from './server-ingest';

/**
 * VEZHA-208 E-UX1 (e2e finding 6): a server without a licence is online and its row says `Active`,
 * but its agent sends nothing. Every page asks this one rule.
 * Planted failures: ignore `ingestBlockedReason`; test the pause flag before the licence; call a
 * `platformPaused` server with `ingestMode: Active` ingesting.
 */
const base: IngestStateInput = { ingestMode: 'Active', platformPaused: false };

describe('ingestKindOf', () => {
  it('a licensed, unpaused, Active server ingests', () => {
    expect(ingestKindOf(base)).toBe('ingesting');
    expect(isIngesting(base)).toBe(true);
  });

  it('a server whose row says Active but holds no licence is NOT ingesting (the e2e finding)', () => {
    const server: IngestStateInput = { ...base, ingestBlockedReason: 'licenceRequired' };
    expect(ingestKindOf(server)).toBe('licenceRequired');
    expect(isIngesting(server)).toBe(false);
  });

  it('every reason maps to its own kind', () => {
    expect(ingestKindOf({ ...base, ingestBlockedReason: 'platformPaused' })).toBe('platformPaused');
    expect(ingestKindOf({ ...base, ingestBlockedReason: 'ignoreMode' })).toBe('ignored');
  });

  it('works without the backend field: the pause flag and the row mode still count', () => {
    expect(ingestKindOf({ ...base, platformPaused: true })).toBe('platformPaused');
    expect(ingestKindOf({ ...base, ingestMode: 'Ignore' })).toBe('ignored');
    // anything that is not exactly Active is not ingesting (the backend fails closed the same way)
    expect(ingestKindOf({ ...base, ingestMode: 'Paused' })).toBe('ignored');
    expect(ingestKindOf({ ...base, ingestMode: '' })).toBe('ignored');
  });

  it('the licence is the first reason, then the pause, then the row (the order of the agent policy)', () => {
    expect(
      ingestKindOf({ ingestMode: 'Ignore', platformPaused: true, ingestBlockedReason: 'licenceRequired' }),
    ).toBe('licenceRequired');
    expect(ingestKindOf({ ingestMode: 'Ignore', platformPaused: true })).toBe('platformPaused');
  });

  it('an unknown reason from a newer backend does not make the server look blocked by itself', () => {
    const server = { ...base, ingestBlockedReason: 'somethingNew' } as unknown as IngestStateInput;
    expect(ingestKindOf(server)).toBe('ingesting');
  });
});

describe('INGEST_KIND_RANK', () => {
  it('puts the healthy kind first and the one that needs action last', () => {
    const order = Object.entries(INGEST_KIND_RANK)
      .sort((a, b) => a[1] - b[1])
      .map(([kind]) => kind);
    // E-UX2 added `unknown` (the licence could not be read) and `ownerBlocked` (the agent is refused):
    // the existing four keep their relative order
    expect(order).toEqual([
      'ingesting', 'platformPaused', 'ignored', 'unknown', 'licenceRequired', 'ownerBlocked',
    ]);
  });
});
