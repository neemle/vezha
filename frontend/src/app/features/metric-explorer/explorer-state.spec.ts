import {
  API_MAX_INTERVAL,
  API_MIN_INTERVAL,
  AUTO_TARGET_BUCKETS,
  DEFAULT_URL_STATE,
  ExplorerUrlState,
  MAX_BUCKETS_PER_SERIES,
  MAX_SERIES,
  RANGE_PRESETS,
  RESOLUTIONS,
  allowedResolutions,
  autoResolution,
  bucketCount,
  dayBound,
  parseExplorerParams,
  presetDisabled,
  resolveResolution,
  toDateInput,
  toExplorerParams,
  windowFor,
} from './explorer-state';

const HOUR = 3_600_000;
const DAY = 24 * HOUR;

function params(query: string) {
  return new URLSearchParams(query);
}

describe('resolutions', () => {
  it('are the divisors of 60 inside the API limits of 1 to 60 minutes', () => {
    expect(API_MIN_INTERVAL).toBe(1);
    expect(API_MAX_INTERVAL).toBe(60);
    for (const m of RESOLUTIONS) {
      expect(m).toBeGreaterThanOrEqual(API_MIN_INTERVAL);
      expect(m).toBeLessThanOrEqual(API_MAX_INTERVAL);
      expect(60 % m).toBe(0);
    }
  });

  it('counts buckets by rounding up, with at least one', () => {
    expect(bucketCount(HOUR, 1)).toBe(60);
    expect(bucketCount(HOUR + 1, 60)).toBe(2);
    expect(bucketCount(1, 60)).toBe(1);
    expect(bucketCount(0, 60)).toBe(1);
  });

  it('allows a resolution only while the series stays within the bucket cap', () => {
    expect(allowedResolutions(6 * HOUR)).toEqual([...RESOLUTIONS]);
    expect(allowedResolutions(7 * DAY)).toEqual([5, 10, 15, 30, 60]);
    expect(allowedResolutions(30 * DAY)).toEqual([30, 60]);
    expect(bucketCount(30 * DAY, 15)).toBeGreaterThan(MAX_BUCKETS_PER_SERIES);
    expect(allowedResolutions(90 * DAY)).toEqual([60]);
  });

  it('allows nothing for a range longer than the cap at the coarsest resolution', () => {
    expect(allowedResolutions(200 * DAY)).toEqual([]);
  });

  it('picks as auto the finest resolution with at most the target number of buckets', () => {
    expect(autoResolution(HOUR)).toBe(1);
    expect(autoResolution(6 * HOUR)).toBe(1);
    expect(autoResolution(24 * HOUR)).toBe(5);
    expect(autoResolution(7 * DAY)).toBe(30);
    expect(bucketCount(7 * DAY, 30)).toBeLessThanOrEqual(AUTO_TARGET_BUCKETS);
  });

  it('falls back to the coarsest resolution when no one fits the target', () => {
    expect(autoResolution(30 * DAY)).toBe(60);
    expect(autoResolution(90 * DAY)).toBe(60);
  });

  it('uses the resolution chosen when the range allows it', () => {
    expect(resolveResolution(5, 6 * HOUR)).toEqual({ minutes: 5, adjusted: false });
    expect(resolveResolution('auto', 24 * HOUR)).toEqual({ minutes: 5, adjusted: false });
  });

  it('raises a resolution that is too fine for the range, and says so', () => {
    expect(resolveResolution(1, 7 * DAY)).toEqual({ minutes: 5, adjusted: true });
    expect(resolveResolution(1, 90 * DAY)).toEqual({ minutes: 60, adjusted: true });
  });

  it('stays inside the API limits even for a range nothing fits', () => {
    expect(resolveResolution(1, 400 * DAY)).toEqual({ minutes: 60, adjusted: true });
    expect(resolveResolution('auto', 400 * DAY).minutes).toBe(60);
  });
});

describe('presets', () => {
  it('are 1 h, 6 h, 24 h, 7 d, 30 d and 90 d (the history keeps 90 days)', () => {
    expect(RANGE_PRESETS.map((p) => [p.id, p.hours])).toEqual([
      ['1h', 1],
      ['6h', 6],
      ['24h', 24],
      ['7d', 168],
      ['30d', 720],
      ['90d', 2160],
    ]);
  });

  it('are all coarse enough for some resolution', () => {
    for (const p of RANGE_PRESETS) expect(allowedResolutions(p.hours * HOUR).length).toBeGreaterThan(0);
  });

  it('is disabled when longer than the history, enabled when equal, enabled without a span', () => {
    const span = { from: 0, to: 6 * HOUR };
    expect(presetDisabled(24, span)).toBe(true);
    expect(presetDisabled(6, span)).toBe(false);
    expect(presetDisabled(1, span)).toBe(false);
    expect(presetDisabled(24, null)).toBe(false);
  });
});

describe('dayBound', () => {
  it('reads the first and the last millisecond of a local day', () => {
    const start = dayBound('2026-03-05', false);
    const end = dayBound('2026-03-05', true);
    expect(new Date(start).getHours()).toBe(0);
    expect(new Date(end).getHours()).toBe(23);
    expect(end - start).toBeGreaterThan(22 * HOUR);
    expect(toDateInput(start)).toBe('2026-03-05');
  });

  it.each(['', '2026-3-5', '2026-02-31', '2026-13-01', 'abc', '2026-03-05T10:00', '2026-00-10'])(
    'refuses %j',
    (value) => {
      expect(dayBound(value, false)).toBeNaN();
    },
  );
});

describe('windowFor', () => {
  const span = { from: Date.UTC(2026, 0, 1), to: Date.UTC(2026, 0, 31) };
  const now = Date.UTC(2026, 5, 1);

  it('counts a preset back from the newest data', () => {
    expect(windowFor({ id: '6h', from: '', to: '' }, span, now)).toEqual({
      from: span.to - 6 * HOUR,
      to: span.to,
    });
  });

  it('counts a preset back from now when the span is unknown', () => {
    expect(windowFor({ id: '1h', from: '', to: '' }, null, now)).toEqual({ from: now - HOUR, to: now });
  });

  it('refuses an unknown preset', () => {
    expect(windowFor({ id: '5y', from: '', to: '' }, span, now)).toBeNull();
  });

  it('cuts a custom range to the history', () => {
    const win = windowFor({ id: 'custom', from: '2025-12-01', to: '2026-01-10' }, span, now);
    expect(win?.from).toBe(span.from);
    expect(new Date(win?.to as number).getDate()).toBe(10);
  });

  it('refuses a custom range with a missing, invalid or reversed day', () => {
    expect(windowFor({ id: 'custom', from: '', to: '2026-01-10' }, span, now)).toBeNull();
    expect(windowFor({ id: 'custom', from: '2026-01-10', to: 'x' }, span, now)).toBeNull();
    expect(windowFor({ id: 'custom', from: '2026-01-12', to: '2026-01-10' }, span, now)).toBeNull();
  });

  it('refuses a custom range that lies wholly outside the history', () => {
    expect(windowFor({ id: 'custom', from: '2025-01-01', to: '2025-02-01' }, span, now)).toBeNull();
    expect(windowFor({ id: 'custom', from: '2026-03-01', to: '2026-03-05' }, span, now)).toBeNull();
  });

  it('accepts a custom range as it is when the span is unknown', () => {
    expect(windowFor({ id: 'custom', from: '2026-01-01', to: '2026-01-02' }, null, now)).not.toBeNull();
  });
});

describe('URL state', () => {
  it('reads the defaults from an empty query', () => {
    expect(parseExplorerParams(params(''))).toEqual(DEFAULT_URL_STATE);
  });

  it('reads a full state', () => {
    const state = parseExplorerParams(
      params('range=24h&res=15&m=cpu.total_pct&m=mem.free_pct'),
    );
    expect(state).toEqual({
      range: { id: '24h', from: '', to: '' },
      resolution: 15,
      keys: ['cpu.total_pct', 'mem.free_pct'],
    });
  });

  it('reads a custom range with its days', () => {
    expect(parseExplorerParams(params('range=custom&from=2026-01-01&to=2026-01-05')).range).toEqual({
      id: 'custom',
      from: '2026-01-01',
      to: '2026-01-05',
    });
  });

  it('falls back to the default range for a custom range with bad days', () => {
    expect(parseExplorerParams(params('range=custom&from=nope&to=2026-01-05')).range.id).toBe('6h');
    expect(parseExplorerParams(params('range=custom')).range.id).toBe('6h');
  });

  it('falls back for an unknown range or resolution, and never reads a resolution outside the API limits', () => {
    expect(parseExplorerParams(params('range=forever')).range.id).toBe('6h');
    expect(parseExplorerParams(params('res=7')).resolution).toBe('auto');
    expect(parseExplorerParams(params('res=0')).resolution).toBe('auto');
    expect(parseExplorerParams(params('res=61')).resolution).toBe('auto');
    expect(parseExplorerParams(params('res=-5')).resolution).toBe('auto');
    expect(parseExplorerParams(params('res=abc')).resolution).toBe('auto');
  });

  it('keeps only valid, distinct keys and at most the series cap', () => {
    const many = Array.from({ length: 20 }, (_, i) => `m=k.${i}`).join('&');
    expect(parseExplorerParams(params(many)).keys.length).toBe(MAX_SERIES);
    expect(parseExplorerParams(params('m=a.b&m=a.b&m=has space&m=&m=x.y')).keys).toEqual(['a.b', 'x.y']);
  });

  it('does not let a hostile query shape a key: markup and an over-long key are dropped', () => {
    const state = parseExplorerParams(
      params(`m=${encodeURIComponent('<script>alert(1)</script>')}&m=${'a'.repeat(300)}&m=ok.key`),
    );
    expect(state.keys).toEqual(['ok.key']);
  });

  it('writes a default as no parameter, and a state as parameters', () => {
    expect(toExplorerParams(DEFAULT_URL_STATE)).toEqual({
      range: null,
      from: null,
      to: null,
      res: null,
      m: null,
    });
    const state: ExplorerUrlState = {
      range: { id: 'custom', from: '2026-01-01', to: '2026-01-05' },
      resolution: 30,
      keys: ['a.b', 'c.d'],
    };
    expect(toExplorerParams(state)).toEqual({
      range: 'custom',
      from: '2026-01-01',
      to: '2026-01-05',
      res: '30',
      m: ['a.b', 'c.d'],
    });
  });

  it('leaves a key out of the address that the reader would drop, so a reload shows what the link says', () => {
    const state: ExplorerUrlState = {
      range: { id: '6h', from: '', to: '' },
      resolution: 'auto',
      keys: ['=cmd|calc', 'cpu.total_pct', 'has space'],
    };
    expect(toExplorerParams(state)['m']).toEqual(['cpu.total_pct']);
    expect(toExplorerParams({ ...state, keys: ['=cmd|calc'] })['m']).toBeNull();
  });

  it('round-trips a state through a query string', () => {
    const state: ExplorerUrlState = {
      range: { id: '7d', from: '', to: '' },
      resolution: 10,
      keys: ['net.rx_kib_s', 'cpu.total_pct'],
    };
    const written = toExplorerParams(state);
    const query = new URLSearchParams();
    for (const [name, value] of Object.entries(written)) {
      if (Array.isArray(value)) value.forEach((v) => query.append(name, v));
      else if (value !== null) query.set(name, value);
    }
    expect(parseExplorerParams(query)).toEqual(state);
  });
});
