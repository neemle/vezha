import { csvText, buildCsv, safeFileName } from './csv-export';
import { formatBucket } from './chart-config';
import { buildDataset } from './explorer-series';
import {
  DEFAULT_URL_STATE,
  MAX_BUCKETS_PER_SERIES,
  MAX_SERIES,
  RESOLUTIONS,
  allowedResolutions,
  autoResolution,
  bucketCount,
  parseExplorerParams,
  resolveResolution,
  toExplorerParams,
} from './explorer-state';
import { describeMetric, buildLookup, isMetricKey } from '../../core/utils/metric-matcher';
import { METRIC_DESCRIPTORS, METRIC_GROUPS, METRIC_UNITS } from '../../core/models/metric-catalog.seed';

/**
 * VEZHA-208 S13a QA: hostile input against the URL reader, the CSV writer and the matcher. The
 * author's specs pin the happy and the planted cases; these pin what an attacker or a corrupted
 * link can send.
 */

function query(pairs: [string, string][]): URLSearchParams {
  const p = new URLSearchParams();
  for (const [k, v] of pairs) p.append(k, v);
  return p;
}

const DAY = 86_400_000;

describe('QA: the URL reader against hostile input', () => {
  const hostileKeys = [
    '<script>alert(1)</script>',
    '"><img src=x onerror=alert(1)>',
    'javascript:alert(1)',
    '=cmd|calc',
    '\uff1dcmd',
    'a b',
    ' cpu.total_pct',
    'cpu.total_pct ',
    'cpu.total_pct\n',
    'cpu.total_pct\u0000',
    '\u043a\u043b\u044e\u0447',
    'cpu\u202etotal',
    'a'.repeat(201),
    '',
    '..%2F..',
    'a/b',
    "x'y",
    'a;b',
  ];

  it('accepts none of the hostile keys and keeps the plain ones next to them', () => {
    const state = parseExplorerParams(
      query([...hostileKeys.map((k): [string, string] => ['m', k]), ['m', 'cpu.total_pct'], ['m', 'a:b-c_d.e']]),
    );
    expect(state.keys).toEqual(['cpu.total_pct', 'a:b-c_d.e']);
  });

  it('treats the names of Object.prototype members as plain keys that match no entry', () => {
    const state = parseExplorerParams(query([['m', '__proto__'], ['m', 'constructor'], ['m', 'toString']]));
    expect(state.keys).toEqual(['__proto__', 'constructor', 'toString']);
    const lookup = buildLookup(METRIC_DESCRIPTORS, METRIC_GROUPS, METRIC_UNITS);
    for (const key of state.keys) {
      const info = describeMetric(key, lookup);
      expect(info.known).toBe(false);
      expect(info.unit).toBe('none');
      expect(info.alertable).toBe(true);
    }
    // a plain object must not have been polluted by any of it
    expect(({} as Record<string, unknown>)['polluted']).toBeUndefined();
    expect(Object.prototype.hasOwnProperty.call(Object.prototype, 'polluted')).toBe(false);
  });

  it('round-trips what it accepted: parse(write(state)) is the state', () => {
    const first = parseExplorerParams(
      query([['range', '7d'], ['res', '15'], ['m', 'cpu.total_pct'], ['m', '__proto__'], ['m', 'a b']]),
    );
    const written = toExplorerParams(first);
    const pairs: [string, string][] = [];
    for (const [k, v] of Object.entries(written)) {
      if (v === null) continue;
      for (const one of Array.isArray(v) ? v : [v]) pairs.push([k, one]);
    }
    expect(parseExplorerParams(query(pairs))).toEqual(first);
  });

  it('never writes a key the reader would refuse (a history key with odd characters stays out)', () => {
    const written = toExplorerParams({ ...DEFAULT_URL_STATE, keys: ['cpu.total_pct', '<b>x</b>', '=cmd|calc', 'ok_key'] });
    expect(written['m']).toEqual(['cpu.total_pct', 'ok_key']);
    expect(toExplorerParams({ ...DEFAULT_URL_STATE, keys: ['<b>x</b>'] })['m']).toBeNull();
  });

  it('caps the keys at the series limit however many a link carries', () => {
    const many = Array.from({ length: 500 }, (_, i): [string, string] => ['m', `k${i}`]);
    expect(parseExplorerParams(query(many)).keys).toHaveLength(MAX_SERIES);
  });

  it('survives a very long query without a slow path', () => {
    const start = performance.now();
    const long = Array.from({ length: 50_000 }, (_, i): [string, string] => ['m', `${'x'.repeat(150)}${i}`]);
    parseExplorerParams(query(long));
    expect(performance.now() - start).toBeLessThan(2000);
  });

  it.each(['__proto__', 'constructor', 'week', '', '6H', ' 6h', '6h ', 'custom '])(
    'falls back to the default range for range=%j',
    (range) => {
      expect(parseExplorerParams(query([['range', range]])).range).toEqual(DEFAULT_URL_STATE.range);
    },
  );

  it.each(['0', '-1', '3', '61', '90', 'NaN', 'Infinity', '', 'abc', '1e3', '15x', '999999999999'])(
    'falls back to auto for res=%j',
    (res) => {
      expect(parseExplorerParams(query([['res', res]])).resolution).toBe('auto');
    },
  );

  it('takes only a resolution the API accepts, whatever number-like spelling the link uses', () => {
    // Number() reads these as 10, 15 and 5; the value that reaches the request is the number
    for (const spelling of ['10', '10.0', ' 10 ', '0x0A', '1e1', '+10']) {
      const res = parseExplorerParams(query([['res', spelling]])).resolution;
      expect(res === 'auto' || RESOLUTIONS.includes(res as number)).toBe(true);
    }
  });

  it.each([
    ['2026-02-31', '2026-03-01'],
    ['2026-13-01', '2026-13-02'],
    ['2026-1-1', '2026-1-2'],
    ['2026-01-01T00:00', '2026-01-02'],
    ['<script>', '2026-01-02'],
    ['2026-01-01', ''],
    ['', ''],
    ['0000-00-00', '9999-99-99'],
  ])('falls back from custom when the days are %j and %j', (from, to) => {
    expect(parseExplorerParams(query([['range', 'custom'], ['from', from], ['to', to]])).range.id).toBe('6h');
  });
});

describe('QA: the bucket cap and the API span', () => {
  it('never lets a window with more than the cap of buckets through, at any length', () => {
    for (const days of [0.01, 0.5, 1, 7, 30, 90, 91, 365, 3650, 36500]) {
      const ms = days * DAY;
      const res = resolveResolution('auto', ms);
      expect(res.minutes).toBeGreaterThanOrEqual(1);
      expect(res.minutes).toBeLessThanOrEqual(60);
      const chosen = resolveResolution(1, ms);
      expect(chosen.minutes).toBeGreaterThanOrEqual(1);
      expect(chosen.minutes).toBeLessThanOrEqual(60);
      if (bucketCount(ms, 60) <= MAX_BUCKETS_PER_SERIES) {
        expect(bucketCount(ms, chosen.minutes)).toBeLessThanOrEqual(MAX_BUCKETS_PER_SERIES);
      }
    }
  });

  it('allows the whole 90 days of the server retention at 60 minutes', () => {
    expect(allowedResolutions(90 * DAY)).toEqual([60]);
    expect(allowedResolutions(92 * DAY)).toEqual([]);
    // a window longer than 91 days cannot meet the cap: the request goes out at 60 minutes anyway
    expect(resolveResolution('auto', 365 * DAY).minutes).toBe(60);
    expect(resolveResolution(5, 365 * DAY)).toEqual({ minutes: 60, adjusted: true });
  });
});

describe('QA: the boundaries of the bucket limits (plants B3 and a cap boundary the author never planted)', () => {
  const MIN = 60_000;

  it('auto takes the finest resolution whose bucket count is AT MOST the target of 500', () => {
    expect(autoResolution(500 * MIN)).toBe(1); // exactly 500 buckets at 1 min
    expect(autoResolution(501 * MIN)).toBe(2);
    expect(autoResolution(1000 * MIN)).toBe(2); // exactly 500 at 2 min
    expect(autoResolution(1001 * MIN)).toBe(5);
  });

  it('allows a resolution whose bucket count is exactly the cap, and refuses one bucket more', () => {
    expect(bucketCount(2200 * 60 * MIN, 60)).toBe(MAX_BUCKETS_PER_SERIES);
    expect(allowedResolutions(2200 * 60 * MIN)).toEqual([60]);
    expect(allowedResolutions((2200 * 60 + 1) * MIN)).toEqual([]);
    expect(allowedResolutions(2200 * 30 * MIN)).toEqual([30, 60]);
  });
});

describe('QA: the axis label formatter (cached Intl formatter, F-4)', () => {
  it('prints exactly what Date.toLocaleString printed before the cache, in 24-hour time', () => {
    const options: Intl.DateTimeFormatOptions = {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      hour12: false,
    };
    for (const at of [new Date(2026, 0, 15, 13, 30), new Date(2026, 6, 1, 0, 5), new Date(2026, 11, 31, 23, 59)]) {
      expect(formatBucket(at.getTime())).toBe(at.toLocaleString(undefined, options));
    }
    expect(formatBucket(new Date(2026, 0, 15, 13, 30).getTime())).toMatch(/13[:.]30/);
  });
});

describe('QA: the CSV writer against formula injection', () => {
  const leads = ['=', '+', '-', '@', '\t', '\r', '\n', '\uff1d', '\uff0b', '\uff0d', '\uff20'];

  it.each(leads)('hardens a text that starts with %j', (lead) => {
    const out = csvText(`${lead}1+1`);
    expect(out.replace(/^"/, '').startsWith("'")).toBe(true);
  });

  it.each([' ', '  ', '\u00a0', '\u2003', '\u200b', '\u2060', ' \t ', '\u200b ', '\ufeff'])(
    'hardens a formula behind leading white space or an invisible character %j',
    (blank) => {
      for (const f of ['=1+1', '+1', '-1', '@A1']) {
        expect(csvText(`${blank}${f}`).replace(/^"/, '').startsWith("'")).toBe(true);
      }
    },
  );

  it('hardens the DDE and HYPERLINK payloads of the OWASP list, quotes and commas intact', () => {
    expect(csvText('=cmd|\' /C calc\'!A0')).toBe(`'=cmd|' /C calc'!A0`);
    expect(csvText('@SUM(1+1)*cmd|\' /C calc\'!A0')).toBe(`'@SUM(1+1)*cmd|' /C calc'!A0`);
    expect(csvText('+1+cmd|\' /C calc\'!A0')).toBe(`'+1+cmd|' /C calc'!A0`);
    expect(csvText('=HYPERLINK("http://x","y")')).toBe(`"'=HYPERLINK(""http://x"",""y"")"`);
  });

  it('leaves a quoted form alone: a leading quote is not a formula and the writer escapes it', () => {
    // the cell text is `"=cmd"` (a leading quote), written as `"""=cmd"""`: a spreadsheet reads it back as text
    expect(csvText('"=cmd"')).toBe('"""=cmd"""');
  });

  it('keeps an embedded line break inside one quoted cell, so a second line cannot start a formula row', () => {
    const out = csvText('ok\n=cmd');
    expect(out).toBe('"ok\n=cmd"');
    expect(out.startsWith('"')).toBe(true);
  });

  it('writes a BOM-free file that ends with CRLF and whose header cells are all hardened', () => {
    const ds = buildDataset([
      { bucket: '2026-01-01T10:00:00Z', metricKey: '=cmd|calc', avg: 1, min: 1, max: 1 },
      { bucket: '2026-01-01T10:00:00Z', metricKey: ' @x', avg: 1, min: 1, max: 1 },
      { bucket: '2026-01-01T10:00:00Z', metricKey: '\uff1dfull', avg: 1, min: 1, max: 1 },
    ]);
    const csv = buildCsv(ds, ds.keys);
    expect(csv.charCodeAt(0)).not.toBe(0xfeff);
    expect(csv.endsWith('\r\n')).toBe(true);
    const header = csv.split('\r\n')[0].split(',');
    // every header cell after the time column starts with the apostrophe (the cells are unquoted: no comma in them)
    for (const cell of header.slice(1)) expect(cell.startsWith("'")).toBe(true);
  });

  it('turns a hostile file-name source into a plain name with no separators', () => {
    for (const hostile of ['../../x', 'a\\b', 'con:', 'name\u0000', '\u202egnp.exe', '=cmd', 'a b', '.hidden']) {
      const name = safeFileName(hostile, 'csv');
      expect(name).toMatch(/^[A-Za-z0-9][A-Za-z0-9._-]*\.csv$/);
    }
  });
});

describe('QA: the matcher against hostile keys', () => {
  const lookup = buildLookup(METRIC_DESCRIPTORS, METRIC_GROUPS, METRIC_UNITS);

  it('answers every hostile key with a full answer and never throws', () => {
    for (const key of ['', '__proto__', '<script>', 'a'.repeat(100_000), '\u0000', '\ud800', 'web.' + '*'.repeat(50), '.', '..', 'a.']) {
      const info = describeMetric(key, lookup);
      expect(typeof info.label).toBe('string');
      expect(typeof info.groupLabel).toBe('string');
      expect(info.dimension === null || typeof info.dimension === 'object').toBe(true);
    }
  });

  it('keeps a hostile key from matching the seeded globs through regex metacharacters', () => {
    // the key is data, never a pattern: dots, plus signs and brackets in it are literal
    expect(describeMetric('cpuXtotal_pct', lookup).known).toBe(false);
    expect(describeMetric('web.2xx_per_min', lookup).known).toBe(true);
    expect(describeMetric('web!2xx_per_min', lookup).known).toBe(false);
    expect(isMetricKey('web.[a-z]*')).toBe(false);
  });

  it('does not backtrack catastrophically on a very long key against every seeded glob', () => {
    const start = performance.now();
    for (const lead of ['cpu.core', 'web.', 'fs.', 'net.', 'disk.', 'proc.', 'mem.', 'ssl.', 'license.']) {
      describeMetric(lead + 'a.'.repeat(50_000) + '!', lookup);
    }
    expect(performance.now() - start).toBeLessThan(2000);
  });
});
