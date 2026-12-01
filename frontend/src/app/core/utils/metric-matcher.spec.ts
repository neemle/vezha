import { MetricDescriptor } from '../models/metric-catalog.model';
import {
  METRIC_DESCRIPTORS,
  METRIC_GROUPS,
  METRIC_UNITS,
} from '../models/metric-catalog.seed';
import {
  MAX_METRIC_KEY_LENGTH,
  buildLookup,
  describeMetric,
  descriptorProblem,
  findDescriptor,
  globToRegExp,
  humanizeGroup,
  humanizeKey,
  inferGroupId,
  inferKind,
  inferUnit,
  isMetricKey,
  matchingDescriptors,
} from './metric-matcher';

const SEED = buildLookup(METRIC_DESCRIPTORS, METRIC_GROUPS, METRIC_UNITS);

describe('isMetricKey', () => {
  it('accepts dotted printable ASCII keys', () => {
    expect(isMetricKey('cpu.total_pct')).toBe(true);
    expect(isMetricKey('web.2xx_per_min')).toBe(true);
    expect(isMetricKey('a')).toBe(true);
  });

  it('refuses empty, over-long, spaced and non-ASCII keys', () => {
    expect(isMetricKey('')).toBe(false);
    expect(isMetricKey('a'.repeat(MAX_METRIC_KEY_LENGTH))).toBe(true);
    expect(isMetricKey('a'.repeat(MAX_METRIC_KEY_LENGTH + 1))).toBe(false);
    expect(isMetricKey('cpu total')).toBe(false);
    expect(isMetricKey('cpu\ntotal')).toBe(false);
    expect(isMetricKey('cpu.é')).toBe(false);
  });

  it('refuses markup, quotes and path-like text', () => {
    expect(isMetricKey('<script>alert(1)</script>')).toBe(false);
    expect(isMetricKey('a"b')).toBe(false);
    expect(isMetricKey("a'b")).toBe(false);
    expect(isMetricKey('=cmd|x')).toBe(false);
    expect(isMetricKey('a/b')).toBe(false);
  });

  it('accepts the characters of agent keys and of dashed or colon-named collectors', () => {
    expect(isMetricKey('kafka.topic-lag')).toBe(true);
    expect(isMetricKey('node:cpu_seconds_total')).toBe(true);
  });
});

describe('globToRegExp', () => {
  it('matches a prefix glob only at the start and only whole keys', () => {
    const re = globToRegExp('fs.*');
    expect(re.test('fs.free_mib')).toBe(true);
    expect(re.test('fs.')).toBe(true);
    expect(re.test('xfs.free_mib')).toBe(false);
    expect(re.test('fsx.free_mib')).toBe(false);
  });

  it('treats every character but the star as a literal', () => {
    expect(globToRegExp('a.b').test('aXb')).toBe(false);
    expect(globToRegExp('a.b').test('a.b')).toBe(true);
    expect(globToRegExp('a+b(c)[d]').test('a+b(c)[d]')).toBe(true);
    expect(globToRegExp('a+b').test('aab')).toBe(false);
  });

  it('supports a star in the middle and collapses a run of stars', () => {
    expect(globToRegExp('web.*_per_min').test('web.2xx_per_min')).toBe(true);
    expect(globToRegExp('web.*_per_min').test('web.2xx_per_sec')).toBe(false);
    expect(globToRegExp('a**b').source).toBe(globToRegExp('a*b').source);
  });
});

describe('matchingDescriptors and findDescriptor', () => {
  const family: MetricDescriptor = { pattern: 'web.*', group: 'web' };
  const narrower: MetricDescriptor = { pattern: 'web.err*', group: 'errors' };
  const exact: MetricDescriptor = { key: 'web.errors', group: 'exact' };

  it('lists the matches from the least to the most specific', () => {
    expect(matchingDescriptors('web.errors', [exact, family, narrower])).toEqual([
      family,
      narrower,
      exact,
    ]);
  });

  it('finds the exact entry over any glob', () => {
    expect(findDescriptor('web.errors', [family, narrower, exact])).toBe(exact);
  });

  it('finds the glob with the most literal characters among globs', () => {
    expect(findDescriptor('web.errors_total', [family, narrower])).toBe(narrower);
    expect(findDescriptor('web.other', [family, narrower])).toBe(family);
  });

  it('lets the later of two equal entries win, so a registration overrides the seed', () => {
    const seeded: MetricDescriptor = { key: 'x.y', group: 'a', label: 'seeded' };
    const registered: MetricDescriptor = { key: 'x.y', group: 'a', label: 'registered' };
    expect(findDescriptor('x.y', [seeded, registered])).toBe(registered);
  });

  it('finds nothing for a key no entry matches', () => {
    expect(findDescriptor('mysql.x', [family, narrower, exact])).toBeUndefined();
    expect(matchingDescriptors('mysql.x', [])).toEqual([]);
  });

  it('never matches an exact key by prefix', () => {
    expect(findDescriptor('web.errors_total', [exact])).toBeUndefined();
  });
});

describe('descriptorProblem', () => {
  it('accepts an exact entry and a pattern entry', () => {
    expect(descriptorProblem({ key: 'a.b', group: 'g' })).toBeNull();
    expect(descriptorProblem({ pattern: 'a.*', group: 'g' })).toBeNull();
  });

  it('refuses both or neither of key and pattern', () => {
    expect(descriptorProblem({ key: 'a', pattern: 'a*', group: 'g' })).toMatch(/exactly one/);
    expect(descriptorProblem({ group: 'g' })).toMatch(/exactly one/);
  });

  it('refuses an empty, over-long, spaced or all-wildcard key or pattern', () => {
    expect(descriptorProblem({ key: '', group: 'g' })).not.toBeNull();
    expect(descriptorProblem({ key: 'a'.repeat(MAX_METRIC_KEY_LENGTH + 1), group: 'g' })).not.toBeNull();
    expect(descriptorProblem({ key: 'a b', group: 'g' })).not.toBeNull();
    expect(descriptorProblem({ pattern: 'a b*', group: 'g' })).not.toBeNull();
    expect(descriptorProblem({ pattern: '***', group: 'g' })).toMatch(/wildcards/);
  });

  it('refuses an entry without a group', () => {
    expect(descriptorProblem({ key: 'a.b', group: '' })).toMatch(/group/);
  });
});

describe('inference from a key name', () => {
  it.each([
    ['mysql.cpu_pct', 'percent'],
    ['x.pct', 'percent'],
    ['x.rx_kib_s', 'kib_s'],
    ['x.used_mib', 'mib'],
    ['x.ops_iops', 'iops'],
    ['x.tx_bytes_s', 'bytes_s'],
    ['x.rx_bytes_per_sec', 'bytes_s'],
    ['x.sent_bytes', 'bytes'],
    ['x.requests_per_min', 'count_min'],
    ['x.requests_per_sec', 'count_s'],
    ['x.requests_per_s', 'count_s'],
    ['x.days_until_expiry', 'days'],
    ['x.cert_days', 'days'],
    ['x.uptime_seconds', 'seconds'],
    ['x.latency_ms', 'ms'],
    ['x.threads_running', 'none'],
    ['X.USED_MIB', 'mib'],
  ])('reads the unit of %s as %s', (key, unit) => {
    expect(inferUnit(key)).toBe(unit);
  });

  it('calls a unit that is a per-interval amount a rate, a _total a counter, the rest a gauge', () => {
    expect(inferKind('x.rx_kib_s', 'kib_s')).toBe('rate');
    expect(inferKind('x.reqs', 'count_min')).toBe('rate');
    expect(inferKind('x.requests_total', 'none')).toBe('counter');
    expect(inferKind('x.events_count', 'none')).toBe('counter');
    expect(inferKind('x.level', 'none')).toBe('gauge');
    expect(inferKind('x.free_pct', 'percent')).toBe('gauge');
  });

  it('turns a key into a readable label', () => {
    expect(humanizeKey('mysql.threads_running')).toBe('Threads running');
    expect(humanizeKey('solo_key')).toBe('Solo key');
    expect(humanizeKey('x.a.b_c')).toBe('A b c');
    expect(humanizeKey('')).toBe('');
  });

  it('takes the group from the first dotted segment, `other` without one', () => {
    expect(inferGroupId('mysql.threads')).toBe('mysql');
    expect(inferGroupId('MySQL.Threads')).toBe('mysql');
    expect(inferGroupId('plain')).toBe('other');
    expect(inferGroupId('.x')).toBe('other');
    expect(humanizeGroup('mysql')).toBe('Mysql');
    expect(humanizeGroup('other')).toBe('Other');
  });
});

describe('describeMetric over the seeded catalog', () => {
  it('describes a listed key from its entry', () => {
    expect(describeMetric('cpu.total_pct', SEED)).toEqual({
      key: 'cpu.total_pct',
      known: true,
      label: 'Total average (%)',
      unit: 'percent',
      unitSymbol: '%',
      kind: 'gauge',
      group: 'cpu',
      groupLabel: 'CPU',
      chart: 'line',
      alertable: true,
      description: 'CPU usage averaged over all cores.',
      dimension: null,
    });
  });

  it('takes the default chart of the entry (SSL days are bars)', () => {
    expect(describeMetric('ssl.days_until_expiry', SEED).chart).toBe('bar');
  });

  it('lets an exact entry inherit the dimension of its family glob', () => {
    expect(describeMetric('web.error_rate_pct', SEED).dimension).toEqual({
      name: 'vhost',
      example: 'example.com',
    });
  });

  it('lets an exact entry override what its family says', () => {
    const net = describeMetric('net.rx_kib_s', SEED).dimension;
    expect(net).toEqual({ name: 'iface', example: 'eth0', inPickerLabel: true });
  });

  it('describes an unlisted key of a known family: the family group and dimension, an inferred unit', () => {
    const info = describeMetric('fs.inodes_free_pct', SEED);
    expect(info.known).toBe(false);
    expect(info.group).toBe('filesystem');
    expect(info.groupLabel).toBe('Filesystem');
    expect(info.unit).toBe('percent');
    expect(info.unitSymbol).toBe('%');
    expect(info.label).toBe('Inodes free pct');
    expect(info.dimension).toEqual({ name: 'mount', example: '/' });
  });

  it('describes a key of an unknown collector from its name alone', () => {
    expect(describeMetric('mysql.queries_per_sec', SEED)).toEqual({
      key: 'mysql.queries_per_sec',
      known: false,
      label: 'Queries per sec',
      unit: 'count_s',
      unitSymbol: '/s',
      kind: 'rate',
      group: 'mysql',
      groupLabel: 'Mysql',
      chart: 'line',
      alertable: true,
      description: '',
      dimension: null,
    });
  });

  it('answers for a key with no dot, an empty key and a hostile key without throwing', () => {
    expect(describeMetric('uptime', SEED).group).toBe('other');
    expect(describeMetric('', SEED).group).toBe('other');
    expect(describeMetric('<img src=x onerror=alert(1)>', SEED).label).toBe(
      '<img src=x onerror=alert(1)>',
    );
    expect(describeMetric('a'.repeat(10_000), SEED).known).toBe(false);
  });

  it('keeps an inferred unit symbol empty for a unit the table does not know', () => {
    const lookup = buildLookup([{ key: 'z.k', group: 'z', unit: 'ms' }], [], []);
    expect(describeMetric('z.k', lookup).unitSymbol).toBe('');
  });
});
