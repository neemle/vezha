import { TestBed } from '@angular/core/testing';
import { CHART_GROUPS, DEFAULT_CHART_IDS } from '../models/chart-groups';
import { MetricCatalog } from './metric-catalog.service';

/** Every key the host agent emits today (agent/src/metrics) plus the backend's licence key. */
const AGENT_KEYS = [
  'cpu.total_pct',
  'cpu.core_pct',
  'cpu.iowait_pct',
  'cpu.core_iowait_pct',
  'mem.ram_used_mib',
  'mem.ram_total_mib',
  'mem.free_mib',
  'mem.free_pct',
  'net.rx_kib_s',
  'net.tx_kib_s',
  'disk.read_iops',
  'disk.write_iops',
  'disk.read_kib_s',
  'disk.write_kib_s',
  'fs.total_mib',
  'fs.free_mib',
  'fs.free_pct',
  'ssl.days_until_expiry',
  'web.requests_per_min',
  'web.2xx_per_min',
  'web.3xx_per_min',
  'web.4xx_per_min',
  'web.5xx_per_min',
  'web.error_rate_pct',
  'web.requests_per_sec',
  'license.days_until_expiry',
];

describe('MetricCatalog', () => {
  let catalog: MetricCatalog;

  beforeEach(() => {
    TestBed.configureTestingModule({});
    catalog = TestBed.inject(MetricCatalog);
  });

  describe('seed', () => {
    it.each(AGENT_KEYS)('lists %s with a unit, a group and a description', (key) => {
      const info = catalog.describe(key);
      expect(info.known).toBe(true);
      expect(info.unit).not.toBe('none');
      expect(info.groupLabel).not.toBe('Other');
      expect(info.description.length).toBeGreaterThan(10);
      expect(info.alertable).toBe(true);
    });

    it('lists every key the live-view charts draw', () => {
      for (const group of catalog.chartGroups()) {
        for (const ds of group.datasets) {
          expect(catalog.describe(ds.metricKey).known).toBe(true);
        }
      }
    });

    it('classifies each key into its kind', () => {
      expect(catalog.describe('cpu.total_pct').kind).toBe('gauge');
      expect(catalog.describe('net.rx_kib_s').kind).toBe('rate');
      expect(catalog.describe('web.requests_per_min').kind).toBe('rate');
      expect(catalog.describe('fs.free_mib').kind).toBe('gauge');
    });
  });

  describe('chart groups', () => {
    it('are the groups of the static list, which the characterization spec pins', () => {
      expect(catalog.chartGroups()).toEqual(CHART_GROUPS);
    });

    it('keep the ids the server validates (BR-012), 14 of them', () => {
      expect(catalog.chartGroups().map((g) => g.id).sort()).toEqual(
        [
          'cpu',
          'cpu_cores',
          'cpu_iowait',
          'disk_iops',
          'disk_throughput',
          'fs',
          'fs_mounts',
          'fs_pct',
          'license',
          'mem',
          'mem_pct',
          'net',
          'net_ifaces',
          'ssl',
        ].sort(),
      );
    });

    it('resolve a selection like the old function: defaults for null, order kept, unknown dropped', () => {
      expect(catalog.defaultChartIds).toEqual(DEFAULT_CHART_IDS);
      expect(catalog.resolveChartGroups(null).map((g) => g.id)).toEqual(DEFAULT_CHART_IDS);
      expect(catalog.resolveChartGroups(['ssl', 'zzz', 'cpu']).map((g) => g.id)).toEqual([
        'ssl',
        'cpu',
      ]);
      expect(catalog.resolveChartGroups([])).toEqual([]);
    });

    it('draw percentages on 0 to 100, SSL days as bars and everything else from 0', () => {
      const byId = new Map(catalog.chartGroups().map((g) => [g.id, g]));
      expect(byId.get('cpu')?.yAxis).toEqual({ suggestedMin: 0, suggestedMax: 100 });
      expect(byId.get('mem')?.yAxis).toEqual({ suggestedMin: 0 });
      expect(byId.get('ssl')?.chartType).toBe('bar');
      expect(byId.get('license')?.chartType).toBeUndefined();
    });
  });

  describe('alert metric picker', () => {
    it('lists the host groups in catalog order and leaves the process group out', () => {
      const groups = catalog.alertPickerGroups();
      expect(groups.map((g) => g.label)).toEqual([
        'CPU',
        'Memory',
        'Network',
        'Disk',
        'Filesystem',
        'SSL',
        'Web (720+)',
        'License',
      ]);
      expect(groups.flatMap((g) => g.metrics.map((m) => m.key))).toEqual([
        'cpu.total_pct',
        'cpu.core_pct',
        'cpu.iowait_pct',
        'cpu.core_iowait_pct',
        'mem.ram_used_mib',
        'mem.ram_total_mib',
        'mem.free_mib',
        'mem.free_pct',
        'net.rx_kib_s',
        'net.tx_kib_s',
        'disk.read_iops',
        'disk.write_iops',
        'disk.read_kib_s',
        'disk.write_kib_s',
        'fs.total_mib',
        'fs.free_mib',
        'fs.free_pct',
        'ssl.days_until_expiry',
        'web.requests_per_min',
        'web.requests_per_sec',
        'web.error_rate_pct',
        'web.2xx_per_min',
        'web.3xx_per_min',
        'web.4xx_per_min',
        'web.5xx_per_min',
        'license.days_until_expiry',
      ]);
    });

    it('prints the filter hint after the label only where the entry asks for it', () => {
      const flat = new Map(
        catalog.alertPickerGroups().flatMap((g) => g.metrics.map((m) => [m.key, m.label] as const)),
      );
      expect(flat.get('net.rx_kib_s')).toBe('Receive rate (KiB/s) — filter: {"iface":"eth0"}');
      expect(flat.get('disk.read_iops')).toBe('Read IOPS — filter: {"device":"sda"}');
      expect(flat.get('disk.read_kib_s')).toBe('Read throughput (KiB/s)');
      expect(flat.get('web.requests_per_min')).toBe('Requests per minute');
    });

    it('lists the five process metrics apart', () => {
      expect(catalog.processMetrics().map((m) => m.key)).toEqual([
        'proc.cpu_pct',
        'proc.rss_mib',
        'proc.iowait_ticks',
        'proc.read_kib_s',
        'proc.write_kib_s',
      ]);
    });

    it('hints the dimension filter by family and falls back to a process executable', () => {
      expect(catalog.dimensionFilterHint('fs.free_mib')).toBe('e.g. {"mount":"/"}');
      expect(catalog.dimensionFilterHint('fs.something_new')).toBe('e.g. {"mount":"/"}');
      expect(catalog.dimensionFilterHint('cpu.core_pct')).toBe('e.g. {"core":"0"}');
      expect(catalog.dimensionFilterHint('web.error_rate_pct')).toBe('e.g. {"vhost":"example.com"}');
      expect(catalog.dimensionFilterHint('proc.cpu_pct')).toBe('e.g. {"exe":"/usr/sbin/mysqld"}');
      expect(catalog.dimensionFilterHint('mysql.x')).toBe('e.g. {"exe":"/usr/sbin/mysqld"}');
    });
  });

  describe('a key the catalog does not list', () => {
    it('is described by inference and flagged unknown', () => {
      const info = catalog.describe('postgres.cache_hit_pct');
      expect(info).toMatchObject({
        known: false,
        label: 'Cache hit pct',
        unit: 'percent',
        group: 'postgres',
        groupLabel: 'Postgres',
        alertable: true,
      });
    });
  });

  describe('register (a new collector needs no UI edit)', () => {
    it('adds a descriptor that the explorer lookup and the alert picker then use', () => {
      const result = catalog.register({
        groups: [{ id: 'mysql', label: 'MySQL', order: 100 }],
        descriptors: [
          {
            key: 'mysql.threads_running',
            label: 'Threads running',
            unit: 'count',
            kind: 'gauge',
            group: 'mysql',
            description: 'Threads that are not sleeping.',
          },
          { pattern: 'mysql.*', group: 'mysql' },
        ],
      });
      expect(result).toEqual({ accepted: 2, rejected: [] });
      const info = catalog.describe('mysql.threads_running');
      expect(info.known).toBe(true);
      expect(info.groupLabel).toBe('MySQL');
      expect(catalog.describe('mysql.anything_new').group).toBe('mysql');
      const last = catalog.alertPickerGroups().at(-1);
      expect(last?.label).toBe('MySQL');
      expect(last?.metrics).toEqual([{ key: 'mysql.threads_running', label: 'Threads running' }]);
    });

    it('leaves the chart ids alone: they are fixed by the server (BR-012)', () => {
      catalog.register({ descriptors: [{ key: 'mysql.q', group: 'mysql' }] });
      expect(catalog.chartGroups().map((g) => g.id)).toEqual(CHART_GROUPS.map((g) => g.id));
    });

    it('rejects an invalid descriptor with its index and keeps the valid ones', () => {
      const result = catalog.register({
        descriptors: [
          { key: 'ok.one', group: 'ok' },
          { key: 'bad', pattern: 'bad*', group: 'g' },
          { group: 'g' },
          { key: '', group: 'g' },
          { key: 'no.group', group: '' },
          { key: 'ok.two', group: 'ok' },
        ],
      });
      expect(result.accepted).toBe(2);
      expect(result.rejected.map((r) => r.index)).toEqual([1, 2, 3, 4]);
      expect(catalog.describe('ok.one').known).toBe(true);
      expect(catalog.describe('bad').known).toBe(false);
    });

    it('lets a registered entry override the seeded one without a second picker option', () => {
      catalog.register({ descriptors: [{ key: 'cpu.total_pct', label: 'CPU total', group: 'cpu' }] });
      const cpu = catalog.alertPickerGroups()[0];
      expect(cpu.label).toBe('CPU');
      expect(cpu.metrics.filter((m) => m.key === 'cpu.total_pct')).toEqual([
        { key: 'cpu.total_pct', label: 'CPU total' },
      ]);
      expect(catalog.describe('cpu.total_pct').unit).toBe('percent');
    });

    it('keeps a registered group of an existing id as it was', () => {
      catalog.register({ groups: [{ id: 'cpu', label: 'Processor', order: 1 }] });
      expect(catalog.groups().find((g) => g.id === 'cpu')?.label).toBe('CPU');
    });

    it('hides an entry that is not alertable from the picker', () => {
      catalog.register({
        descriptors: [{ key: 'secret.value', group: 'cpu', alertable: false }],
      });
      expect(
        catalog.alertPickerGroups().flatMap((g) => g.metrics.map((m) => m.key)),
      ).not.toContain('secret.value');
      expect(catalog.describe('secret.value').alertable).toBe(false);
    });
  });

  describe('searchKeys and groupKeys (the explorer)', () => {
    const keys = [
      'net.tx_kib_s',
      'cpu.total_pct',
      'mysql.threads_running',
      'net.rx_kib_s',
      'fs.free_pct',
    ];

    it('keeps every key for an empty search', () => {
      expect(catalog.searchKeys(keys, '')).toEqual(keys);
      expect(catalog.searchKeys(keys, '   ')).toEqual(keys);
    });

    it('matches on the key, the label, the group and the unit, all words required', () => {
      expect(catalog.searchKeys(keys, 'kib_s')).toEqual(['net.tx_kib_s', 'net.rx_kib_s']);
      expect(catalog.searchKeys(keys, 'transmit')).toEqual(['net.tx_kib_s']);
      expect(catalog.searchKeys(keys, 'NETWORK rate')).toEqual(['net.tx_kib_s', 'net.rx_kib_s']);
      expect(catalog.searchKeys(keys, 'filesystem %')).toEqual(['fs.free_pct']);
      expect(catalog.searchKeys(keys, 'threads')).toEqual(['mysql.threads_running']);
    });

    it('finds nothing for a word no key has, and treats a pattern character as text', () => {
      expect(catalog.searchKeys(keys, 'nonexistent')).toEqual([]);
      expect(catalog.searchKeys(keys, '.*')).toEqual([]);
      expect(catalog.searchKeys(keys, '[a-z]+')).toEqual([]);
    });

    it('groups keys by catalog group in catalog order, unknown groups last, keys sorted', () => {
      const groups = catalog.groupKeys(keys);
      expect(groups.map((g) => g.label)).toEqual(['CPU', 'Network', 'Filesystem', 'Mysql']);
      expect(groups[1].metrics.map((m) => m.key)).toEqual(['net.rx_kib_s', 'net.tx_kib_s']);
    });

    it('returns no groups for no keys', () => {
      expect(catalog.groupKeys([])).toEqual([]);
    });
  });
});
