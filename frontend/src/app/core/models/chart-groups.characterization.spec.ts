import {
  CHART_GROUPS,
  DEFAULT_CHART_IDS,
  resolveChartGroups,
} from './chart-groups';

/**
 * VEZHA-208 S13a characterization: the chart groups users get today, frozen as a literal BEFORE
 * the catalog refactor. The list is what the cluster form offers (the ids are what the server
 * validates, BR-012), what the live and historical views draw, and in which order. It is a copy
 * written by hand, not derived from the code under test; a change of any title, colour, key,
 * axis or order is a change of what users see and must be made here on purpose.
 */
const EXPECTED_GROUPS = [
  {
    id: 'cpu',
    title: 'CPU Usage (%)',
    datasets: [{ label: 'CPU %', color: '#4dd0e1', metricKey: 'cpu.total_pct' }],
    yAxis: { suggestedMin: 0, suggestedMax: 100 },
    fill: true,
  },
  {
    id: 'cpu_cores',
    title: 'CPU per Core (%)',
    datasets: [{ label: 'core', color: '#4dd0e1', metricKey: 'cpu.core_pct' }],
    yAxis: { suggestedMin: 0, suggestedMax: 100 },
    fill: false,
  },
  {
    id: 'cpu_iowait',
    title: 'CPU I/O Wait (%)',
    datasets: [{ label: 'I/O Wait %', color: '#ff7043', metricKey: 'cpu.iowait_pct' }],
    yAxis: { suggestedMin: 0, suggestedMax: 100 },
    fill: true,
  },
  {
    id: 'mem',
    title: 'Memory (MiB)',
    datasets: [
      { label: 'RAM Used MiB', color: '#ff9800', metricKey: 'mem.ram_used_mib' },
      { label: 'RAM Free MiB', color: '#66bb6a', metricKey: 'mem.free_mib' },
    ],
    yAxis: { suggestedMin: 0 },
    fill: false,
  },
  {
    id: 'mem_pct',
    title: 'Memory Free (%)',
    datasets: [{ label: 'Free %', color: '#66bb6a', metricKey: 'mem.free_pct' }],
    yAxis: { suggestedMin: 0, suggestedMax: 100 },
    fill: true,
  },
  {
    id: 'net',
    title: 'Network I/O (KiB/s)',
    datasets: [
      { label: 'RX KiB/s', color: '#4caf50', metricKey: 'net.rx_kib_s', aggregate: true },
      { label: 'TX KiB/s', color: '#f44336', metricKey: 'net.tx_kib_s', aggregate: true },
    ],
    yAxis: { suggestedMin: 0 },
    fill: false,
  },
  {
    id: 'disk_throughput',
    title: 'Disk Throughput (KiB/s)',
    datasets: [
      { label: 'Read KiB/s', color: '#2196f3', metricKey: 'disk.read_kib_s', aggregate: true },
      { label: 'Write KiB/s', color: '#e91e63', metricKey: 'disk.write_kib_s', aggregate: true },
    ],
    yAxis: { suggestedMin: 0 },
    fill: false,
  },
  {
    id: 'disk_iops',
    title: 'Disk IOPS',
    datasets: [
      { label: 'Read IOPS', color: '#7c4dff', metricKey: 'disk.read_iops', aggregate: true },
      { label: 'Write IOPS', color: '#ff6e40', metricKey: 'disk.write_iops', aggregate: true },
    ],
    yAxis: { suggestedMin: 0 },
    fill: false,
  },
  {
    id: 'fs',
    title: 'Filesystem (MiB)',
    datasets: [
      { label: 'Total MiB', color: '#78909c', metricKey: 'fs.total_mib', aggregate: true },
      { label: 'Free MiB', color: '#66bb6a', metricKey: 'fs.free_mib', aggregate: true },
    ],
    yAxis: { suggestedMin: 0 },
    fill: false,
  },
  {
    id: 'fs_pct',
    title: 'Filesystem Free (%)',
    datasets: [{ label: 'Free %', color: '#66bb6a', metricKey: 'fs.free_pct', aggregate: true }],
    yAxis: { suggestedMin: 0, suggestedMax: 100 },
    fill: true,
  },
  {
    id: 'fs_mounts',
    title: 'Filesystem per Mount (MiB)',
    datasets: [{ label: 'mount', color: '#78909c', metricKey: 'fs.free_mib' }],
    yAxis: { suggestedMin: 0 },
    fill: false,
  },
  {
    id: 'net_ifaces',
    title: 'Network per Interface (KiB/s)',
    datasets: [
      { label: 'RX', color: '#4caf50', metricKey: 'net.rx_kib_s' },
      { label: 'TX', color: '#f44336', metricKey: 'net.tx_kib_s' },
    ],
    yAxis: { suggestedMin: 0 },
    fill: false,
  },
  {
    id: 'ssl',
    title: 'SSL Certificates (days until expiry)',
    datasets: [{ label: 'Days', color: '#66bb6a', metricKey: 'ssl.days_until_expiry' }],
    yAxis: { suggestedMin: 0 },
    fill: false,
    chartType: 'bar',
  },
  {
    id: 'license',
    title: 'License (days until expiry)',
    datasets: [{ label: 'Days', color: '#ab47bc', metricKey: 'license.days_until_expiry' }],
    yAxis: { suggestedMin: 0 },
    fill: true,
  },
];

describe('chart groups (VEZHA-208 S13a characterization)', () => {
  it('offers exactly the groups users see today, in the same order', () => {
    expect(CHART_GROUPS).toEqual(EXPECTED_GROUPS);
  });

  it('keeps the ids the cluster form sends and the server validates (BR-012)', () => {
    expect(CHART_GROUPS.map((g) => g.id)).toEqual([
      'cpu',
      'cpu_cores',
      'cpu_iowait',
      'mem',
      'mem_pct',
      'net',
      'disk_throughput',
      'disk_iops',
      'fs',
      'fs_pct',
      'fs_mounts',
      'net_ifaces',
      'ssl',
      'license',
    ]);
  });

  it('has the default selection of a cluster that chose nothing', () => {
    expect(DEFAULT_CHART_IDS).toEqual(['cpu', 'mem', 'net', 'disk_throughput']);
  });

  it('resolves null and undefined to the defaults', () => {
    const expected = ['cpu', 'mem', 'net', 'disk_throughput'];
    expect(resolveChartGroups(null).map((g) => g.id)).toEqual(expected);
    expect(resolveChartGroups(undefined).map((g) => g.id)).toEqual(expected);
  });

  it('resolves a selection in the order chosen and drops unknown ids', () => {
    expect(resolveChartGroups(['mem', 'nope', 'cpu', 'ssl']).map((g) => g.id)).toEqual([
      'mem',
      'cpu',
      'ssl',
    ]);
  });

  it('resolves an empty selection to no charts (not to the defaults)', () => {
    expect(resolveChartGroups([])).toEqual([]);
  });

  it('resolves to the very definitions of the list', () => {
    expect(resolveChartGroups(['fs_mounts'])[0]).toEqual(EXPECTED_GROUPS[10]);
  });
});
