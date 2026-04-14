export interface ChartDatasetDef {
  label: string;
  color: string;
  metricKey: string;
  /** If true, sum values across all labels (e.g. all network interfaces) */
  aggregate?: boolean;
}

export interface ChartGroupDef {
  id: string;
  title: string;
  datasets: ChartDatasetDef[];
  yAxis?: { suggestedMin?: number; suggestedMax?: number };
  fill?: boolean;
  /** Special chart type override (default: 'line') */
  chartType?: 'line' | 'bar';
}

export const CHART_GROUPS: ChartGroupDef[] = [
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
    datasets: [
      { label: 'Free %', color: '#66bb6a', metricKey: 'fs.free_pct', aggregate: true },
    ],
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

export const DEFAULT_CHART_IDS = ['cpu', 'mem', 'net', 'disk_throughput'];

const CHART_GROUP_MAP = new Map(CHART_GROUPS.map(g => [g.id, g]));

export function resolveChartGroups(selectedIds: string[] | null | undefined): ChartGroupDef[] {
  const ids = selectedIds ?? DEFAULT_CHART_IDS;
  return ids.map(id => CHART_GROUP_MAP.get(id)).filter((g): g is ChartGroupDef => g !== undefined);
}
