import {
  CuratedChart,
  MetricDescriptor,
  MetricGroupDef,
  MetricUnitDef,
} from './metric-catalog.model';

/**
 * VEZHA-208 S13a: the metrics the host agent emits today (agent/src/metrics: cpu, memory,
 * network, disk, filesystem, ssl, web stats), the backend's licence metric and the process
 * metrics of the alert rules, as catalog data. Labels are the strings the alert picker has always
 * shown (pinned by `alert-rule-list.metric-picker.characterization.spec.ts`).
 */

export const METRIC_UNITS: MetricUnitDef[] = [
  { id: 'percent', symbol: '%', axisMax: 100 },
  { id: 'mib', symbol: 'MiB' },
  { id: 'kib_s', symbol: 'KiB/s' },
  { id: 'iops', symbol: 'IOPS' },
  { id: 'days', symbol: 'days' },
  { id: 'count_min', symbol: '/min' },
  { id: 'count_s', symbol: '/s' },
  { id: 'ticks_s', symbol: 'ticks/s' },
  { id: 'bytes', symbol: 'B' },
  { id: 'bytes_s', symbol: 'B/s' },
  { id: 'seconds', symbol: 's' },
  { id: 'ms', symbol: 'ms' },
  { id: 'count', symbol: '' },
  { id: 'none', symbol: '' },
];

export const METRIC_GROUPS: MetricGroupDef[] = [
  { id: 'cpu', label: 'CPU', order: 10 },
  { id: 'memory', label: 'Memory', order: 20 },
  { id: 'network', label: 'Network', order: 30 },
  { id: 'disk', label: 'Disk', order: 40 },
  { id: 'filesystem', label: 'Filesystem', order: 50 },
  { id: 'ssl', label: 'SSL', order: 60 },
  { id: 'web', label: 'Web (720+)', order: 70 },
  { id: 'license', label: 'License', order: 80 },
  { id: 'process', label: 'Process (720+)', order: 90 },
];

const IFACE = { name: 'iface', example: 'eth0' };
const DEVICE = { name: 'device', example: 'sda' };
const MOUNT = { name: 'mount', example: '/' };

export const METRIC_DESCRIPTORS: MetricDescriptor[] = [
  // --- CPU (agent/src/metrics/cpu.rs)
  {
    key: 'cpu.total_pct',
    label: 'Total average (%)',
    unit: 'percent',
    kind: 'gauge',
    group: 'cpu',
    description: 'CPU usage averaged over all cores.',
  },
  {
    key: 'cpu.core_pct',
    label: 'Per-core usage (%)',
    unit: 'percent',
    kind: 'gauge',
    group: 'cpu',
    description: 'Usage of one CPU core; one series per core (label core).',
    dimension: { name: 'core', example: '0' },
  },
  {
    key: 'cpu.iowait_pct',
    label: 'I/O wait (%)',
    unit: 'percent',
    kind: 'gauge',
    group: 'cpu',
    description: 'Share of time the CPUs waited for disk I/O, averaged over all cores (Linux).',
  },
  {
    key: 'cpu.core_iowait_pct',
    label: 'Per-core I/O wait (%)',
    unit: 'percent',
    kind: 'gauge',
    group: 'cpu',
    description: 'I/O wait of one CPU core; one series per core (label core, Linux).',
    dimension: { name: 'core', example: '0' },
  },

  // --- Memory (agent/src/metrics/memory.rs)
  {
    key: 'mem.ram_used_mib',
    label: 'RAM used (MiB)',
    unit: 'mib',
    kind: 'gauge',
    group: 'memory',
    description: 'Memory in use.',
  },
  {
    key: 'mem.ram_total_mib',
    label: 'RAM total (MiB)',
    unit: 'mib',
    kind: 'gauge',
    group: 'memory',
    description: 'Installed memory.',
  },
  {
    key: 'mem.free_mib',
    label: 'RAM free (MiB)',
    unit: 'mib',
    kind: 'gauge',
    group: 'memory',
    description: 'Memory available to programs.',
  },
  {
    key: 'mem.free_pct',
    label: 'RAM free (%)',
    unit: 'percent',
    kind: 'gauge',
    group: 'memory',
    description: 'Share of memory available to programs.',
  },

  // --- Network (agent/src/metrics/network.rs)
  {
    key: 'net.rx_kib_s',
    label: 'Receive rate (KiB/s)',
    unit: 'kib_s',
    kind: 'rate',
    group: 'network',
    description: 'Data received per second; one series per interface (label iface).',
    dimension: { ...IFACE, inPickerLabel: true },
  },
  {
    key: 'net.tx_kib_s',
    label: 'Transmit rate (KiB/s)',
    unit: 'kib_s',
    kind: 'rate',
    group: 'network',
    description: 'Data sent per second; one series per interface (label iface).',
    dimension: { ...IFACE, inPickerLabel: true },
  },

  // --- Disk (agent/src/metrics/disk.rs)
  {
    key: 'disk.read_iops',
    label: 'Read IOPS',
    unit: 'iops',
    kind: 'rate',
    group: 'disk',
    description: 'Read operations completed per second; one series per device (label device).',
    dimension: { ...DEVICE, inPickerLabel: true },
  },
  {
    key: 'disk.write_iops',
    label: 'Write IOPS',
    unit: 'iops',
    kind: 'rate',
    group: 'disk',
    description: 'Write operations completed per second; one series per device (label device).',
    dimension: { ...DEVICE, inPickerLabel: true },
  },
  {
    key: 'disk.read_kib_s',
    label: 'Read throughput (KiB/s)',
    unit: 'kib_s',
    kind: 'rate',
    group: 'disk',
    description: 'Data read per second; one series per device (label device).',
    dimension: DEVICE,
  },
  {
    key: 'disk.write_kib_s',
    label: 'Write throughput (KiB/s)',
    unit: 'kib_s',
    kind: 'rate',
    group: 'disk',
    description: 'Data written per second; one series per device (label device).',
    dimension: DEVICE,
  },

  // --- Filesystem (agent/src/metrics/filesystem.rs)
  {
    key: 'fs.total_mib',
    label: 'Total space (MiB)',
    unit: 'mib',
    kind: 'gauge',
    group: 'filesystem',
    description: 'Size of a mounted filesystem; one series per mount (label mount).',
    dimension: { ...MOUNT, inPickerLabel: true },
  },
  {
    key: 'fs.free_mib',
    label: 'Free space (MiB)',
    unit: 'mib',
    kind: 'gauge',
    group: 'filesystem',
    description: 'Free space of a mounted filesystem; one series per mount (label mount).',
    dimension: { ...MOUNT, inPickerLabel: true },
  },
  {
    key: 'fs.free_pct',
    label: 'Free space (%)',
    unit: 'percent',
    kind: 'gauge',
    group: 'filesystem',
    description: 'Free share of a mounted filesystem; one series per mount (label mount).',
    dimension: { ...MOUNT, inPickerLabel: true },
  },

  // --- SSL (agent/src/metrics/ssl.rs)
  {
    key: 'ssl.days_until_expiry',
    label: 'Days until expiry (all certs)',
    unit: 'days',
    kind: 'gauge',
    group: 'ssl',
    chart: 'bar',
    description: 'Days until a certificate found on the host expires; one series per certificate.',
  },

  // --- Web stats (agent/src/metrics/mod.rs, licence level 720 and up)
  {
    key: 'web.requests_per_min',
    label: 'Requests per minute',
    unit: 'count_min',
    kind: 'rate',
    group: 'web',
    description: 'Requests the web server answered in the last minute; one series per vhost.',
  },
  {
    key: 'web.requests_per_sec',
    label: 'Requests per second',
    unit: 'count_s',
    kind: 'rate',
    group: 'web',
    description: 'The same request count, per second; one series per vhost.',
  },
  {
    key: 'web.error_rate_pct',
    label: 'Error rate (%)',
    unit: 'percent',
    kind: 'gauge',
    group: 'web',
    description: 'Share of requests answered with a 4xx or 5xx status.',
  },
  {
    key: 'web.2xx_per_min',
    label: '2xx responses per minute',
    unit: 'count_min',
    kind: 'rate',
    group: 'web',
    description: 'Successful responses in the last minute.',
  },
  {
    key: 'web.3xx_per_min',
    label: '3xx responses per minute',
    unit: 'count_min',
    kind: 'rate',
    group: 'web',
    description: 'Redirect responses in the last minute.',
  },
  {
    key: 'web.4xx_per_min',
    label: '4xx responses per minute',
    unit: 'count_min',
    kind: 'rate',
    group: 'web',
    description: 'Client error responses in the last minute.',
  },
  {
    key: 'web.5xx_per_min',
    label: '5xx responses per minute',
    unit: 'count_min',
    kind: 'rate',
    group: 'web',
    description: 'Server error responses in the last minute.',
  },

  // --- Licence (written by the backend)
  {
    key: 'license.days_until_expiry',
    label: 'Days until expiry',
    unit: 'days',
    kind: 'gauge',
    group: 'license',
    description: 'Days until the licence of the server expires.',
  },

  // --- Processes (alert rules on a favourite process: `proc.cpu_pct::<cmdline pattern>`)
  {
    key: 'proc.cpu_pct',
    label: 'CPU (%)',
    unit: 'percent',
    kind: 'gauge',
    group: 'process',
    description: 'CPU usage of the processes a rule selects.',
  },
  {
    key: 'proc.rss_mib',
    label: 'RSS (MiB)',
    unit: 'mib',
    kind: 'gauge',
    group: 'process',
    description: 'Resident memory of the processes a rule selects.',
  },
  {
    key: 'proc.iowait_ticks',
    label: 'I/O wait (ticks/s, Linux)',
    unit: 'ticks_s',
    kind: 'rate',
    group: 'process',
    description: 'Time the processes a rule selects waited for I/O (Linux).',
  },
  {
    key: 'proc.read_kib_s',
    label: 'Disk read (KiB/s)',
    unit: 'kib_s',
    kind: 'rate',
    group: 'process',
    description: 'Data the processes a rule selects read per second.',
  },
  {
    key: 'proc.write_kib_s',
    label: 'Disk write (KiB/s)',
    unit: 'kib_s',
    kind: 'rate',
    group: 'process',
    description: 'Data the processes a rule selects wrote per second.',
  },

  // --- Families: what a key the agent adds later in a known family inherits (group and label
  // dimension; unit, kind and label are inferred from the key). Less specific than any exact key.
  { pattern: 'cpu.core*', group: 'cpu', dimension: { name: 'core', example: '0' } },
  { pattern: 'cpu.*', group: 'cpu' },
  { pattern: 'mem.*', group: 'memory' },
  { pattern: 'net.*', group: 'network', dimension: IFACE },
  { pattern: 'disk.*', group: 'disk', dimension: DEVICE },
  { pattern: 'fs.*', group: 'filesystem', dimension: MOUNT },
  { pattern: 'ssl.*', group: 'ssl' },
  { pattern: 'web.*', group: 'web', dimension: { name: 'vhost', example: 'example.com' } },
  { pattern: 'license.*', group: 'license' },
  { pattern: 'proc.*', group: 'process' },
];

/**
 * The live-view charts. The ids are an API contract (BR-012: the server validates a cluster's
 * `selectedCharts` against its own list), so this list is fixed by the server and not extensible
 * from the UI.
 */
export const CURATED_CHARTS: CuratedChart[] = [
  {
    id: 'cpu',
    title: 'CPU Usage (%)',
    fill: true,
    datasets: [{ label: 'CPU %', color: '#4dd0e1', metricKey: 'cpu.total_pct' }],
  },
  {
    id: 'cpu_cores',
    title: 'CPU per Core (%)',
    fill: false,
    datasets: [{ label: 'core', color: '#4dd0e1', metricKey: 'cpu.core_pct' }],
  },
  {
    id: 'cpu_iowait',
    title: 'CPU I/O Wait (%)',
    fill: true,
    datasets: [{ label: 'I/O Wait %', color: '#ff7043', metricKey: 'cpu.iowait_pct' }],
  },
  {
    id: 'mem',
    title: 'Memory (MiB)',
    fill: false,
    datasets: [
      { label: 'RAM Used MiB', color: '#ff9800', metricKey: 'mem.ram_used_mib' },
      { label: 'RAM Free MiB', color: '#66bb6a', metricKey: 'mem.free_mib' },
    ],
  },
  {
    id: 'mem_pct',
    title: 'Memory Free (%)',
    fill: true,
    datasets: [{ label: 'Free %', color: '#66bb6a', metricKey: 'mem.free_pct' }],
  },
  {
    id: 'net',
    title: 'Network I/O (KiB/s)',
    fill: false,
    datasets: [
      { label: 'RX KiB/s', color: '#4caf50', metricKey: 'net.rx_kib_s', aggregate: true },
      { label: 'TX KiB/s', color: '#f44336', metricKey: 'net.tx_kib_s', aggregate: true },
    ],
  },
  {
    id: 'disk_throughput',
    title: 'Disk Throughput (KiB/s)',
    fill: false,
    datasets: [
      { label: 'Read KiB/s', color: '#2196f3', metricKey: 'disk.read_kib_s', aggregate: true },
      { label: 'Write KiB/s', color: '#e91e63', metricKey: 'disk.write_kib_s', aggregate: true },
    ],
  },
  {
    id: 'disk_iops',
    title: 'Disk IOPS',
    fill: false,
    datasets: [
      { label: 'Read IOPS', color: '#7c4dff', metricKey: 'disk.read_iops', aggregate: true },
      { label: 'Write IOPS', color: '#ff6e40', metricKey: 'disk.write_iops', aggregate: true },
    ],
  },
  {
    id: 'fs',
    title: 'Filesystem (MiB)',
    fill: false,
    datasets: [
      { label: 'Total MiB', color: '#78909c', metricKey: 'fs.total_mib', aggregate: true },
      { label: 'Free MiB', color: '#66bb6a', metricKey: 'fs.free_mib', aggregate: true },
    ],
  },
  {
    id: 'fs_pct',
    title: 'Filesystem Free (%)',
    fill: true,
    datasets: [{ label: 'Free %', color: '#66bb6a', metricKey: 'fs.free_pct', aggregate: true }],
  },
  {
    id: 'fs_mounts',
    title: 'Filesystem per Mount (MiB)',
    fill: false,
    datasets: [{ label: 'mount', color: '#78909c', metricKey: 'fs.free_mib' }],
  },
  {
    id: 'net_ifaces',
    title: 'Network per Interface (KiB/s)',
    fill: false,
    datasets: [
      { label: 'RX', color: '#4caf50', metricKey: 'net.rx_kib_s' },
      { label: 'TX', color: '#f44336', metricKey: 'net.tx_kib_s' },
    ],
  },
  {
    id: 'ssl',
    title: 'SSL Certificates (days until expiry)',
    fill: false,
    datasets: [{ label: 'Days', color: '#66bb6a', metricKey: 'ssl.days_until_expiry' }],
  },
  {
    id: 'license',
    title: 'License (days until expiry)',
    fill: true,
    datasets: [{ label: 'Days', color: '#ab47bc', metricKey: 'license.days_until_expiry' }],
  },
];
