/**
 * VEZHA-208 S13a: the types of the metric catalog, the ONE place that says what a metric key
 * means to the UI: its label, unit, kind, group, default chart, whether an alert rule may use it
 * and which label dimension filters it. The live and historical charts, the alert rule metric
 * picker and the metric explorer all read it, so a new collector is described by DATA (a
 * descriptor registered at run time, or a line in the seed), never by an edit of a component.
 *
 * A key the catalog does not list still renders: the matcher infers a unit, kind, group and
 * label from the key's name (see `core/utils/metric-matcher.ts`).
 */

/** How a series behaves over time: a level, an ever-growing total, or a per-interval rate. */
export type MetricKind = 'gauge' | 'counter' | 'rate';

/** The chart a metric is drawn with by default. `area` is a line with a filled body. */
export type MetricChartType = 'line' | 'bar' | 'area';

export type MetricUnit =
  | 'percent'
  | 'mib'
  | 'kib_s'
  | 'iops'
  | 'days'
  | 'count_min'
  | 'count_s'
  | 'ticks_s'
  | 'bytes'
  | 'bytes_s'
  | 'seconds'
  | 'ms'
  | 'count'
  | 'none';

export interface MetricUnitDef {
  id: MetricUnit;
  /** What is printed after a value and on an axis title; empty for a bare number. */
  symbol: string;
  /** Percentages are drawn on a 0 to 100 axis. */
  axisMax?: number;
}

/** The label dimension an alert rule's `dimensionFilterJson` can filter this metric by. */
export interface MetricDimension {
  name: string;
  example: string;
  /**
   * The alert picker prints the filter hint after the label of this metric
   * (`Receive rate (KiB/s) — filter: {"iface":"eth0"}`). Kept as data because the picker has
   * always shown it for some metrics of a family and not for others.
   */
  inPickerLabel?: boolean;
}

/**
 * One catalog entry. It matches either ONE exact key (`key`) or every key a glob `pattern`
 * matches (`*` is the only wildcard); exactly one of the two is set. Everything but `group` is
 * optional on a pattern entry: what is missing is inferred from the key of each match.
 */
export interface MetricDescriptor {
  key?: string;
  pattern?: string;
  /** What a user reads in the picker and the explorer. Humanized from the key when absent. */
  label?: string;
  unit?: MetricUnit;
  kind?: MetricKind;
  /** Id of a `MetricGroupDef`. */
  group: string;
  /** Default chart type (default `line`). */
  chart?: MetricChartType;
  /** An alert rule may use this key (default true). */
  alertable?: boolean;
  description?: string;
  dimension?: MetricDimension;
}

export interface MetricGroupDef {
  id: string;
  label: string;
  /** Position in the pickers; groups of a run-time registration go after the seeded ones. */
  order: number;
}

/**
 * What the catalog knows about one concrete key: the matched entry's fields over the inferred
 * ones. `known` tells whether an entry matched, or the whole answer is an inference.
 */
export interface MetricInfo {
  key: string;
  known: boolean;
  label: string;
  unit: MetricUnit;
  unitSymbol: string;
  kind: MetricKind;
  group: string;
  groupLabel: string;
  chart: MetricChartType;
  alertable: boolean;
  description: string;
  dimension: MetricDimension | null;
}

/** One dataset of a curated chart: a metric key and how it is drawn. */
export interface CuratedChartDataset {
  label: string;
  color: string;
  metricKey: string;
  /** Sum the values across all labels (e.g. all network interfaces). */
  aggregate?: boolean;
}

/**
 * A curated live-view chart: the id is the one the server validates in a cluster's
 * `selectedCharts` (BR-012), so these ids are an API contract and the list is fixed by the
 * server, not extensible from the UI. The axis and the chart type are derived from the unit and
 * the default chart of the first dataset's metric.
 */
export interface CuratedChart {
  id: string;
  title: string;
  fill: boolean;
  datasets: CuratedChartDataset[];
}

/** An option of the alert rule metric picker. */
export interface MetricPickerOption {
  key: string;
  label: string;
}

export interface MetricPickerGroup {
  label: string;
  metrics: MetricPickerOption[];
}
