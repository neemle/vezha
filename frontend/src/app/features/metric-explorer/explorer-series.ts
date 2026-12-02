import { HistoricalHostMetricDto } from '../../core/models/historical-metrics.model';

/**
 * VEZHA-208 S13a: the data model of the metric explorer. The history API answers one row per
 * (bucket, metric key), with the average, minimum and maximum of the bucket; the explorer needs
 * the opposite shape, a column per key over a shared time axis, so a series can be drawn, summed
 * up and exported without a second pass over the rows.
 */

/** The three statistics of a bucket, one entry per time of the dataset (`null`: no sample). */
export interface SeriesColumns {
  avg: (number | null)[];
  min: (number | null)[];
  max: (number | null)[];
}

export interface ExplorerDataset {
  /** Bucket starts in epoch milliseconds, ascending, one per distinct bucket of the answer. */
  times: number[];
  /** The metric keys the answer carries, sorted. */
  keys: string[];
  columns: Map<string, SeriesColumns>;
}

export interface SeriesStats {
  /** Buckets that carry a value. */
  count: number;
  min: number | null;
  max: number | null;
  /** The mean of the bucket averages. */
  avg: number | null;
  /** The average of the newest bucket that carries a value. */
  last: number | null;
}

function finite(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

/**
 * Pivots the rows of one history answer. A row whose bucket is not a date is dropped; a value that
 * is not a finite number becomes a gap (`null`), never a zero, so a missing sample is not drawn as
 * a reading. Two rows for the same (bucket, key) keep the last one.
 */
export function buildDataset(rows: readonly HistoricalHostMetricDto[]): ExplorerDataset {
  const stamped: { t: number; row: HistoricalHostMetricDto }[] = [];
  for (const row of rows) {
    const t = Date.parse(row.bucket);
    if (!Number.isNaN(t) && typeof row.metricKey === 'string' && row.metricKey.length > 0) {
      stamped.push({ t, row });
    }
  }
  const times = [...new Set(stamped.map((s) => s.t))].sort((a, b) => a - b);
  const index = new Map(times.map((t, i) => [t, i]));
  const columns = new Map<string, SeriesColumns>();
  for (const { t, row } of stamped) {
    let col = columns.get(row.metricKey);
    if (!col) {
      col = {
        avg: new Array<number | null>(times.length).fill(null),
        min: new Array<number | null>(times.length).fill(null),
        max: new Array<number | null>(times.length).fill(null),
      };
      columns.set(row.metricKey, col);
    }
    const at = index.get(t) as number;
    col.avg[at] = finite(row.avg);
    col.min[at] = finite(row.min);
    col.max[at] = finite(row.max);
  }
  return { times, keys: [...columns.keys()].sort(), columns };
}

/** Minimum, maximum, mean and last value of a series; all `null` for a series with no sample. */
export function seriesStats(col: SeriesColumns): SeriesStats {
  let count = 0;
  let sum = 0;
  let last: number | null = null;
  let min: number | null = null;
  let max: number | null = null;
  for (let i = 0; i < col.avg.length; i++) {
    const avg = col.avg[i];
    if (avg !== null) {
      count++;
      sum += avg;
      last = avg;
    }
    const lo = col.min[i] ?? avg;
    const hi = col.max[i] ?? avg;
    if (lo !== null && (min === null || lo < min)) min = lo;
    if (hi !== null && (max === null || hi > max)) max = hi;
  }
  return { count, min, max, avg: count > 0 ? sum / count : null, last };
}

/** A value for a table cell: up to 3 significant decimals, no trailing zeros; `-` for a gap. */
export function formatValue(value: number | null): string {
  if (value === null) return '-';
  if (Number.isInteger(value)) return String(value);
  const abs = Math.abs(value);
  const digits = abs >= 100 ? 1 : abs >= 1 ? 2 : 3;
  return String(Number(value.toFixed(digits)));
}
