import type { ChartConfiguration, ChartDataset } from 'chart.js';
import { MetricChartType, MetricUnit } from '../../core/models/metric-catalog.model';
import { ExplorerDataset } from './explorer-series';

/**
 * VEZHA-208 S13a: the Chart.js configuration of the metric explorer, built as plain data so the
 * mapping from series to datasets and axes is testable without a canvas.
 *
 * One axis per unit: series of different units are overlaid, and a percentage on the axis of
 * MiB would be unreadable. The first unit gets the left axis, the others the right (only the
 * first draws grid lines, so they do not pile up). The legend is not drawn by Chart.js: the page
 * renders its own, with real buttons, so it can be reached by keyboard.
 */

/** Twelve series colours: distinct on a light and a dark background (lines, not text). */
export const SERIES_PALETTE: readonly string[] = [
  '#4dd0e1',
  '#ff9800',
  '#66bb6a',
  '#e91e63',
  '#7c4dff',
  '#ffd54f',
  '#2196f3',
  '#f44336',
  '#26a69a',
  '#ab47bc',
  '#8d6e63',
  '#90a4ae',
];

/** The first palette colour no one in `used` has. */
export function nextColor(used: ReadonlySet<string>): string {
  return SERIES_PALETTE.find((c) => !used.has(c)) ?? SERIES_PALETTE[used.size % SERIES_PALETTE.length];
}

export interface ChartSeriesInput {
  key: string;
  unit: MetricUnit;
  unitSymbol: string;
  color: string;
  chart: MetricChartType;
}

export interface ChartColors {
  grid: string;
  tick: string;
}

/** The suffixes of the band datasets; the tooltip leaves them out. */
export const BAND_SUFFIXES = [' max', ' min'] as const;

function isBand(label: string): boolean {
  return BAND_SUFFIXES.some((s) => label.endsWith(s));
}

let bucketFormat: Intl.DateTimeFormat | undefined;

/** An axis label for a bucket start: month, day and 24-hour time, in the viewer's locale. */
export function formatBucket(ms: number): string {
  // One formatter for all labels (QA F-4): `Date.toLocaleString(locale, options)` builds a new
  // Intl formatter on every call, which took about 0.5 ms a label (2200 labels, 1 s, on every
  // series toggle); the cached formatter is some 150 times faster and prints the same text.
  bucketFormat ??= new Intl.DateTimeFormat(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  });
  return bucketFormat.format(ms);
}

/** The axis id of the n-th distinct unit: `y`, `y1`, `y2`, ... */
export function axisId(index: number): string {
  return index === 0 ? 'y' : `y${index}`;
}

export function buildChartConfig(
  dataset: ExplorerDataset,
  series: readonly ChartSeriesInput[],
  showBand: boolean,
  colors: ChartColors,
): ChartConfiguration {
  const units: MetricUnit[] = [];
  for (const s of series) if (!units.includes(s.unit)) units.push(s.unit);

  const datasets: ChartDataset[] = [];
  for (const s of series) {
    const col = dataset.columns.get(s.key);
    if (!col) continue;
    const yAxisID = axisId(units.indexOf(s.unit));
    if (showBand && s.chart !== 'bar') {
      datasets.push({
        type: 'line',
        label: `${s.key} max`,
        data: [...col.max],
        yAxisID,
        borderColor: 'transparent',
        backgroundColor: `${s.color}30`,
        fill: '+1',
        pointRadius: 0,
        borderWidth: 0,
        spanGaps: false,
      } as ChartDataset);
      datasets.push({
        type: 'line',
        label: `${s.key} min`,
        data: [...col.min],
        yAxisID,
        borderColor: 'transparent',
        backgroundColor: 'transparent',
        fill: false,
        pointRadius: 0,
        borderWidth: 0,
        spanGaps: false,
      } as ChartDataset);
    }
    if (s.chart === 'bar') {
      datasets.push({
        type: 'bar',
        label: s.key,
        data: [...col.avg],
        yAxisID,
        backgroundColor: s.color,
        borderColor: s.color,
      } as ChartDataset);
    } else {
      datasets.push({
        type: 'line',
        label: s.key,
        data: [...col.avg],
        yAxisID,
        borderColor: s.color,
        backgroundColor: `${s.color}33`,
        fill: s.chart === 'area' ? 'origin' : false,
        tension: 0.2,
        pointRadius: 0,
        pointHitRadius: 6,
        borderWidth: 2,
        spanGaps: false,
      } as ChartDataset);
    }
  }

  const scales: Record<string, unknown> = {
    x: {
      display: true,
      grid: { color: colors.grid },
      ticks: { color: colors.tick, maxTicksLimit: 10 },
    },
  };
  units.forEach((unit, index) => {
    const symbol = series.find((s) => s.unit === unit)?.unitSymbol ?? '';
    scales[axisId(index)] = {
      type: 'linear',
      position: index === 0 ? 'left' : 'right',
      display: true,
      suggestedMin: 0,
      ...(unit === 'percent' ? { suggestedMax: 100 } : {}),
      grid: { color: colors.grid, drawOnChartArea: index === 0 },
      ticks: { color: colors.tick },
      title: { display: symbol.length > 0, text: symbol, color: colors.tick },
    };
  });

  return {
    type: 'line',
    data: { labels: dataset.times.map(formatBucket), datasets },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: false,
      interaction: { mode: 'index', intersect: false },
      scales: scales as NonNullable<ChartConfiguration['options']>['scales'],
      plugins: {
        legend: { display: false },
        tooltip: { filter: (item) => !isBand(item.dataset.label ?? '') },
      },
    },
  };
}
