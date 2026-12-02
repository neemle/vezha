import { ExplorerDataset } from './explorer-series';
import {
  ChartSeriesInput,
  SERIES_PALETTE,
  axisId,
  buildChartConfig,
  formatBucket,
  nextColor,
} from './chart-config';

const colors = { grid: 'g', tick: 't' };

const dataset: ExplorerDataset = {
  times: [Date.UTC(2026, 0, 1, 10), Date.UTC(2026, 0, 1, 11), Date.UTC(2026, 0, 1, 12)],
  keys: ['a.pct', 'b.mib', 'c.pct', 'd.days'],
  columns: new Map([
    ['a.pct', { avg: [10, null, 30], min: [5, null, 25], max: [15, null, 35] }],
    ['b.mib', { avg: [100, 200, 300], min: [90, 190, 290], max: [110, 210, 310] }],
    ['c.pct', { avg: [1, 2, 3], min: [0, 1, 2], max: [2, 3, 4] }],
    ['d.days', { avg: [30, 29, 28], min: [30, 29, 28], max: [30, 29, 28] }],
  ]),
};

function s(key: string, unit: ChartSeriesInput['unit'], symbol: string, chart: ChartSeriesInput['chart'] = 'line'): ChartSeriesInput {
  return { key, unit, unitSymbol: symbol, color: '#112233', chart };
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Loose = any;

describe('buildChartConfig', () => {
  it('draws one dataset per series from the average column, null gaps kept and not bridged', () => {
    const cfg = buildChartConfig(dataset, [s('a.pct', 'percent', '%')], false, colors);
    const ds = cfg.data.datasets as Loose[];
    expect(ds.length).toBe(1);
    expect(ds[0].label).toBe('a.pct');
    expect(ds[0].data).toEqual([10, null, 30]);
    expect(ds[0].spanGaps).toBe(false);
    expect(ds[0].type).toBe('line');
  });

  it('labels the time axis with one label per bucket', () => {
    const cfg = buildChartConfig(dataset, [s('a.pct', 'percent', '%')], false, colors);
    expect(cfg.data.labels?.length).toBe(3);
  });

  it('puts the series of one unit on one axis and a second unit on a right axis', () => {
    const cfg = buildChartConfig(
      dataset,
      [s('a.pct', 'percent', '%'), s('b.mib', 'mib', 'MiB'), s('c.pct', 'percent', '%')],
      false,
      colors,
    );
    const ds = cfg.data.datasets as Loose[];
    expect(ds.map((d) => [d.label, d.yAxisID])).toEqual([
      ['a.pct', 'y'],
      ['b.mib', 'y1'],
      ['c.pct', 'y'],
    ]);
    const scales = cfg.options?.scales as Loose;
    expect(scales.y.position).toBe('left');
    expect(scales.y1.position).toBe('right');
    expect(scales.y.title.text).toBe('%');
    expect(scales.y1.title.text).toBe('MiB');
    expect(scales.y.grid.drawOnChartArea).toBe(true);
    expect(scales.y1.grid.drawOnChartArea).toBe(false);
  });

  it('draws a percentage axis on 0 to 100 and any other from 0', () => {
    const cfg = buildChartConfig(dataset, [s('a.pct', 'percent', '%'), s('b.mib', 'mib', 'MiB')], false, colors);
    const scales = cfg.options?.scales as Loose;
    expect(scales.y.suggestedMin).toBe(0);
    expect(scales.y.suggestedMax).toBe(100);
    expect(scales.y1.suggestedMin).toBe(0);
    expect('suggestedMax' in scales.y1).toBe(false);
  });

  it('hides the title of an axis whose unit has no symbol', () => {
    const cfg = buildChartConfig(dataset, [s('a.pct', 'none', '')], false, colors);
    expect((cfg.options?.scales as Loose).y.title.display).toBe(false);
  });

  it('adds a max and a min dataset per line series when the band is on, and none when it is off', () => {
    const off = buildChartConfig(dataset, [s('a.pct', 'percent', '%')], false, colors);
    const on = buildChartConfig(dataset, [s('a.pct', 'percent', '%')], true, colors);
    expect(off.data.datasets.length).toBe(1);
    const ds = on.data.datasets as Loose[];
    expect(ds.map((d) => d.label)).toEqual(['a.pct max', 'a.pct min', 'a.pct']);
    expect(ds[0].data).toEqual([15, null, 35]);
    expect(ds[1].data).toEqual([5, null, 25]);
    expect(ds[0].fill).toBe('+1');
  });

  it('draws a bar series as bars and gives it no band', () => {
    const cfg = buildChartConfig(dataset, [s('d.days', 'days', 'days', 'bar')], true, colors);
    const ds = cfg.data.datasets as Loose[];
    expect(ds.length).toBe(1);
    expect(ds[0].type).toBe('bar');
  });

  it('fills the body of an area series', () => {
    const cfg = buildChartConfig(dataset, [s('a.pct', 'percent', '%', 'area')], false, colors);
    expect((cfg.data.datasets as Loose[])[0].fill).toBe('origin');
  });

  it('skips a series the dataset has no column for', () => {
    const cfg = buildChartConfig(dataset, [s('nope', 'none', ''), s('a.pct', 'percent', '%')], false, colors);
    expect((cfg.data.datasets as Loose[]).map((d) => d.label)).toEqual(['a.pct']);
  });

  it('copies the columns, so drawing never changes the dataset', () => {
    const cfg = buildChartConfig(dataset, [s('b.mib', 'mib', 'MiB')], false, colors);
    (cfg.data.datasets as Loose[])[0].data[0] = -1;
    expect(dataset.columns.get('b.mib')?.avg[0]).toBe(100);
  });

  it('does not draw the Chart.js legend and keeps band datasets out of the tooltip', () => {
    const cfg = buildChartConfig(dataset, [s('a.pct', 'percent', '%')], true, colors);
    const plugins = cfg.options?.plugins as Loose;
    expect(plugins.legend.display).toBe(false);
    expect(plugins.tooltip.filter({ dataset: { label: 'a.pct max' } })).toBe(false);
    expect(plugins.tooltip.filter({ dataset: { label: 'a.pct min' } })).toBe(false);
    expect(plugins.tooltip.filter({ dataset: { label: 'a.pct' } })).toBe(true);
  });

  it('draws nothing for no series, with the time axis only', () => {
    const cfg = buildChartConfig(dataset, [], false, colors);
    expect(cfg.data.datasets).toEqual([]);
    expect(Object.keys(cfg.options?.scales as object)).toEqual(['x']);
  });

  it('takes the grid and tick colours it is given', () => {
    const cfg = buildChartConfig(dataset, [s('a.pct', 'percent', '%')], false, { grid: 'G', tick: 'T' });
    const scales = cfg.options?.scales as Loose;
    expect(scales.x.grid.color).toBe('G');
    expect(scales.y.ticks.color).toBe('T');
  });
});

describe('axisId, nextColor and formatBucket', () => {
  it('numbers the axes y, y1, y2', () => {
    expect([0, 1, 2].map(axisId)).toEqual(['y', 'y1', 'y2']);
  });

  it('hands out the first free palette colour and reuses a freed one', () => {
    expect(nextColor(new Set())).toBe(SERIES_PALETTE[0]);
    expect(nextColor(new Set([SERIES_PALETTE[0]]))).toBe(SERIES_PALETTE[1]);
    expect(nextColor(new Set([SERIES_PALETTE[1]]))).toBe(SERIES_PALETTE[0]);
  });

  it('wraps round when every colour is used', () => {
    expect(nextColor(new Set(SERIES_PALETTE))).toBe(SERIES_PALETTE[0]);
  });

  it('has twelve distinct colours', () => {
    expect(new Set(SERIES_PALETTE).size).toBe(12);
  });

  it('formats a bucket start with its day', () => {
    expect(formatBucket(Date.UTC(2026, 0, 15, 12, 30))).toMatch(/15/);
  });
});
