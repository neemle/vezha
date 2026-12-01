import { HistoricalHostMetricDto } from '../../core/models/historical-metrics.model';
import { buildDataset, formatValue, seriesStats } from './explorer-series';

function row(bucket: string, metricKey: string, avg: number, min = avg, max = avg): HistoricalHostMetricDto {
  return { bucket, metricKey, avg, min, max };
}

const T1 = '2026-01-01T10:00:00Z';
const T2 = '2026-01-01T10:05:00Z';
const T3 = '2026-01-01T10:10:00Z';

describe('buildDataset', () => {
  it('pivots rows into a column per key over a sorted shared time axis', () => {
    const ds = buildDataset([
      row(T2, 'b.k', 2, 1, 3),
      row(T1, 'a.k', 10, 8, 12),
      row(T2, 'a.k', 20, 18, 22),
      row(T1, 'b.k', 1, 0, 2),
    ]);
    expect(ds.times).toEqual([Date.parse(T1), Date.parse(T2)]);
    expect(ds.keys).toEqual(['a.k', 'b.k']);
    expect(ds.columns.get('a.k')).toEqual({ avg: [10, 20], min: [8, 18], max: [12, 22] });
    expect(ds.columns.get('b.k')).toEqual({ avg: [1, 2], min: [0, 1], max: [2, 3] });
  });

  it('leaves a gap (null), not a zero, where a key has no row for a bucket', () => {
    const ds = buildDataset([row(T1, 'a.k', 1), row(T2, 'b.k', 2), row(T3, 'a.k', 3)]);
    expect(ds.columns.get('a.k')?.avg).toEqual([1, null, 3]);
    expect(ds.columns.get('b.k')?.avg).toEqual([null, 2, null]);
  });

  it('turns a non-finite value into a gap', () => {
    const ds = buildDataset([
      { bucket: T1, metricKey: 'a.k', avg: Number.NaN, min: Number.POSITIVE_INFINITY, max: 5 },
      { bucket: T2, metricKey: 'a.k', avg: null as unknown as number, min: 1, max: 2 },
    ]);
    expect(ds.columns.get('a.k')).toEqual({ avg: [null, null], min: [null, 1], max: [5, 2] });
  });

  it('drops a row with an unreadable bucket or an empty key', () => {
    const ds = buildDataset([row('not a date', 'a.k', 1), row(T1, '', 2), row(T1, 'a.k', 3)]);
    expect(ds.times).toEqual([Date.parse(T1)]);
    expect(ds.keys).toEqual(['a.k']);
  });

  it('keeps the last of two rows for the same bucket and key', () => {
    const ds = buildDataset([row(T1, 'a.k', 1), row(T1, 'a.k', 9)]);
    expect(ds.columns.get('a.k')?.avg).toEqual([9]);
  });

  it('answers an empty answer with an empty dataset', () => {
    expect(buildDataset([])).toEqual({ times: [], keys: [], columns: new Map() });
  });

  it('does not treat a key such as __proto__ or constructor specially', () => {
    const ds = buildDataset([row(T1, '__proto__', 1), row(T1, 'constructor', 2)]);
    expect(ds.keys).toEqual(['__proto__', 'constructor']);
    expect(ds.columns.get('__proto__')?.avg).toEqual([1]);
  });
});

describe('seriesStats', () => {
  it('sums up a series: the lowest min, the highest max, the mean of the averages, the last value', () => {
    const stats = seriesStats({ avg: [10, null, 20, 30], min: [8, null, 15, 25], max: [12, null, 22, 40] });
    expect(stats).toEqual({ count: 3, min: 8, max: 40, avg: 20, last: 30 });
  });

  it('falls back to the average where a bucket has no min or max', () => {
    expect(seriesStats({ avg: [5], min: [null], max: [null] })).toEqual({
      count: 1,
      min: 5,
      max: 5,
      avg: 5,
      last: 5,
    });
  });

  it('is all null for a series with no sample', () => {
    expect(seriesStats({ avg: [null, null], min: [null, null], max: [null, null] })).toEqual({
      count: 0,
      min: null,
      max: null,
      avg: null,
      last: null,
    });
  });

  it('handles negative values', () => {
    expect(seriesStats({ avg: [-3, -1], min: [-5, -2], max: [-2, 0] })).toMatchObject({ min: -5, max: 0 });
  });
});

describe('formatValue', () => {
  it.each([
    [null, '-'],
    [0, '0'],
    [42, '42'],
    [0.123456, '0.123'],
    [1.5, '1.5'],
    [12.3456, '12.35'],
    [123.456, '123.5'],
    [-7.25, '-7.25'],
    [1000000, '1000000'],
  ])('formats %s as %s', (value, text) => {
    expect(formatValue(value)).toBe(text);
  });
});
