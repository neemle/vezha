import { CuratedChart } from '../models/metric-catalog.model';
import { METRIC_GROUPS, METRIC_UNITS } from '../models/metric-catalog.seed';
import { buildChartGroups } from './chart-group-builder';
import { buildLookup } from './metric-matcher';

const lookup = buildLookup(
  [
    { key: 'a.pct', label: 'A', unit: 'percent', group: 'cpu' },
    { key: 'a.mib', label: 'B', unit: 'mib', group: 'memory' },
    { key: 'a.bar', label: 'C', unit: 'days', group: 'ssl', chart: 'bar' },
  ],
  METRIC_GROUPS,
  METRIC_UNITS,
);

function chart(id: string, key: string, fill = false): CuratedChart {
  return { id, title: id, fill, datasets: [{ label: 'x', color: '#fff', metricKey: key }] };
}

describe('buildChartGroups', () => {
  it('draws a percentage metric on 0 to 100 and any other from 0', () => {
    const [pct, mib] = buildChartGroups([chart('p', 'a.pct'), chart('m', 'a.mib')], lookup);
    expect(pct.yAxis).toEqual({ suggestedMin: 0, suggestedMax: 100 });
    expect(mib.yAxis).toEqual({ suggestedMin: 0 });
  });

  it('makes a bar chart of a bar metric and leaves the type unset for the others', () => {
    const [bar, line] = buildChartGroups([chart('b', 'a.bar'), chart('l', 'a.pct')], lookup);
    expect(bar.chartType).toBe('bar');
    expect('chartType' in line).toBe(false);
  });

  it('keeps the order, ids, titles and the fill flag of the curated list', () => {
    const groups = buildChartGroups([chart('z', 'a.pct', true), chart('y', 'a.mib', false)], lookup);
    expect(groups.map((g) => [g.id, g.title, g.fill])).toEqual([
      ['z', 'z', true],
      ['y', 'y', false],
    ]);
  });

  it('copies the datasets, so a change of a group never reaches the curated list', () => {
    const curated = [chart('p', 'a.pct')];
    const [group] = buildChartGroups(curated, lookup);
    group.datasets[0].label = 'changed';
    expect(curated[0].datasets[0].label).toBe('x');
  });

  it('keeps the aggregate flag of a dataset', () => {
    const curated: CuratedChart[] = [
      {
        id: 'n',
        title: 'n',
        fill: false,
        datasets: [{ label: 'x', color: '#fff', metricKey: 'a.mib', aggregate: true }],
      },
    ];
    expect(buildChartGroups(curated, lookup)[0].datasets[0].aggregate).toBe(true);
  });

  it('reads the axis of an unlisted key from the inferred unit', () => {
    const [group] = buildChartGroups([chart('u', 'mysql.hit_pct')], lookup);
    expect(group.yAxis).toEqual({ suggestedMin: 0, suggestedMax: 100 });
  });
});
