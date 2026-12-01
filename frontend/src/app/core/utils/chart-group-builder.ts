import type { ChartGroupDef } from '../models/chart-groups';
import { CuratedChart, MetricInfo } from '../models/metric-catalog.model';
import {
  CURATED_CHARTS,
  METRIC_DESCRIPTORS,
  METRIC_GROUPS,
  METRIC_UNITS,
} from '../models/metric-catalog.seed';
import { MetricLookup, buildLookup, describeMetric } from './metric-matcher';

/**
 * VEZHA-208 S13a: the live-view chart groups, built from the catalog. The ids, titles, colours,
 * keys and order come from the curated list (the server's BR-012 ids); the y axis and the chart
 * type come from the unit and the default chart of the catalog entry of each group's first
 * metric: percentages are drawn on 0 to 100, everything else from 0, and a `bar` metric makes
 * a bar chart.
 */
export function buildChartGroups(
  curated: readonly CuratedChart[],
  lookup: MetricLookup,
): ChartGroupDef[] {
  return curated.map((chart) => {
    const lead: MetricInfo = describeMetric(chart.datasets[0].metricKey, lookup);
    const axisMax = lookup.units.get(lead.unit)?.axisMax;
    const group: ChartGroupDef = {
      id: chart.id,
      title: chart.title,
      datasets: chart.datasets.map((ds) => ({ ...ds })),
      yAxis: axisMax === undefined ? { suggestedMin: 0 } : { suggestedMin: 0, suggestedMax: axisMax },
      fill: chart.fill,
    };
    if (lead.chart === 'bar') group.chartType = 'bar';
    return group;
  });
}

/** The chart groups of the seeded catalog: what `CHART_GROUPS` exports. */
export function seededChartGroups(): ChartGroupDef[] {
  return buildChartGroups(
    CURATED_CHARTS,
    buildLookup(METRIC_DESCRIPTORS, METRIC_GROUPS, METRIC_UNITS),
  );
}
