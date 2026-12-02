import { seededChartGroups } from '../utils/chart-group-builder';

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

/**
 * The live-view chart groups of the SEEDED metric catalog (VEZHA-208 S13a): the definitions are
 * data in `metric-catalog.seed.ts` (curated chart list, units and default charts of the metrics),
 * built by `chart-group-builder.ts`. Components read them through `MetricCatalog.chartGroups()`;
 * this static copy is for code outside Angular's injector and for the specs that pin the list.
 */
export const CHART_GROUPS: ChartGroupDef[] = seededChartGroups();

export const DEFAULT_CHART_IDS = ['cpu', 'mem', 'net', 'disk_throughput'];

export function resolveChartGroups(
  selectedIds: string[] | null | undefined,
  groups: readonly ChartGroupDef[] = CHART_GROUPS,
): ChartGroupDef[] {
  const byId = new Map(groups.map((g) => [g.id, g]));
  const ids = selectedIds ?? DEFAULT_CHART_IDS;
  return ids.map((id) => byId.get(id)).filter((g): g is ChartGroupDef => g !== undefined);
}
