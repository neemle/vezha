import { Injectable, computed, signal } from '@angular/core';
import { ChartGroupDef, DEFAULT_CHART_IDS, resolveChartGroups } from '../models/chart-groups';
import {
  MetricDescriptor,
  MetricGroupDef,
  MetricInfo,
  MetricPickerGroup,
  MetricPickerOption,
} from '../models/metric-catalog.model';
import {
  CURATED_CHARTS,
  METRIC_DESCRIPTORS,
  METRIC_GROUPS,
  METRIC_UNITS,
} from '../models/metric-catalog.seed';
import { buildChartGroups } from '../utils/chart-group-builder';
import {
  buildLookup,
  describeMetric,
  descriptorProblem,
  humanizeGroup,
} from '../utils/metric-matcher';

/** The filter hint of a metric that has no label dimension: a process executable. */
const PROCESS_FILTER_HINT = 'e.g. {"exe":"/usr/sbin/mysqld"}';

/** The group of the process metrics, which the alert form lists apart (per favourite process). */
export const PROCESS_GROUP_ID = 'process';

export interface MetricKeyGroup {
  id: string;
  label: string;
  metrics: MetricInfo[];
}

export interface CatalogRegistration {
  descriptors?: MetricDescriptor[];
  groups?: MetricGroupDef[];
}

export interface CatalogRegistrationResult {
  accepted: number;
  rejected: { index: number; reason: string }[];
}

/**
 * VEZHA-208 S13a: the metric catalog, the one source the live and historical charts, the alert
 * rule metric picker and the metric explorer read (acceptance criterion 5). It is seeded with the
 * metrics the agent emits today and answers for any other key by inference, so a new collector
 * renders at once; its metadata can be added at run time with `register` (data, not a component
 * edit). The cluster's `selectedCharts` stay validated by the server (BR-012): the chart ids are
 * the curated list and the UI sends the same ids as before.
 */
@Injectable({ providedIn: 'root' })
export class MetricCatalog {
  private readonly extraDescriptors = signal<MetricDescriptor[]>([]);
  private readonly extraGroups = signal<MetricGroupDef[]>([]);

  readonly descriptors = computed<MetricDescriptor[]>(() => [
    ...METRIC_DESCRIPTORS,
    ...this.extraDescriptors(),
  ]);

  /** The groups in picker order: the seeded ones, then the registered ones by their `order`. */
  readonly groups = computed<MetricGroupDef[]>(() =>
    [...METRIC_GROUPS, ...this.extraGroups()].sort((a, b) => a.order - b.order),
  );

  private readonly lookup = computed(() =>
    buildLookup(this.descriptors(), this.groups(), METRIC_UNITS),
  );

  /** The curated live-view charts, with the axes and chart types the catalog derives. */
  readonly chartGroups = computed<ChartGroupDef[]>(() =>
    buildChartGroups(CURATED_CHARTS, this.lookup()),
  );

  readonly defaultChartIds: readonly string[] = DEFAULT_CHART_IDS;

  /**
   * The host groups of the alert rule metric picker: every alertable exact-key entry outside the
   * process group, grouped, in catalog order. The label of an entry carries its filter hint when
   * the entry asks for it.
   */
  readonly alertPickerGroups = computed<MetricPickerGroup[]>(() => {
    const byGroup = new Map<string, MetricPickerOption[]>();
    const seen = new Set<string>();
    for (const d of this.descriptors()) {
      if (d.key === undefined || seen.has(d.key)) continue;
      seen.add(d.key);
      const info = this.describe(d.key);
      if (info.group === PROCESS_GROUP_ID || !info.alertable) continue;
      const hint =
        info.dimension?.inPickerLabel === true
          ? ` — filter: ${filterExample(info.dimension.name, info.dimension.example)}`
          : '';
      const list = byGroup.get(info.group) ?? [];
      list.push({ key: d.key, label: `${info.label}${hint}` });
      byGroup.set(info.group, list);
    }
    const order = this.groups().map((g) => g.id);
    const ids = [...order.filter((id) => byGroup.has(id)), ...[...byGroup.keys()].filter((id) => !order.includes(id))];
    return ids.map((id) => ({
      label: this.lookup().groups.get(id)?.label ?? humanizeGroup(id),
      metrics: byGroup.get(id) ?? [],
    }));
  });

  /** The process metrics: each is offered once per favourite process and once generically. */
  readonly processMetrics = computed<MetricPickerOption[]>(() => {
    const keys = new Set<string>();
    for (const d of this.descriptors()) if (d.key !== undefined) keys.add(d.key);
    const out: MetricPickerOption[] = [];
    for (const key of keys) {
      const info = this.describe(key);
      if (info.group === PROCESS_GROUP_ID && info.alertable) out.push({ key, label: info.label });
    }
    return out;
  });

  /** What is known about `key`; an inferred answer when no entry matches. Never throws. */
  describe(key: string): MetricInfo {
    return describeMetric(key, this.lookup());
  }

  /**
   * Adds catalog entries at run time (a collector's metadata). An invalid entry is rejected with
   * a reason and the rest is kept; a valid one overrides the seeded entry it equals.
   */
  register(registration: CatalogRegistration): CatalogRegistrationResult {
    const result: CatalogRegistrationResult = { accepted: 0, rejected: [] };
    const good: MetricDescriptor[] = [];
    (registration.descriptors ?? []).forEach((d, index) => {
      const problem = descriptorProblem(d);
      if (problem) result.rejected.push({ index, reason: problem });
      else good.push(d);
    });
    result.accepted = good.length;
    if (good.length > 0) this.extraDescriptors.update((list) => [...list, ...good]);
    const known = new Set(this.groups().map((g) => g.id));
    const newGroups = (registration.groups ?? []).filter((g) => g.id && !known.has(g.id));
    if (newGroups.length > 0) this.extraGroups.update((list) => [...list, ...newGroups]);
    return result;
  }

  /** The chart groups a cluster selected; `null` selects the defaults, unknown ids are dropped. */
  resolveChartGroups(selectedIds: string[] | null | undefined): ChartGroupDef[] {
    return resolveChartGroups(selectedIds, this.chartGroups());
  }

  /** The placeholder of the alert rule's dimension filter field for `metricKey`. */
  dimensionFilterHint(metricKey: string): string {
    const dimension = this.describe(metricKey).dimension;
    return dimension ? `e.g. ${filterExample(dimension.name, dimension.example)}` : PROCESS_FILTER_HINT;
  }

  /**
   * The keys that match a search text: every word must occur in the key, the label, the group or
   * the unit (case-insensitive). An empty text keeps every key. Order is kept.
   */
  searchKeys(keys: readonly string[], text: string): string[] {
    const words = text.toLowerCase().split(/\s+/).filter((w) => w.length > 0);
    if (words.length === 0) return [...keys];
    return keys.filter((key) => {
      const info = this.describe(key);
      const hay = `${key} ${info.label} ${info.groupLabel} ${info.unitSymbol}`.toLowerCase();
      return words.every((w) => hay.includes(w));
    });
  }

  /** The keys sorted into their groups: catalog groups in catalog order, then the others by name. */
  groupKeys(keys: readonly string[]): MetricKeyGroup[] {
    const groups = new Map<string, MetricKeyGroup>();
    for (const key of keys) {
      const info = this.describe(key);
      const group = groups.get(info.group) ?? { id: info.group, label: info.groupLabel, metrics: [] };
      group.metrics.push(info);
      groups.set(info.group, group);
    }
    const order = this.groups().map((g) => g.id);
    const rank = (id: string): number => {
      const at = order.indexOf(id);
      return at < 0 ? order.length : at;
    };
    return [...groups.values()]
      .sort((a, b) => rank(a.id) - rank(b.id) || a.label.localeCompare(b.label))
      .map((g) => ({ ...g, metrics: [...g.metrics].sort((a, b) => a.key.localeCompare(b.key)) }));
  }
}

function filterExample(name: string, example: string): string {
  return `{"${name}":"${example}"}`;
}
