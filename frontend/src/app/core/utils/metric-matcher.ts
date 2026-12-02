import {
  MetricChartType,
  MetricDescriptor,
  MetricGroupDef,
  MetricInfo,
  MetricKind,
  MetricUnit,
  MetricUnitDef,
} from '../models/metric-catalog.model';

/**
 * VEZHA-208 S13a: the pure matcher of the metric catalog. No Angular, no state: a key and a list
 * of descriptors in, what is known about the key out. A key no descriptor matches still gets an
 * answer, inferred from its name, so the output of a collector the UI has never heard of renders
 * with a sensible unit, group and label.
 */

/** The longest key the matcher looks at: a longer one is treated as not a metric key at all. */
export const MAX_METRIC_KEY_LENGTH = 200;

/**
 * A metric key as the UI accepts one from OUTSIDE (a URL, a registration): non-empty, bounded,
 * letters, digits and `_ . : -` only. The agent's keys are of this shape; markup and whitespace
 * are not. (A key that arrives in a history answer is shown whatever it holds, escaped.)
 */
export function isMetricKey(key: string): boolean {
  return key.length > 0 && key.length <= MAX_METRIC_KEY_LENGTH && /^[A-Za-z0-9_.:-]+$/.test(key);
}

const globCache = new Map<string, RegExp>();

/**
 * The regular expression of a glob where `*` matches any run of characters (also none) and
 * everything else is literal. Anchored; runs of `*` collapse into one. A pattern is catalog
 * data (a seeded or registered descriptor), never user input; a pattern with many separate stars
 * can backtrack, so descriptors keep to a literal prefix and at most one or two stars. The keys
 * it is tested against are bounded by `MAX_METRIC_KEY_LENGTH` where they enter the UI.
 */
export function globToRegExp(pattern: string): RegExp {
  let re = globCache.get(pattern);
  if (!re) {
    const body = pattern
      .replace(/\*+/g, '*')
      .split('*')
      .map((part) => part.replace(/[.+?^${}()|[\]\\]/g, '\\$&'))
      .join('.*');
    re = new RegExp(`^${body}$`);
    globCache.set(pattern, re);
  }
  return re;
}

/** An exact key is the most specific entry; a glob is as specific as its literal characters. */
function specificity(d: MetricDescriptor): number {
  if (d.key !== undefined) return Number.MAX_SAFE_INTEGER;
  return (d.pattern ?? '').replace(/\*/g, '').length;
}

/** Why a descriptor cannot be registered, or `null` when it can. */
export function descriptorProblem(d: MetricDescriptor): string | null {
  const hasKey = d.key !== undefined;
  const hasPattern = d.pattern !== undefined;
  if (hasKey === hasPattern) return 'exactly one of key and pattern is required';
  const text = (hasKey ? d.key : d.pattern) as string;
  if (!text || text.length > MAX_METRIC_KEY_LENGTH) return 'empty or too long';
  if (hasKey && !isMetricKey(text)) return 'not a metric key';
  if (hasPattern && !/^[A-Za-z0-9_.:*-]+$/.test(text)) return 'not a key pattern';
  if (hasPattern && text.replace(/\*/g, '') === '') return 'a pattern of only wildcards';
  if (!d.group) return 'group is required';
  return null;
}

/**
 * Every descriptor that matches `key`, least specific first: the globs by their literal
 * characters, then the exact entry. Between equals the later one in the list comes later, so a
 * descriptor registered at run time overrides the seeded one it equals.
 */
export function matchingDescriptors(
  key: string,
  descriptors: readonly MetricDescriptor[],
): MetricDescriptor[] {
  const hits: { d: MetricDescriptor; score: number; at: number }[] = [];
  descriptors.forEach((d, at) => {
    let hit: boolean;
    if (d.key !== undefined) hit = d.key === key;
    else if (d.pattern !== undefined) hit = globToRegExp(d.pattern).test(key);
    else hit = false;
    if (hit) hits.push({ d, score: specificity(d), at });
  });
  return hits.sort((a, b) => a.score - b.score || a.at - b.at).map((h) => h.d);
}

/** The most specific descriptor that matches `key`, or `undefined`. */
export function findDescriptor(
  key: string,
  descriptors: readonly MetricDescriptor[],
): MetricDescriptor | undefined {
  return matchingDescriptors(key, descriptors).pop();
}

/** The fields of a descriptor that are set (an explicit `undefined` must not override). */
function definedFields(d: MetricDescriptor): Partial<MetricDescriptor> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(d)) if (v !== undefined) out[k] = v;
  return out as Partial<MetricDescriptor>;
}

/** The unit a key's name implies: `..._pct`, `..._mib`, `..._kib_s`, `..._per_min` and so on. */
export function inferUnit(key: string): MetricUnit {
  const k = key.toLowerCase();
  if (/(^|[._])pct$|percent$/.test(k)) return 'percent';
  if (/_kib_s$|_kib_per_s(ec)?$/.test(k)) return 'kib_s';
  if (/_mib$/.test(k)) return 'mib';
  if (/_iops$/.test(k)) return 'iops';
  if (/_bytes_(per_)?s(ec)?$/.test(k)) return 'bytes_s';
  if (/_bytes$/.test(k)) return 'bytes';
  if (/_per_min$/.test(k)) return 'count_min';
  if (/_per_s(ec)?$/.test(k)) return 'count_s';
  if (/(^|[._])days(_until_expiry)?$|_days$/.test(k)) return 'days';
  if (/_(seconds|secs)$/.test(k)) return 'seconds';
  if (/_ms$/.test(k)) return 'ms';
  return 'none';
}

const RATE_UNITS: ReadonlySet<MetricUnit> = new Set([
  'kib_s',
  'iops',
  'count_min',
  'count_s',
  'ticks_s',
  'bytes_s',
]);

export function inferKind(key: string, unit: MetricUnit): MetricKind {
  if (RATE_UNITS.has(unit)) return 'rate';
  if (/_(total|count)$/.test(key.toLowerCase())) return 'counter';
  return 'gauge';
}

/** `mysql.threads_running` becomes `Threads running`; a key without a dot is humanized whole. */
export function humanizeKey(key: string): string {
  const dot = key.indexOf('.');
  const tail = dot >= 0 && dot < key.length - 1 ? key.slice(dot + 1) : key;
  const words = tail.replace(/[_.]+/g, ' ').replace(/\s+/g, ' ').trim();
  return words ? words.charAt(0).toUpperCase() + words.slice(1) : key;
}

/** The group id of a key by its first dotted segment; `other` when there is none. */
export function inferGroupId(key: string): string {
  const dot = key.indexOf('.');
  if (dot <= 0) return 'other';
  return key.slice(0, dot).toLowerCase();
}

/** The label of a group no one defined: its id, capitalized (`mysql` becomes `Mysql`). */
export function humanizeGroup(id: string): string {
  if (id === 'other') return 'Other';
  return id.charAt(0).toUpperCase() + id.slice(1);
}

export interface MetricLookup {
  descriptors: readonly MetricDescriptor[];
  groups: ReadonlyMap<string, MetricGroupDef>;
  units: ReadonlyMap<MetricUnit, MetricUnitDef>;
}

export function buildLookup(
  descriptors: readonly MetricDescriptor[],
  groups: readonly MetricGroupDef[],
  units: readonly MetricUnitDef[],
): MetricLookup {
  return {
    descriptors,
    groups: new Map(groups.map((g) => [g.id, g])),
    units: new Map(units.map((u) => [u.id, u])),
  };
}

/**
 * Everything the UI needs to know about `key`: the fields of the matching descriptors over the
 * inferred ones, the most specific descriptor winning a field (so an exact entry inherits what a
 * family glob such as `web.*` says and does not repeat, and overrides what it does say). Never
 * throws and never returns less than a full answer. `known` is true when an EXACT entry lists
 * the key; a key only a family glob matches is still described, but not known.
 */
export function describeMetric(key: string, lookup: MetricLookup): MetricInfo {
  const chain = matchingDescriptors(key, lookup.descriptors);
  const found: Partial<MetricDescriptor> = chain.reduce<Partial<MetricDescriptor>>(
    (acc, d) => ({ ...acc, ...definedFields(d) }),
    {},
  );
  const inferredUnit = inferUnit(key);
  const unit: MetricUnit = found.unit ?? inferredUnit;
  const groupId = found.group ?? inferGroupId(key);
  const chart: MetricChartType = found.chart ?? 'line';
  return {
    key,
    known: chain.some((d) => d.key !== undefined),
    label: found.label ?? humanizeKey(key),
    unit,
    unitSymbol: lookup.units.get(unit)?.symbol ?? '',
    kind: found.kind ?? inferKind(key, unit),
    group: groupId,
    groupLabel: lookup.groups.get(groupId)?.label ?? humanizeGroup(groupId),
    chart,
    alertable: found.alertable ?? true,
    description: found.description ?? '',
    dimension: found.dimension ?? null,
  };
}
