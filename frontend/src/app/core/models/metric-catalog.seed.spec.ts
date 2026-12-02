import { descriptorProblem } from '../utils/metric-matcher';
import {
  CURATED_CHARTS,
  METRIC_DESCRIPTORS,
  METRIC_GROUPS,
  METRIC_UNITS,
} from './metric-catalog.seed';

describe('metric catalog seed integrity', () => {
  it('has only valid descriptors', () => {
    for (const d of METRIC_DESCRIPTORS) {
      expect(descriptorProblem(d), d.key ?? d.pattern).toBeNull();
    }
  });

  it('lists no exact key twice', () => {
    const keys = METRIC_DESCRIPTORS.flatMap((d) => (d.key === undefined ? [] : [d.key]));
    expect(new Set(keys).size).toBe(keys.length);
  });

  it('gives every exact entry a label, a unit, a kind and a description', () => {
    for (const d of METRIC_DESCRIPTORS.filter((e) => e.key !== undefined)) {
      expect(d.label, d.key).toBeTruthy();
      expect(d.unit, d.key).toBeTruthy();
      expect(d.kind, d.key).toBeTruthy();
      expect(d.description, d.key).toBeTruthy();
    }
  });

  it('uses only defined groups and defined units', () => {
    const groups = new Set(METRIC_GROUPS.map((g) => g.id));
    const units = new Set(METRIC_UNITS.map((u) => u.id));
    for (const d of METRIC_DESCRIPTORS) {
      expect(groups.has(d.group), `${d.key ?? d.pattern} group`).toBe(true);
      if (d.unit) expect(units.has(d.unit), `${d.key} unit`).toBe(true);
    }
  });

  it('has unique group ids with distinct orders, and unique unit ids', () => {
    expect(new Set(METRIC_GROUPS.map((g) => g.id)).size).toBe(METRIC_GROUPS.length);
    expect(new Set(METRIC_GROUPS.map((g) => g.order)).size).toBe(METRIC_GROUPS.length);
    expect(new Set(METRIC_UNITS.map((u) => u.id)).size).toBe(METRIC_UNITS.length);
  });

  it('has unique curated chart ids, each drawing keys the catalog lists', () => {
    expect(new Set(CURATED_CHARTS.map((c) => c.id)).size).toBe(CURATED_CHARTS.length);
    const keys = new Set(METRIC_DESCRIPTORS.flatMap((d) => (d.key === undefined ? [] : [d.key])));
    for (const chart of CURATED_CHARTS) {
      expect(chart.datasets.length, chart.id).toBeGreaterThan(0);
      for (const ds of chart.datasets) expect(keys.has(ds.metricKey), ds.metricKey).toBe(true);
    }
  });
});
