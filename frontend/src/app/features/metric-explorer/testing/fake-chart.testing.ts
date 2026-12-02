/**
 * The Chart.js stand-in of the metric explorer specs, and the one recorder of the charts it made.
 *
 * Chart.js needs a real canvas and jsdom has none, so the specs that mount the explorer replace
 * the `chart.js` module with this recorder. It lives in ONE module on purpose: the Angular
 * unit-test builder runs vitest with `isolate: false`, so every spec file of a worker shares one
 * module registry, and `ExplorerChartComponent` is evaluated once, by the first spec that
 * imports it, with whatever `chart.js` that spec had mocked. A spec that carried its own
 * `FakeChart` and its own `made` list (as three of them did) saw an empty list whenever another
 * spec of the same worker had imported the component first (CI run 46768328599: 9 failures in
 * two files that pass alone). With one shared class and one shared list, whichever spec comes
 * first binds the same recorder, and every spec reads the charts from the same place.
 *
 * Every spec that mounts the explorer (or lazy-loads its route, which evaluates the component)
 * must mock `chart.js` with this module, and must clear `made.charts` in its `beforeEach`:
 *
 *     vi.mock('chart.js', async () => (await import('./testing/fake-chart.testing')).fakeChartModule);
 *
 * This file uses no vitest global, so the application type-check, which includes every
 * non-spec file, accepts it.
 */
export interface MadeChart {
  canvas: unknown;
  config: unknown;
  destroyed: boolean;
}

export const made: { charts: MadeChart[] } = { charts: [] };

class FakeChart implements MadeChart {
  static register(): void {}
  destroyed = false;
  constructor(
    readonly canvas: unknown,
    readonly config: unknown,
  ) {
    made.charts.push(this);
  }
  destroy(): void {
    this.destroyed = true;
  }
}

/** The shape of the `chart.js` exports the explorer uses. */
export const fakeChartModule = { Chart: FakeChart, Filler: {}, registerables: [] as unknown[] };
