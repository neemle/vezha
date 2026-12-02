import { authGuard } from './core/auth/auth.guard';
import { routes } from './app.routes';

// The lazy load below evaluates the real page and so ExplorerChartComponent, whose module the
// specs of a worker share (isolate: false). It must bind the shared recorder, not the real
// chart.js, or the explorer specs that run after this one would find the real Chart.
vi.mock('chart.js', async () => (await import('./features/metric-explorer/testing/fake-chart.testing')).fakeChartModule);

describe('metric explorer routes (VEZHA-208 S13a)', () => {
  const perServer = routes.find((r) => r.path === 'clusters/:clusterId/servers/:serverId/explorer');
  const bare = routes.find((r) => r.path === 'explorer');

  it('has the per-server route and the route without a server, both behind the auth guard', () => {
    expect(perServer?.canActivate).toEqual([authGuard]);
    expect(bare?.canActivate).toEqual([authGuard]);
  });

  // QA F-6: the first dynamic import of the page compiles the whole explorer; it took 7 to 8 s on
  // a loaded machine and the default 5 s timeout failed the test (a flaky red, not a defect)
  it('lazy-loads the same page for both', { timeout: 60_000 }, async () => {
    expect(perServer?.component).toBeUndefined();
    const a = await (perServer?.loadComponent as () => Promise<unknown>)();
    const b = await (bare?.loadComponent as () => Promise<unknown>)();
    expect(a).toBeTruthy();
    expect(a).toBe(b);
  });

  it('takes the cluster and the server from the path (the page reads them as inputs)', () => {
    expect(perServer?.path).toContain(':clusterId');
    expect(perServer?.path).toContain(':serverId');
  });

  it('puts the page under Clusters and Servers in the breadcrumb, and alone without a server', () => {
    expect(perServer?.data?.['breadcrumb']).toBe('Metric Explorer');
    expect((perServer?.data?.['parents'] as { label: string }[]).map((p) => p.label)).toEqual(['Clusters', 'Servers']);
    expect(bare?.data?.['parents']).toBeUndefined();
  });

  it('sits next to the historical view: both are per-server routes under the same prefix', () => {
    const historical = routes.find((r) => r.path === 'clusters/:clusterId/servers/:serverId/historical');
    expect(historical).toBeTruthy();
    expect(perServer?.path?.split('/').slice(0, 4)).toEqual(historical?.path?.split('/').slice(0, 4));
  });
});
