import { test, expect } from '../fixtures/auth.fixture';
import { PrometheusPage } from '../pages/prometheus.page';

test.describe('Prometheus', () => {
  test('should display prometheus page with description', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/platform-admin/users', (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
    );

    const prometheus = new PrometheusPage(page);
    await prometheus.goto();
    await prometheus.expectVisible();

    await expect(page.getByText('Prometheus-compatible metrics')).toBeVisible();
  });

  test('should show endpoint URL after selecting user', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/platform-admin/users', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'user-prom',
            email: 'prom@corp.com',
            name: 'Prom Corp',
            licenseLevel: 'Level360',
            licenseExpiresAt: null,
            platformPaused: false,
            ipMismatchPolicy: 'Reject',
            createdAt: new Date().toISOString(),
          },
        ]),
      }),
    );

    const prometheus = new PrometheusPage(page);
    await prometheus.goto();
    await prometheus.selectUser('Prom Corp');

    await prometheus.expectEndpointCard('user-prom');
  });

  test('should fetch and display metrics output', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/platform-admin/users', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'user-metrics',
            email: 'metrics@corp.com',
            name: 'Metrics Corp',
            licenseLevel: 'Level360',
            licenseExpiresAt: null,
            platformPaused: false,
            ipMismatchPolicy: 'Reject',
            createdAt: new Date().toISOString(),
          },
        ]),
      }),
    );

    const metricsOutput = [
      '# HELP vezha_cpu_total_pct CPU usage percentage',
      '# TYPE vezha_cpu_total_pct gauge',
      'vezha_cpu_total_pct{server="web01"} 42.5',
      'vezha_cpu_total_pct{server="db01"} 78.2',
      '# HELP vezha_mem_used_pct Memory usage percentage',
      '# TYPE vezha_mem_used_pct gauge',
      'vezha_mem_used_pct{server="web01"} 65.3',
    ].join('\n');

    await page.route('**/api/prometheus/user/user-metrics', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'text/plain',
        body: metricsOutput,
      }),
    );

    const prometheus = new PrometheusPage(page);
    await prometheus.goto();
    await prometheus.selectUser('Metrics Corp');
    await prometheus.clickFetchMetrics();

    await prometheus.expectMetricsOutput();
    await prometheus.expectMetricsContain('vezha_cpu_total_pct');
    await prometheus.expectMetricsContain('vezha_mem_used_pct');
  });
});
