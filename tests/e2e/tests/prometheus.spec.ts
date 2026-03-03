import { test, expect } from '../fixtures/auth.fixture';
import { PrometheusPage } from '../pages/prometheus.page';

test.describe('Prometheus', () => {
  test('should display prometheus page with description', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/prometheus/user/**', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'text/plain',
        body: '# No servers found for this user\n',
      }),
    );

    const prometheus = new PrometheusPage(page);
    await prometheus.goto();
    await prometheus.expectVisible();

    await expect(page.getByText('Add this endpoint to your Prometheus configuration')).toBeVisible();
  });

  test('should show endpoint URL for current user', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/prometheus/user/**', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'text/plain',
        body: '# No servers found for this user\n',
      }),
    );

    const prometheus = new PrometheusPage(page);
    await prometheus.goto();

    await expect(page.locator('.endpoint-url')).toContainText(`/api/prometheus/user/`);
    await expect(page.locator('.endpoint-url')).toContainText('?minutes=5');
  });

  test('should fetch and display parsed metrics rows', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    const metricsOutput = [
      '# HELP vezha_cpu_total_pct CPU usage percentage',
      '# TYPE vezha_cpu_total_pct gauge',
      'vezha_cpu_total_pct{server="web01"} 42.5',
      '# HELP vezha_mem_used_pct Memory usage percentage',
      '# TYPE vezha_mem_used_pct gauge',
      'vezha_mem_used_pct{server="web01"} 65.3',
    ].join('\n');

    await page.route('**/api/prometheus/user/**', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'text/plain',
        body: metricsOutput,
      }),
    );

    const prometheus = new PrometheusPage(page);
    await prometheus.goto();
    await prometheus.clickFetchMetrics();
    await prometheus.expectMetricsOutput();
    await prometheus.expectMetricsContain('vezha_cpu_total_pct');
    await prometheus.expectMetricsContain('vezha_mem_used_pct');
  });
});
