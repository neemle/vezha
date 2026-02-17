import { test, expect } from '../fixtures/test-data.fixture';
import { LiveViewPage } from '../pages/live-view.page';

test.describe('Live View', () => {
  test('should display live view page for active server', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/servers/srv-active', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          id: 'srv-active',
          clusterId: 'cluster-1',
          name: 'web-server-01',
          hostname: 'web01.prod.internal',
          os: 'Ubuntu 22.04',
          pinnedIp: '10.0.0.1',
          platformPaused: false,
          ingestMode: 'Active',
          createdAt: new Date().toISOString(),
        }),
      }),
    );

    const liveView = new LiveViewPage(page);
    await liveView.goto('srv-active');
    await liveView.expectVisible();
    await liveView.expectServerName('web-server-01');
  });

  test('should show Active ingest mode chip', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/servers/srv-chip', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          id: 'srv-chip',
          clusterId: 'cluster-1',
          name: 'chip-server',
          hostname: 'chip.host',
          os: 'linux',
          pinnedIp: null,
          platformPaused: false,
          ingestMode: 'Active',
          createdAt: new Date().toISOString(),
        }),
      }),
    );

    const liveView = new LiveViewPage(page);
    await liveView.goto('srv-chip');
    await liveView.expectIngestMode('Active');
  });

  test('should display all four chart cards when active', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/servers/srv-charts', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          id: 'srv-charts',
          clusterId: 'cluster-1',
          name: 'charts-server',
          hostname: 'charts.host',
          os: 'linux',
          pinnedIp: null,
          platformPaused: false,
          ingestMode: 'Active',
          createdAt: new Date().toISOString(),
        }),
      }),
    );

    const liveView = new LiveViewPage(page);
    await liveView.goto('srv-charts');
    await liveView.expectChartsVisible();
  });

  test('should display live note text for active server', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/servers/srv-note', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          id: 'srv-note',
          clusterId: 'cluster-1',
          name: 'note-server',
          hostname: 'note.host',
          os: 'linux',
          pinnedIp: null,
          platformPaused: false,
          ingestMode: 'Active',
          createdAt: new Date().toISOString(),
        }),
      }),
    );

    const liveView = new LiveViewPage(page);
    await liveView.goto('srv-note');
    await liveView.expectLiveNote();
  });

  test('should show empty state when ingest mode is Ignore', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/servers/srv-ignore', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          id: 'srv-ignore',
          clusterId: 'cluster-1',
          name: 'ignored-server',
          hostname: 'ignored.host',
          os: 'linux',
          pinnedIp: null,
          platformPaused: false,
          ingestMode: 'Ignore',
          createdAt: new Date().toISOString(),
        }),
      }),
    );

    const liveView = new LiveViewPage(page);
    await liveView.goto('srv-ignore');
    await liveView.expectIngestNotActive();
  });

  test('should show Ignore ingest mode chip', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/servers/srv-mode', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          id: 'srv-mode',
          clusterId: 'cluster-1',
          name: 'mode-server',
          hostname: 'mode.host',
          os: 'linux',
          pinnedIp: null,
          platformPaused: false,
          ingestMode: 'Ignore',
          createdAt: new Date().toISOString(),
        }),
      }),
    );

    const liveView = new LiveViewPage(page);
    await liveView.goto('srv-mode');
    await liveView.expectIngestMode('Ignore');
  });

  test('should not show charts when ingest mode is Ignore', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/servers/srv-no-charts', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          id: 'srv-no-charts',
          clusterId: 'cluster-1',
          name: 'no-charts-server',
          hostname: 'no-charts.host',
          os: 'linux',
          pinnedIp: null,
          platformPaused: false,
          ingestMode: 'Ignore',
          createdAt: new Date().toISOString(),
        }),
      }),
    );

    const liveView = new LiveViewPage(page);
    await liveView.goto('srv-no-charts');

    await expect(liveView.chartsGrid).not.toBeVisible();
    await expect(liveView.liveNote).not.toBeVisible();
  });

  test('should show error message when server not found', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/servers/srv-missing', (route) =>
      route.fulfill({
        status: 404,
        contentType: 'application/json',
        body: JSON.stringify({ message: 'Not found' }),
      }),
    );

    const liveView = new LiveViewPage(page);
    await liveView.goto('srv-missing');
    await liveView.expectError();
    await expect(liveView.errorMessage).toContainText('Failed to load server');
  });

  test('should show error message on server error', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/servers/srv-500', (route) =>
      route.fulfill({
        status: 500,
        contentType: 'application/json',
        body: JSON.stringify({ message: 'Internal server error' }),
      }),
    );

    const liveView = new LiveViewPage(page);
    await liveView.goto('srv-500');
    await liveView.expectError();
  });

  test('should use hostname when name is empty', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/servers/srv-hostname', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          id: 'srv-hostname',
          clusterId: 'cluster-1',
          name: '',
          hostname: 'fallback-hostname.internal',
          os: 'linux',
          pinnedIp: null,
          platformPaused: false,
          ingestMode: 'Active',
          createdAt: new Date().toISOString(),
        }),
      }),
    );

    const liveView = new LiveViewPage(page);
    await liveView.goto('srv-hostname');
    await liveView.expectServerName('fallback-hostname.internal');
  });

  test('should show loading spinner initially', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    // Delay the response to catch loading state
    await page.route('**/api/servers/srv-loading', async (route) => {
      await new Promise((resolve) => setTimeout(resolve, 1000));
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          id: 'srv-loading',
          clusterId: 'cluster-1',
          name: 'loading-server',
          hostname: 'loading.host',
          os: 'linux',
          pinnedIp: null,
          platformPaused: false,
          ingestMode: 'Active',
          createdAt: new Date().toISOString(),
        }),
      });
    });

    const liveView = new LiveViewPage(page);
    await liveView.goto('srv-loading');
    await expect(liveView.loadingSpinner).toBeVisible();
  });
});
