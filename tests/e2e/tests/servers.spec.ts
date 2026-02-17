import { test, expect } from '../fixtures/test-data.fixture';
import { ServersPage, ServerDetailPage } from '../pages/servers.page';

test.describe('Servers', () => {
  test('should display servers page heading', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/servers/cluster/**', (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
    );

    const servers = new ServersPage(page);
    await servers.goto('cluster-1');
    await servers.expectVisible();
  });

  test('should show empty state when no servers', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/servers/cluster/**', (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
    );

    const servers = new ServersPage(page);
    await servers.goto('cluster-1');
    await servers.expectEmptyState();
  });

  test('should display server cards', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/servers/cluster/cluster-srv', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'srv-1',
            clusterId: 'cluster-srv',
            name: 'web-server-01',
            hostname: 'web01.prod.internal',
            os: 'Ubuntu 22.04',
            pinnedIp: '10.0.0.1',
            platformPaused: false,
            ingestMode: 'Active',
            createdAt: new Date().toISOString(),
          },
          {
            id: 'srv-2',
            clusterId: 'cluster-srv',
            name: 'db-server-01',
            hostname: 'db01.prod.internal',
            os: 'Debian 12',
            pinnedIp: '10.0.0.2',
            platformPaused: false,
            ingestMode: 'Active',
            createdAt: new Date().toISOString(),
          },
        ]),
      }),
    );

    const servers = new ServersPage(page);
    await servers.goto('cluster-srv');

    await expect(page.getByText('web-server-01')).toBeVisible();
    await expect(page.getByText('db-server-01')).toBeVisible();
  });

  test('should generate join OTP and display it', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/servers/cluster/cluster-otp', (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
    );

    await page.route('**/api/servers/cluster-otp/generate-otp', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          otp: '482951',
          expiresAt: new Date(Date.now() + 300000).toISOString(),
          serverId: null,
        }),
      }),
    );

    const servers = new ServersPage(page);
    await servers.goto('cluster-otp');
    await servers.clickGenerateJoinOtp();
    await servers.expectOtpCard();

    await expect(page.locator('.otp-display')).toContainText('482951');
  });

  test('should dismiss OTP card', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/servers/cluster/cluster-dismiss', (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
    );

    await page.route('**/api/servers/cluster-dismiss/generate-otp', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          otp: '123456',
          expiresAt: new Date(Date.now() + 300000).toISOString(),
          serverId: null,
        }),
      }),
    );

    const servers = new ServersPage(page);
    await servers.goto('cluster-dismiss');
    await servers.clickGenerateJoinOtp();
    await servers.expectOtpCard();
    await servers.dismissOtp();
  });

  test('should navigate to server detail page', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/servers/cluster/cluster-nav', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'srv-detail',
            clusterId: 'cluster-nav',
            name: 'detail-server',
            hostname: 'detail.host',
            os: 'Ubuntu 22.04',
            pinnedIp: '10.0.0.5',
            platformPaused: false,
            ingestMode: 'Active',
            createdAt: new Date().toISOString(),
          },
        ]),
      }),
    );

    const servers = new ServersPage(page);
    await servers.goto('cluster-nav');
    await servers.clickServerCard('detail-server');

    await page.waitForURL('**/servers/srv-detail');
  });

  test('should display server detail information', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/servers/srv-info', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          id: 'srv-info',
          clusterId: 'cluster-1',
          name: 'production-web',
          hostname: 'prod-web.internal',
          os: 'Ubuntu 22.04 LTS',
          pinnedIp: '192.168.1.100',
          platformPaused: false,
          ingestMode: 'Active',
          createdAt: new Date().toISOString(),
        }),
      }),
    );

    const detail = new ServerDetailPage(page);
    await detail.goto('srv-info');
    await detail.expectVisible();

    await expect(page.locator('.page-header h1')).toContainText('production-web');
    await detail.expectDetailValue('Hostname', 'prod-web.internal');
    await detail.expectDetailValue('Operating System', 'Ubuntu 22.04 LTS');
    await detail.expectDetailValue('Pinned IP', '192.168.1.100');
    await detail.expectIngestMode('Active');
  });

  test('should show error when server detail fails', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/servers/srv-err', (route) =>
      route.fulfill({
        status: 404,
        contentType: 'application/json',
        body: JSON.stringify({ message: 'Not found' }),
      }),
    );

    const detail = new ServerDetailPage(page);
    await detail.goto('srv-err');

    await expect(detail.errorMessage).toBeVisible();
    await expect(detail.errorMessage).toContainText('Failed to load server');
  });
});
