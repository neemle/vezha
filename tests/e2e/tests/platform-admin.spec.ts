import { test, expect } from '../fixtures/auth.fixture';
import { GeoBlocksPage, LicenseManagementPage } from '../pages/platform-admin.page';

function clusterResponse() {
  return [
    {
      id: 'cluster-1',
      name: 'Prod Cluster',
      ownerId: 'owner-1',
      ownerEmail: 'owner@corp.com',
      customerId: 'customer-1',
      customerName: 'Acme Corp',
      createdAt: new Date().toISOString(),
      servers: [
        {
          id: 'server-1',
          name: 'web-1',
          hostname: 'web-1.internal',
          os: 'Ubuntu 24.04',
          lastSeenAt: new Date().toISOString(),
          activeLicenseLevel: 'Level360',
          activeLicenseId: 'license-active-1',
        },
      ],
    },
  ];
}

test.describe('Platform Admin - Clusters & Licenses', () => {
  test('should display clusters and licenses page', async ({ adminPage }) => {
    const page = adminPage;

    await page.route('**/api/platform-admin/clusters', (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
    );

    const admin = new LicenseManagementPage(page);
    await admin.goto();
    await admin.expectVisible();
  });

  test('should show empty state when no clusters', async ({ adminPage }) => {
    const page = adminPage;

    await page.route('**/api/platform-admin/clusters', (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
    );

    const admin = new LicenseManagementPage(page);
    await admin.goto();
    await expect(page.getByRole('heading', { name: 'No clusters' })).toBeVisible();
  });

  test('should render cluster rows from API', async ({ adminPage }) => {
    const page = adminPage;

    await page.route('**/api/platform-admin/clusters', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(clusterResponse()),
      }),
    );
    await page.route('**/api/platform-admin/customers/customer-1/licenses', (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
    );

    const admin = new LicenseManagementPage(page);
    await admin.goto();
    await expect(page.locator('.cluster-row', { hasText: 'Prod Cluster' })).toBeVisible();
    await expect(page.locator('.cluster-row', { hasText: 'owner@corp.com' })).toBeVisible();
  });

  test('should expand cluster and show servers and licenses', async ({ adminPage }) => {
    const page = adminPage;

    await page.route('**/api/platform-admin/clusters', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(clusterResponse()),
      }),
    );
    await page.route('**/api/platform-admin/customers/customer-1/licenses', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'license-1',
            customerId: 'customer-1',
            level: 'Level360',
            startDate: '2026-01-01',
            durationMonths: 12,
            endDate: '2026-12-31',
            pausedAt: null,
            pauseReason: null,
            createdByUserId: 'admin-1',
            createdAt: new Date().toISOString(),
            isActive: true,
            cancelledAt: null,
            cancelReason: null,
            cancelComment: null,
            deletedAt: null,
          },
        ]),
      }),
    );

    const admin = new LicenseManagementPage(page);
    await admin.goto();
    await page.locator('.cluster-row', { hasText: 'Prod Cluster' }).click();

    await expect(page.locator('.server-section strong', { hasText: 'Servers' })).toBeVisible();
    await expect(page.getByRole('cell', { name: 'web-1', exact: true })).toBeVisible();
    await expect(page.locator('.ant-divider-inner-text', { hasText: 'Customer Licenses' })).toBeVisible();
    await expect(
      page.locator('.expanded-row').filter({ hasText: 'Customer Licenses' }).locator('td', { hasText: 'Level360' }).first(),
    ).toBeVisible();
  });

  test('should issue license to server and show success message', async ({ adminPage }) => {
    const page = adminPage;

    await page.route('**/api/platform-admin/clusters', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(clusterResponse()),
      }),
    );
    await page.route('**/api/platform-admin/customers/customer-1/licenses', (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
    );
    await page.route('**/api/platform-admin/servers/server-1/issue-license', (route) =>
      route.fulfill({
        status: 201,
        contentType: 'application/json',
        body: JSON.stringify({
          id: 'license-new',
          customerId: 'customer-1',
          level: 'Level720',
          startDate: '2026-02-25',
          durationMonths: 12,
          endDate: '2027-02-25',
          pausedAt: null,
          pauseReason: null,
          createdByUserId: 'admin-1',
          createdAt: new Date().toISOString(),
          isActive: true,
          cancelledAt: null,
          cancelReason: null,
          cancelComment: null,
          deletedAt: null,
        }),
      }),
    );

    const admin = new LicenseManagementPage(page);
    await admin.goto();
    await page.locator('.cluster-row', { hasText: 'Prod Cluster' }).click();
    await page.getByRole('button', { name: 'Issue' }).first().click();
    await page.getByRole('button', { name: 'Issue' }).last().click();
    await admin.expectSnackbar('License issued');
  });
});

test.describe('Platform Admin - Geo Blocks', () => {
  test('should display geo blocks page and selected user form', async ({ adminPage }) => {
    const page = adminPage;

    await page.route('**/api/platform-admin/users', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'user-1',
            email: 'geo@corp.com',
            name: 'Geo Corp',
            licenseLevel: 'Level360',
            licenseExpiresAt: null,
            platformPaused: false,
            ipMismatchPolicy: 'Allow',
            createdAt: new Date().toISOString(),
            isInGracePeriod: false,
            effectiveLicenseLevel: 'Level360',
          },
        ]),
      }),
    );
    await page.route('**/api/platform-admin/geo-blocks/user/user-1', (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
    );

    const geoBlocks = new GeoBlocksPage(page);
    await geoBlocks.goto();
    await geoBlocks.expectVisible();
    await geoBlocks.selectUser('Geo Corp');
    await expect(page.getByText('Add Geo Block')).toBeVisible();
  });

  test('should create and delete geo block', async ({ adminPage }) => {
    const page = adminPage;
    let deleted = false;
    let created = false;

    await page.route('**/api/platform-admin/users', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'user-2',
            email: 'blocks@corp.com',
            name: 'Blocks Corp',
            licenseLevel: 'Level360',
            licenseExpiresAt: null,
            platformPaused: false,
            ipMismatchPolicy: 'Allow',
            createdAt: new Date().toISOString(),
            isInGracePeriod: false,
            effectiveLicenseLevel: 'Level360',
          },
        ]),
      }),
    );
    await page.route('**/api/platform-admin/geo-blocks/user/user-2', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(
          created && !deleted
            ? [
                {
                  id: 'geo-1',
                  customerId: 'customer-2',
                  level: 'Country',
                  code: 'US',
                  createdAt: new Date().toISOString(),
                },
              ]
            : [],
        ),
      }),
    );
    await page.route('**/api/platform-admin/geo-blocks/by-user', (route) => {
      created = true;
      return route.fulfill({
        status: 201,
        contentType: 'application/json',
        body: JSON.stringify({
          id: 'geo-1',
          customerId: 'customer-2',
          level: 'Country',
          code: 'US',
          createdAt: new Date().toISOString(),
        }),
      });
    });
    await page.route('**/api/platform-admin/geo-blocks/geo-1', (route) => {
      deleted = true;
      return route.fulfill({ status: 204 });
    });

    const geoBlocks = new GeoBlocksPage(page);
    await geoBlocks.goto();
    await geoBlocks.selectUser('Blocks Corp');
    await geoBlocks.fillBlockForm('Country', 'US');
    await geoBlocks.submitBlockForm();
    await geoBlocks.expectSnackbar('Geo block created');
    await geoBlocks.expectBlockRow('US');

    await geoBlocks.deleteBlock('US');
    await geoBlocks.confirmDelete();
    await geoBlocks.expectSnackbar('Geo block deleted');
  });
});
