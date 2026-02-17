import { test, expect } from '../fixtures/auth.fixture';
import { LicenseManagementPage, GeoBlocksPage } from '../pages/platform-admin.page';

test.describe('Platform Admin - License Management', () => {
  test('should display license management page', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/platform-admin/users', (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
    );

    const admin = new LicenseManagementPage(page);
    await admin.goto();
    await admin.expectVisible();
  });

  test('should show empty state when no users', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/platform-admin/users', (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
    );

    const admin = new LicenseManagementPage(page);
    await admin.goto();

    await expect(page.getByText('No users')).toBeVisible();
  });

  test('should display user cards with license info', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/platform-admin/users', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'user-1',
            email: 'acme@corp.com',
            name: 'Acme Corp',
            licenseLevel: 'Level360',
            licenseExpiresAt: null,
            platformPaused: false,
            ipMismatchPolicy: 'Reject',
            createdAt: new Date().toISOString(),
          },
        ]),
      }),
    );

    const admin = new LicenseManagementPage(page);
    await admin.goto();

    await admin.expectUserCard('Acme Corp');
    await expect(page.getByText('Level360')).toBeVisible();
    await expect(page.getByText('Reject')).toBeVisible();
  });

  test('should update license level', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/platform-admin/users', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'user-lic',
            email: 'license@co.com',
            name: 'License Co',
            licenseLevel: 'Level360',
            licenseExpiresAt: null,
            platformPaused: false,
            ipMismatchPolicy: 'Reject',
            createdAt: new Date().toISOString(),
          },
        ]),
      }),
    );

    await page.route('**/api/platform-admin/users/user-lic/license', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          id: 'user-lic',
          email: 'license@co.com',
          name: 'License Co',
          licenseLevel: 'Total',
          licenseExpiresAt: null,
          platformPaused: false,
          ipMismatchPolicy: 'Reject',
          createdAt: new Date().toISOString(),
        }),
      }),
    );

    const admin = new LicenseManagementPage(page);
    await admin.goto();

    // Select the license level dropdown and choose 'Total'
    const card = page.locator('.user-card', { hasText: 'License Co' });
    const licenseRow = card.locator('.action-row').first();
    await licenseRow.locator('mat-select').click();
    await page.getByRole('option', { name: 'Total' }).click();
    await licenseRow.getByRole('button', { name: 'Update' }).click();

    await admin.expectSnackbar('License updated');
  });

  test('should toggle platform pause', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/platform-admin/users', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'user-pause',
            email: 'pause@corp.com',
            name: 'Pause Corp',
            licenseLevel: 'Level360',
            licenseExpiresAt: null,
            platformPaused: false,
            ipMismatchPolicy: 'Reject',
            createdAt: new Date().toISOString(),
          },
        ]),
      }),
    );

    await page.route('**/api/platform-admin/users/user-pause/pause', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          id: 'user-pause',
          email: 'pause@corp.com',
          name: 'Pause Corp',
          licenseLevel: 'Level360',
          licenseExpiresAt: null,
          platformPaused: true,
          ipMismatchPolicy: 'Reject',
          createdAt: new Date().toISOString(),
        }),
      }),
    );

    const admin = new LicenseManagementPage(page);
    await admin.goto();

    const card = page.locator('.user-card', { hasText: 'Pause Corp' });
    await card.locator('mat-slide-toggle').click();

    await admin.expectSnackbar('User paused');
  });

  test('should update IP policy', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/platform-admin/users', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'user-ip',
            email: 'ip@policy.co',
            name: 'IP Policy Co',
            licenseLevel: 'Level360',
            licenseExpiresAt: null,
            platformPaused: false,
            ipMismatchPolicy: 'Reject',
            createdAt: new Date().toISOString(),
          },
        ]),
      }),
    );

    await page.route('**/api/platform-admin/users/user-ip/ip-policy', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          id: 'user-ip',
          email: 'ip@policy.co',
          name: 'IP Policy Co',
          licenseLevel: 'Level360',
          licenseExpiresAt: null,
          platformPaused: false,
          ipMismatchPolicy: 'Allow',
          createdAt: new Date().toISOString(),
        }),
      }),
    );

    const admin = new LicenseManagementPage(page);
    await admin.goto();

    // Find the IP policy action row (second h4 section)
    const card = page.locator('.user-card', { hasText: 'IP Policy Co' });
    const actionRows = card.locator('.action-row');
    // IP policy row is the second action-row (index 1)
    const ipPolicyRow = actionRows.nth(1);
    await ipPolicyRow.locator('mat-select').click();
    await page.getByRole('option', { name: 'Allow' }).click();
    await ipPolicyRow.getByRole('button', { name: 'Update' }).click();

    await admin.expectSnackbar('IP policy updated');
  });
});

test.describe('Platform Admin - Geo Blocks', () => {
  test('should display geo blocks page', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/platform-admin/users', (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
    );

    const geoBlocks = new GeoBlocksPage(page);
    await geoBlocks.goto();
    await geoBlocks.expectVisible();
  });

  test('should show create form after selecting user', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/platform-admin/users', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'user-geo',
            email: 'geo@corp.com',
            name: 'Geo Corp',
            licenseLevel: 'Level360',
            licenseExpiresAt: null,
            platformPaused: false,
            ipMismatchPolicy: 'Reject',
            createdAt: new Date().toISOString(),
          },
        ]),
      }),
    );

    await page.route('**/api/platform-admin/geo-blocks/user-geo', (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
    );

    const geoBlocks = new GeoBlocksPage(page);
    await geoBlocks.goto();
    await geoBlocks.selectUser('Geo Corp');

    await expect(page.getByText('Add Geo Block')).toBeVisible();
  });

  test('should create a geo block', async ({ authenticatedPage }) => {
    const page = authenticatedPage;
    let blockCreated = false;

    await page.route('**/api/platform-admin/users', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'user-add',
            email: 'add@block.corp',
            name: 'Add Block Corp',
            licenseLevel: 'Level360',
            licenseExpiresAt: null,
            platformPaused: false,
            ipMismatchPolicy: 'Reject',
            createdAt: new Date().toISOString(),
          },
        ]),
      }),
    );

    await page.route('**/api/platform-admin/geo-blocks/user-add', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(
          blockCreated
            ? [
                {
                  id: 'gb-1',
                  userId: 'user-add',
                  level: 'Country',
                  code: 'RU',
                  createdAt: new Date().toISOString(),
                },
              ]
            : [],
        ),
      }),
    );

    await page.route('**/api/platform-admin/geo-blocks', (route) => {
      if (route.request().method() === 'POST') {
        blockCreated = true;
        return route.fulfill({
          status: 201,
          contentType: 'application/json',
          body: JSON.stringify({
            id: 'gb-1',
            userId: 'user-add',
            level: 'Country',
            code: 'RU',
            createdAt: new Date().toISOString(),
          }),
        });
      }
      return route.continue();
    });

    const geoBlocks = new GeoBlocksPage(page);
    await geoBlocks.goto();
    await geoBlocks.selectUser('Add Block Corp');
    await geoBlocks.fillBlockForm('Country', 'RU');
    await geoBlocks.submitBlockForm();

    await geoBlocks.expectSnackbar('Geo block created');
    await geoBlocks.expectBlockRow('RU');
  });

  test('should delete a geo block', async ({ authenticatedPage }) => {
    const page = authenticatedPage;
    let blockDeleted = false;

    await page.route('**/api/platform-admin/users', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'user-del',
            email: 'del@block.corp',
            name: 'Del Block Corp',
            licenseLevel: 'Level360',
            licenseExpiresAt: null,
            platformPaused: false,
            ipMismatchPolicy: 'Reject',
            createdAt: new Date().toISOString(),
          },
        ]),
      }),
    );

    await page.route('**/api/platform-admin/geo-blocks/user-del', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(
          blockDeleted
            ? []
            : [
                {
                  id: 'gb-del',
                  userId: 'user-del',
                  level: 'Continent',
                  code: 'AF',
                  createdAt: new Date().toISOString(),
                },
              ],
        ),
      }),
    );

    await page.route('**/api/platform-admin/geo-blocks/gb-del', (route) => {
      if (route.request().method() === 'DELETE') {
        blockDeleted = true;
        return route.fulfill({ status: 204 });
      }
      return route.continue();
    });

    const geoBlocks = new GeoBlocksPage(page);
    await geoBlocks.goto();
    await geoBlocks.selectUser('Del Block Corp');
    await geoBlocks.expectBlockRow('AF');
    await geoBlocks.deleteBlock('AF');
    await geoBlocks.confirmDelete();

    await geoBlocks.expectSnackbar('Geo block deleted');
  });
});
